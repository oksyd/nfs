use super::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Default)]
struct Handler(AtomicUsize);
impl CallbackHandler for Handler {
    fn recall(&self, handle: &FileHandle, stateid: StateId, truncate: bool) -> Status {
        assert_eq!(handle.as_bytes(), &[7]);
        assert_eq!(stateid.other, [9; 12]);
        assert!(!truncate);
        self.0.fetch_add(1, Ordering::SeqCst);
        Status::Ok
    }
}
fn request(xid: u32, minor: u32, ident: u32, sequence: Option<u32>) -> Vec<u8> {
    let mut e = Encoder::new();
    for n in [xid, 0, 2, CALLBACK_PROGRAM, 1, 1, 0, 0, 0, 0] {
        e.write_u32(n);
    }
    e.write_string("recall", 1024).unwrap();
    e.write_u32(minor);
    e.write_u32(ident);
    e.write_u32(if sequence.is_some() { 2 } else { 1 });
    if let Some(seq) = sequence {
        e.write_u32(11);
        e.write_fixed_opaque(&[1; 16]);
        for n in [seq, 0, 0, 1, 0] {
            e.write_u32(n);
        }
    }
    e.write_u32(4);
    StateId {
        seqid: 1,
        other: [9; 12],
    }
    .encode(&mut e)
    .unwrap();
    e.write_bool(false);
    FileHandle::new(vec![7]).unwrap().encode(&mut e).unwrap();
    e.into_bytes()
}
fn compound_status(reply: &[u8]) -> Status {
    let payload =
        crate::rpc::decode_reply(u32::from_be_bytes(reply[..4].try_into().unwrap()), reply)
            .unwrap();
    Status::from_u32(Decoder::new(&payload).read_u32().unwrap())
}

#[test]
fn callback_sequence_replay_does_not_execute_recall_twice() {
    let handler = Arc::new(Handler::default());
    let dispatch = CallbackDispatcher::new(CALLBACK_PROGRAM, 0, Some([1; 16]), handler.clone());
    let first = dispatch.dispatch(&request(1, 1, 0, Some(1))).unwrap();
    let replay = dispatch.dispatch(&request(2, 1, 0, Some(1))).unwrap();
    assert_eq!(&first[4..], &replay[4..]);
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
    assert_eq!(compound_status(&first), Status::Ok);
    assert_eq!(
        compound_status(&dispatch.dispatch(&request(3, 1, 0, Some(3))).unwrap()),
        Status::SeqMisordered
    );
    assert_eq!(
        compound_status(&dispatch.dispatch(&request(4, 1, 0, Some(2))).unwrap()),
        Status::Ok
    );
    assert_eq!(handler.0.load(Ordering::SeqCst), 2);
}

#[test]
fn backchannel_rejects_missing_sequence_and_changed_replay() {
    let handler = Arc::new(Handler::default());
    let dispatch = CallbackDispatcher::new(CALLBACK_PROGRAM, 0, Some([1; 16]), handler.clone());
    assert_eq!(
        compound_status(&dispatch.dispatch(&request(1, 1, 0, None)).unwrap()),
        Status::OpNotInSession
    );
    dispatch.dispatch(&request(1, 1, 0, Some(1))).unwrap();
    let mut changed = request(2, 1, 0, Some(1));
    let len = changed.len();
    changed[len - 4] = 8;
    assert_eq!(
        compound_status(&dispatch.dispatch(&changed).unwrap()),
        Status::SeqMisordered
    );
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
}

#[test]
fn callback_listener_handles_fragmented_recall_while_foreground_idle() {
    let handler = Arc::new(Handler::default());
    let server = CallbackServer::listen(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1".parse().unwrap(),
        "127.0.0.1".parse().unwrap(),
        handler.clone(),
    )
    .unwrap();
    let address = crate::v4::pnfs::socket_address(&server.endpoint().location).unwrap();
    let mut peer = TcpStream::connect(address).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let body = request(1, 0, server.ident(), None);
    peer.write_all(&12u32.to_be_bytes()).unwrap();
    peer.write_all(&body[..12]).unwrap();
    peer.write_all(&(0x8000_0000 | (body.len() - 12) as u32).to_be_bytes())
        .unwrap();
    peer.write_all(&body[12..]).unwrap();
    let mut header = [0; 4];
    peer.read_exact(&mut header).unwrap();
    let mut reply = vec![0; (u32::from_be_bytes(header) & 0x7fff_ffff) as usize];
    peer.read_exact(&mut reply).unwrap();
    assert_eq!(compound_status(&reply), Status::Ok);
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
    drop(server);
    assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn callback_listener_rejects_wrong_identity_without_executing() {
    let handler = Arc::new(Handler::default());
    let dispatch = CallbackDispatcher::new(CALLBACK_PROGRAM, 77, None, handler.clone());
    let reply = dispatch.dispatch(&request(1, 0, 99, None)).unwrap();
    assert_eq!(compound_status(&reply), Status::BadHandle);
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
}

#[test]
fn malformed_later_operation_has_no_application_side_effects() {
    let handler = Arc::new(Handler::default());
    let dispatch = CallbackDispatcher::new(CALLBACK_PROGRAM, 0, Some([1; 16]), handler.clone());
    let mut malformed = request(1, 1, 0, Some(1));
    // RPC header is 40 bytes, then tag (12), minor, ident, count.
    malformed[60..64].copy_from_slice(&3u32.to_be_bytes());
    malformed.extend_from_slice(&4u32.to_be_bytes()); // truncated second CB_RECALL
    let reply = dispatch.dispatch(&malformed).unwrap();
    assert!(crate::rpc::decode_reply(1, &reply).is_err());
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
    // The rejected call did not consume its callback slot.
    assert_eq!(
        compound_status(&dispatch.dispatch(&request(2, 1, 0, Some(1))).unwrap()),
        Status::Ok
    );
    assert_eq!(handler.0.load(Ordering::SeqCst), 1);
}

#[test]
fn bad_session_does_not_consume_sequence_or_recall() {
    let handler = Arc::new(Handler::default());
    let dispatch = CallbackDispatcher::new(CALLBACK_PROGRAM, 0, Some([2; 16]), handler.clone());
    assert_eq!(
        compound_status(&dispatch.dispatch(&request(1, 1, 0, Some(1))).unwrap()),
        Status::BadSession
    );
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
}

#[test]
fn malformed_auth_sys_is_rejected_without_closing_dispatcher() {
    let handler = Arc::new(Handler::default());
    let dispatch = CallbackDispatcher::new(CALLBACK_PROGRAM, 0, None, handler.clone());
    let mut malformed = request(1, 0, 0, None);
    malformed[24..28].copy_from_slice(&1u32.to_be_bytes()); // AUTH_SYS with zero-length credential
    let reply = dispatch.dispatch(&malformed).unwrap();
    assert_eq!(
        &reply,
        &[1u32, 1, 1, 1, 1]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>()
    );
    assert_eq!(handler.0.load(Ordering::SeqCst), 0);
    assert_eq!(
        compound_status(&dispatch.dispatch(&request(2, 0, 0, None)).unwrap()),
        Status::Ok
    );
}

#[test]
fn offload_and_recall_share_callback_sequence_and_replay_cache() {
    #[derive(Default)]
    struct Both {
        recalls: AtomicUsize,
        copies: AtomicUsize,
    }
    impl CallbackHandler for Both {
        fn recall(&self, _: &FileHandle, _: StateId, _: bool) -> Status {
            self.recalls.fetch_add(1, Ordering::SeqCst);
            Status::Ok
        }
        fn offload(&self, handle: &FileHandle, id: StateId, result: OffloadStatusResult) -> Status {
            assert_eq!(handle.as_bytes(), &[7]);
            assert_eq!(id.other, [9; 12]);
            assert_eq!(
                result,
                OffloadStatusResult {
                    count: 123,
                    complete: Some(Status::Ok)
                }
            );
            self.copies.fetch_add(1, Ordering::SeqCst);
            Status::Ok
        }
    }
    let handler = Arc::new(Both::default());
    let dispatcher = CallbackDispatcher::new(CALLBACK_PROGRAM, 0, Some([1; 16]), handler.clone());
    assert_eq!(
        compound_status(&dispatcher.dispatch(&request(1, 2, 0, Some(1))).unwrap()),
        Status::Ok
    );
    let mut e = Encoder::new();
    for n in [2, 0, 2, CALLBACK_PROGRAM, 1, 1, 0, 0, 0, 0] {
        e.write_u32(n);
    }
    e.write_string("offload", 1024).unwrap();
    for n in [2, 0, 2, 11] {
        e.write_u32(n);
    }
    e.write_fixed_opaque(&[1; 16]);
    for n in [2, 0, 0, 1, 0, 15] {
        e.write_u32(n);
    }
    FileHandle::new(vec![7]).unwrap().encode(&mut e).unwrap();
    StateId {
        seqid: 1,
        other: [9; 12],
    }
    .encode(&mut e)
    .unwrap();
    e.write_u32(0);
    e.write_u32(0);
    e.write_u64(123);
    e.write_u32(2);
    e.write_fixed_opaque(&[0; 8]);
    let bytes = e.into_bytes();
    let first = dispatcher.dispatch(&bytes).unwrap();
    assert_eq!(compound_status(&first), Status::Ok);
    assert_eq!(dispatcher.dispatch(&bytes).unwrap(), first);
    assert_eq!(handler.copies.load(Ordering::SeqCst), 1);
    assert_eq!(
        compound_status(&dispatcher.dispatch(&request(3, 2, 0, Some(3))).unwrap()),
        Status::Ok
    );
    assert_eq!(handler.recalls.load(Ordering::SeqCst), 2);
    // A v4.1 callback channel cannot carry the v4.2 CB_OFFLOAD operation.
    let mut minor_one = bytes;
    minor_one[52..56].copy_from_slice(&1u32.to_be_bytes());
    // Reset SEQUENCE for the independent dispatcher.
    minor_one[84..88].copy_from_slice(&1u32.to_be_bytes());
    let earlier = CallbackDispatcher::new(CALLBACK_PROGRAM, 0, Some([1; 16]), handler.clone());
    assert_eq!(
        compound_status(&earlier.dispatch(&minor_one).unwrap()),
        Status::OpIllegal
    );
    assert_eq!(handler.copies.load(Ordering::SeqCst), 1);
}

#[test]
fn offload_rejects_recursive_callback_stateid_before_handler() {
    let mut e = Encoder::new();
    FileHandle::new(vec![7]).unwrap().encode(&mut e).unwrap();
    StateId {
        seqid: 1,
        other: [9; 12],
    }
    .encode(&mut e)
    .unwrap();
    e.write_u32(0);
    e.write_u32(1);
    StateId {
        seqid: 1,
        other: [8; 12],
    }
    .encode(&mut e)
    .unwrap();
    e.write_u64(123);
    e.write_u32(2);
    e.write_fixed_opaque(&[0; 8]);
    assert!(decode_offload(&mut Decoder::new(e.as_slice())).is_err());
}
