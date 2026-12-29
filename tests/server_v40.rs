#![cfg(all(
    feature = "server",
    feature = "blocking",
    feature = "protocol",
    target_os = "linux"
))]

use nfs::server::{LocalFileSystem, Server};
use nfs::v4::{blocking::Client, protocol as p};
use nfs::xdr::{Decode, Decoder, Encoder};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

struct Export(PathBuf);
impl Export {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "nfs-v40-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("file"), b"original").unwrap();
        Self(path)
    }
    fn serve(&self, delegations: bool) -> Server {
        Server::builder(LocalFileSystem::new(&self.0).unwrap())
            .root_squash(false)
            .delegations(delegations)
            .bind("127.0.0.1:0")
            .unwrap()
    }
}
impl Drop for Export {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn client(server: &Server, minor: u32, managed: bool) -> Client {
    Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .max_minor_version(minor)
        .managed_delegations(managed)
        .timeout(Some(Duration::from_secs(5)))
        .connect()
        .unwrap()
}
fn socket(server: &Server) -> TcpStream {
    let stream = TcpStream::connect(server.local_addr()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}
fn wire(xid: u32, operations: Vec<p::Operation>) -> Vec<u8> {
    let auth = nfs::AuthSys::current();
    let mut cred = Encoder::new();
    cred.write_u32(0);
    cred.write_string("v40-test", 255).unwrap();
    cred.write_u32(auth.uid);
    cred.write_u32(auth.gid);
    cred.write_array(&auth.gids, 16).unwrap();
    let mut e = Encoder::new();
    for value in [xid, 0, 2, 100003, 4, 1, 1] {
        e.write_u32(value);
    }
    e.write_opaque(cred.as_slice(), 400).unwrap();
    e.write_u32(0);
    e.write_u32(0);
    e.write_fixed_opaque(
        &nfs::xdr::to_bytes(&p::CompoundArgs {
            tag: "v40-test".into(),
            minor_version: 0,
            operations,
        })
        .unwrap(),
    );
    e.into_bytes()
}
fn send(stream: &mut TcpStream, bytes: &[u8]) -> Vec<u8> {
    stream
        .write_all(&(0x8000_0000 | bytes.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(bytes).unwrap();
    let mut reply = Vec::new();
    loop {
        let mut marker = [0; 4];
        stream.read_exact(&mut marker).unwrap();
        let marker = u32::from_be_bytes(marker);
        let length = (marker & 0x7fff_ffff) as usize;
        assert!(length <= 1024 * 1024);
        let start = reply.len();
        reply.resize(start + length, 0);
        stream.read_exact(&mut reply[start..]).unwrap();
        if marker >> 31 != 0 {
            return reply;
        }
    }
}
fn decoded(reply: &[u8]) -> p::CompoundResponse {
    let mut d = Decoder::new(reply);
    d.read_u32().unwrap();
    for expected in [1, 0, 0, 0, 0] {
        assert_eq!(d.read_u32().unwrap(), expected);
    }
    let response = p::CompoundResponse::decode(&mut d).unwrap();
    d.finish().unwrap();
    response
}
fn root() -> Vec<p::Operation> {
    vec![
        p::Operation::PutRootFh,
        p::Operation::Lookup("export".into()),
    ]
}

#[test]
fn minor_zero_client_reads_writes_and_conflicts_with_session_locks() {
    let export = Export::new();
    let server = export.serve(false);
    let mut zero = client(&server, 0, false);
    let mut session = client(&server, 2, false);
    assert_eq!(zero.minor_version(), 0);
    zero.write("/export/new", b"minor-zero").unwrap();
    assert_eq!(session.read("/export/new").unwrap(), b"minor-zero");
    let lock = zero.write_lock("/export/new", 2, 3).unwrap();
    assert!(session.write_lock("/export/new", 2, 3).is_err());
    zero.unlock(lock).unwrap();
    let lock = session.write_lock("/export/new", 2, 3).unwrap();
    session.unlock(lock).unwrap();
    zero.rename("/export/new", "/export/renamed").unwrap();
    zero.remove("/export/renamed").unwrap();
    zero.shutdown().unwrap();
    session.shutdown().unwrap();
    server.shutdown().unwrap();
}
#[test]
fn minor_zero_namespace_replay_is_cached_for_same_rpc_xid() {
    let export = Export::new();
    let server = export.serve(false);
    let mut stream = socket(&server);
    let mut create = root();
    create.push(p::Operation::Create(p::CreateArgs {
        kind: p::CreateKind::Directory,
        name: "created".into(),
        attrs: p::Fattr::empty(),
    }));
    let create = wire(50, create);
    let first = send(&mut stream, &create);
    assert_eq!(decoded(&first).status, p::Status::Ok);
    assert_eq!(send(&mut stream, &create), first);
    let mut remove = root();
    remove.push(p::Operation::Remove("created".into()));
    let remove = wire(51, remove);
    let first = send(&mut stream, &remove);
    assert_eq!(decoded(&first).status, p::Status::Ok);
    assert_eq!(send(&mut stream, &remove), first);
    drop(stream);
    let mut stream = socket(&server);
    assert_eq!(send(&mut stream, &remove), first);
    let mut fresh = remove;
    fresh[..4].copy_from_slice(&52u32.to_be_bytes());
    assert_eq!(decoded(&send(&mut stream, &fresh)).status, p::Status::NoEnt);
    drop(stream);
    server.shutdown().unwrap();
}
#[test]
fn minor_zero_open_owner_replay_survives_transport_reconnection() {
    let export = Export::new();
    let server = export.serve(false);
    let mut stream = socket(&server);
    let response = decoded(&send(
        &mut stream,
        &wire(
            1,
            vec![p::Operation::SetClientId(p::SetClientIdArgs {
                client: p::ClientOwner {
                    verifier: [1; 8],
                    owner_id: b"reconnect-client".to_vec(),
                },
                callback: p::CallbackClient {
                    program: 0,
                    location: p::NetAddr {
                        netid: "tcp".into(),
                        addr: "127.0.0.1.0.0".into(),
                    },
                },
                callback_ident: 0,
            })],
        ),
    ));
    let result = match &response.results[0] {
        p::OperationResult::SetClientId {
            result: Some(result),
            ..
        } => result.clone(),
        value => panic!("{value:?}"),
    };
    assert_eq!(
        decoded(&send(
            &mut stream,
            &wire(
                2,
                vec![p::Operation::SetClientIdConfirm(
                    p::SetClientIdConfirmArgs {
                        client_id: result.client_id,
                        verifier: result.verifier,
                    }
                )]
            )
        ))
        .status,
        p::Status::Ok
    );
    let mut open = root();
    open.push(p::Operation::Open(p::OpenArgs {
        seqid: 0,
        share_access: 1,
        share_deny: 0,
        owner: p::OpenOwner {
            client_id: result.client_id,
            owner: b"reconnect-owner".to_vec(),
        },
        openhow: p::OpenHow::NoCreate,
        claim: p::OpenClaim::Null("file".into()),
    }));
    open.push(p::Operation::GetFh);
    let before = decoded(&send(&mut stream, &wire(3, open.clone())));
    assert_eq!(before.status, p::Status::Ok);
    drop(stream);
    let mut stream = socket(&server);
    assert_eq!(decoded(&send(&mut stream, &wire(4, open))), before);
    drop(stream);
    server.shutdown().unwrap();
}
#[test]
fn minor_zero_callback_recalls_delegation_before_session_writer() {
    let export = Export::new();
    let server = export.serve(true);
    let mut reader = client(&server, 0, true);
    let mut writer = client(&server, 2, false);
    // The first OPEN confirms its owner. Later OPENs can receive a delegation
    // once the independent CB_NULL probe has established the callback route.
    let deadline = Instant::now() + Duration::from_secs(5);
    let grant = loop {
        if let Some(grant) = reader.request_read_delegation("/export/file").unwrap() {
            break grant;
        }
        assert!(
            Instant::now() < deadline,
            "v4.0 callback was never established"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    writer.write("/export/file", b"recalled").unwrap();
    assert!(grant.is_recalled());
    assert!(grant.is_returned());
    assert_eq!(reader.read("/export/file").unwrap(), b"recalled");
    reader.shutdown().unwrap();
    writer.shutdown().unwrap();
    server.shutdown().unwrap();
}
