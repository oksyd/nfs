//! A separate metadata/data-server wire fixture verifies complete layout I/O.
use crate::v4::proto::*;
use crate::xdr::{Decode, Decoder, Encode, Encoder};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

pub(crate) struct Cluster {
    pub addr: SocketAddr,
    state: Arc<State>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}
struct State {
    data: Mutex<Vec<u8>>,
    mirror: Mutex<Vec<u8>>,
    flex_fail_second: AtomicBool,
    reports: Mutex<Vec<(u8, u32)>>,
    events: Mutex<Vec<&'static str>>,
    next: AtomicU64,
    active: AtomicU64,
    ds_v41: bool,
    fail_write: bool,
    fail_commit: bool,
    holes: bool,
    dense: bool,
    pause_io: bool,
    io_started: AtomicBool,
    resume_io: AtomicBool,
    recall_write: bool,
    recall_sent: AtomicBool,
    recall_acknowledged: AtomicBool,
    backchannel: Mutex<Option<mpsc::Sender<mpsc::SyncSender<()>>>>,
    connections: Mutex<Vec<(SocketAddr, TcpStream)>>,
    source_ports: Mutex<Vec<u16>>,
    stop: Arc<AtomicBool>,
}
impl Cluster {
    pub fn start(fail_write: bool) -> Self {
        Self::start_with(fail_write, false, false, false, true, false, false)
    }
    #[cfg(feature = "tokio")]
    pub fn start_paused() -> Self {
        Self::start_with(false, true, false, false, true, false, false)
    }
    pub fn start_holes(dense: bool) -> Self {
        Self::start_with(false, false, false, true, dense, false, false)
    }
    pub fn start_commit_failure() -> Self {
        Self::start_with(false, false, true, false, true, false, false)
    }
    pub fn start_v41_data_server() -> Self {
        Self::start_with(false, false, false, false, true, true, false)
    }
    pub fn mirrored() -> Self {
        Self::start_with(false, false, false, false, false, false, false)
    }
    pub fn start_recalled_write() -> Self {
        Self::start_with(false, false, false, false, true, false, true)
    }
    fn start_with(
        fail_write: bool,
        pause_io: bool,
        fail_commit: bool,
        holes: bool,
        dense: bool,
        ds_v41: bool,
        recall_write: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(State {
            data: Mutex::new((0..512).map(|i| (i % 251) as u8).collect()),
            mirror: Mutex::new((0..512).map(|i| (i % 251) as u8).collect()),
            flex_fail_second: AtomicBool::new(false),
            reports: Mutex::default(),
            events: Mutex::new(Vec::new()),
            next: AtomicU64::new(1),
            active: AtomicU64::new(0),
            ds_v41,
            fail_write,
            fail_commit,
            holes,
            dense,
            pause_io,
            io_started: AtomicBool::new(false),
            resume_io: AtomicBool::new(false),
            recall_write,
            recall_sent: AtomicBool::new(false),
            recall_acknowledged: AtomicBool::new(false),
            backchannel: Mutex::new(None),
            connections: Mutex::new(Vec::new()),
            source_ports: Mutex::new(Vec::new()),
            stop: stop.clone(),
        });
        let stopped = stop.clone();
        let shared = state.clone();
        let worker = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !stopped.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let state = shared.clone();
                        state
                            .connections
                            .lock()
                            .unwrap()
                            .push((peer, stream.try_clone().unwrap()));
                        state.source_ports.lock().unwrap().push(peer.port());
                        state.active.fetch_add(1, Ordering::AcqRel);
                        workers.push(std::thread::spawn(move || {
                            let _connection = ActiveConnection {
                                state: state.clone(),
                                peer,
                            };
                            serve(stream, addr, state);
                        }));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    Err(err) => panic!("accept: {err}"),
                }
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            addr,
            state,
            stop,
            worker: Some(worker),
        }
    }
    pub fn mirror(&self) -> Vec<u8> {
        self.state.mirror.lock().unwrap().clone()
    }
    pub fn fail_second(&self) {
        self.state.flex_fail_second.store(true, Ordering::Release);
    }
    pub fn reports(&self) -> Vec<(u8, u32)> {
        self.state.reports.lock().unwrap().clone()
    }
    pub fn source_ports(&self) -> Vec<u16> {
        self.state.source_ports.lock().unwrap().clone()
    }
    pub fn contents(&self) -> Vec<u8> {
        self.state.data.lock().unwrap().clone()
    }
    #[cfg(feature = "tokio")]
    pub fn io_started(&self) -> bool {
        self.state.io_started.load(Ordering::Acquire)
    }
    #[cfg(feature = "tokio")]
    pub fn idle(&self) -> bool {
        self.state.active.load(Ordering::Acquire) == 0
    }
    #[cfg(feature = "tokio")]
    pub fn resume(&self) {
        self.state.resume_io.store(true, Ordering::Release);
    }
    #[cfg(feature = "tokio")]
    pub fn released(&self) -> bool {
        self.state.events.lock().unwrap().contains(&"layout_return")
    }
    pub fn writes(&self) -> usize {
        self.state
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| **e == "write")
            .count()
    }
    pub fn finish(mut self) {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap();
        let events = self.state.events.lock().unwrap();
        assert!(events.contains(&"layout_return"));
        if self.state.recall_write {
            assert!(self.state.recall_acknowledged.load(Ordering::Acquire));
            assert_eq!(
                events.iter().filter(|event| **event == "write").count(),
                1,
                "layout recall did not stop the next data WRITE"
            );
            let acknowledged = events
                .iter()
                .position(|event| *event == "recall_ack")
                .unwrap();
            let replied = events
                .iter()
                .position(|event| *event == "write_reply")
                .unwrap();
            assert!(
                acknowledged < replied,
                "WRITE completed before recall acknowledgement"
            );
        }
        if self.state.ds_v41 {
            assert!(events.contains(&"ds_version_fallback"));
        }
        if self.state.flex_fail_second.load(Ordering::Acquire) {
            assert!(!events.contains(&"layout_commit"));
            assert_eq!(events.iter().filter(|e| **e == "write").count(), 1);
        } else if self.state.fail_write {
            assert_eq!(events.iter().filter(|e| **e == "write").count(), 1);
        } else if self.state.fail_commit {
            assert!(
                !events.contains(&"layout_commit"),
                "uncommitted bytes were published to MDS"
            );
        } else if events.contains(&"write") {
            assert!(events.contains(&"layout_commit"));
            assert!(events.contains(&"commit"));
        }
    }
}
struct ActiveConnection {
    state: Arc<State>,
    peer: SocketAddr,
}
impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.state
            .connections
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|(peer, _)| *peer != self.peer);
        self.state.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.state.resume_io.store(true, Ordering::Release);
        if let Ok(connections) = self.state.connections.lock() {
            for (_, stream) in connections.iter() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn read_record(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut header = [0; 4];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
        Err(e) => panic!("RPC read: {e}"),
    };
    let mut bytes = vec![0; (u32::from_be_bytes(header) & 0x7fff_ffff) as usize];
    stream.read_exact(&mut bytes).unwrap();
    Some(bytes)
}
fn write_record(stream: &mut TcpStream, bytes: &[u8]) {
    stream
        .write_all(&(0x8000_0000 | bytes.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(bytes).unwrap();
}
fn stateid(n: u8) -> StateId {
    StateId {
        seqid: 1,
        other: [n; 12],
    }
}
fn serve(mut stream: TcpStream, addr: SocketAddr, state: Arc<State>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let id = state.next.fetch_add(1, Ordering::SeqCst);
    let session = [id as u8; 16];
    let mut ds = false;
    let mut opened = false;
    let mut layout = false;
    let mut flex = false;
    let mut handle = 99;
    let mut backchannel = None;
    'records: while let Some(bytes) = read_record(&mut stream) {
        let mut d = Decoder::new(&bytes);
        let xid = d.read_u32().unwrap();
        for n in [0, 2, NFS4_PROGRAM, NFS4_VERSION, 1] {
            assert_eq!(d.read_u32().unwrap(), n);
        }
        for _ in 0..2 {
            d.read_u32().unwrap();
            d.read_opaque(400).unwrap();
        }
        let tag = d.read_string(1024).unwrap();
        let minor = d.read_u32().unwrap();
        let count = d.read_u32().unwrap();
        let mut e = Encoder::new();
        for n in [xid, 1, 0, 0, 0, 0, 0] {
            e.write_u32(n);
        }
        e.write_string(&tag, 1024).unwrap();
        e.write_u32(count);
        let mut write_reply = false;
        for _ in 0..count {
            let op = OpCode::from_u32(d.read_u32().unwrap()).unwrap();
            e.write_u32(op.as_u32());
            e.write_u32(0);
            match op {
                OpCode::ExchangeId => {
                    d.read_fixed_opaque(8).unwrap();
                    d.read_opaque(1024).unwrap();
                    let flags = d.read_u32().unwrap();
                    ds = flags == EXCHGID4_FLAG_USE_PNFS_DS;
                    if ds && state.ds_v41 && minor == 2 {
                        let mut rejected = Encoder::new();
                        for n in [xid, 1, 0, 0, 0, 0, Status::MinorVersionMismatch.as_u32()] {
                            rejected.write_u32(n);
                        }
                        rejected.write_string(&tag, 1024).unwrap();
                        rejected.write_u32(0);
                        write_record(&mut stream, rejected.as_slice());
                        state.events.lock().unwrap().push("ds_version_fallback");
                        continue 'records;
                    }
                    assert_eq!(minor, if ds && state.ds_v41 { 1 } else { 2 });
                    assert_eq!(d.read_u32().unwrap(), 0);
                    assert_eq!(d.read_u32().unwrap(), 0);
                    e.write_u64(id);
                    e.write_u32(1);
                    e.write_u32(if ds {
                        EXCHGID4_FLAG_USE_PNFS_DS
                    } else {
                        EXCHGID4_FLAG_USE_NON_PNFS | EXCHGID4_FLAG_USE_PNFS_MDS
                    });
                    e.write_u32(0);
                    e.write_u64(0);
                    e.write_opaque(b"pnfs", 1024).unwrap();
                    e.write_opaque(b"pnfs", 1024).unwrap();
                    e.write_u32(0);
                }
                OpCode::CreateSession => {
                    assert_eq!(d.read_u64().unwrap(), id);
                    d.read_u32().unwrap();
                    d.read_u32().unwrap();
                    let fore = ChannelAttrs::decode(&mut d).unwrap();
                    let back = ChannelAttrs::decode(&mut d).unwrap();
                    d.read_u32().unwrap();
                    let auths = d.read_u32().unwrap();
                    for _ in 0..auths {
                        match d.read_u32().unwrap() {
                            0 => {}
                            1 => {
                                d.read_u32().unwrap();
                                d.read_string(255).unwrap();
                                d.read_u32().unwrap();
                                d.read_u32().unwrap();
                                d.read_array::<u32>(16).unwrap();
                            }
                            other => panic!("callback auth {other}"),
                        }
                    }
                    e.write_fixed_opaque(&session);
                    e.write_u32(1);
                    e.write_u32(0);
                    fore.encode(&mut e).unwrap();
                    back.encode(&mut e).unwrap();
                }
                OpCode::BindConnToSession => {
                    let sid: [u8; 16] = d.read_fixed_opaque(16).unwrap().try_into().unwrap();
                    assert_eq!(d.read_u32().unwrap(), 2);
                    assert!(!d.read_bool().unwrap());
                    e.write_fixed_opaque(&sid);
                    e.write_u32(2);
                    e.write_bool(false);
                    let (sender, receiver) = mpsc::channel();
                    *state.backchannel.lock().unwrap() = Some(sender);
                    backchannel = Some((sid, receiver));
                }
                OpCode::Sequence => {
                    let sid = d.read_fixed_opaque(16).unwrap();
                    let seq = d.read_u32().unwrap();
                    assert_eq!(d.read_u32().unwrap(), 0);
                    d.read_u32().unwrap();
                    d.read_bool().unwrap();
                    e.write_fixed_opaque(sid);
                    for n in [seq, 0, 0, 0, 0] {
                        e.write_u32(n);
                    }
                }
                OpCode::ReclaimComplete => {
                    assert!(!ds);
                    d.read_bool().unwrap();
                }
                OpCode::PutRootFh => {
                    handle = 99;
                }
                OpCode::PutFh => {
                    handle = FileHandle::decode(&mut d).unwrap().as_bytes()[0];
                }
                OpCode::GetFh => {
                    FileHandle::new(vec![handle])
                        .unwrap()
                        .encode(&mut e)
                        .unwrap();
                }
                OpCode::GetAttr => {
                    let attrs = Bitmap::decode(&mut d).unwrap();
                    assert!(attrs.contains(FATTR4_SIZE));
                    let mut values = Encoder::new();
                    values.write_u64(state.data.lock().unwrap().len() as u64);
                    Fattr {
                        attrmask: attrs,
                        attr_vals: values.into_bytes(),
                    }
                    .encode(&mut e)
                    .unwrap();
                }
                OpCode::Open => {
                    d.read_u32().unwrap();
                    d.read_u32().unwrap();
                    d.read_u32().unwrap();
                    assert_eq!(d.read_u64().unwrap(), id);
                    d.read_opaque(1024).unwrap();
                    assert_eq!(d.read_u32().unwrap(), 0);
                    assert_eq!(d.read_u32().unwrap(), 0);
                    assert_eq!(d.read_string(1024).unwrap(), "file");
                    opened = true;
                    stateid(2).encode(&mut e).unwrap();
                    e.write_bool(false);
                    e.write_u64(0);
                    e.write_u64(0);
                    for _ in 0..3 {
                        e.write_u32(0);
                    }
                }
                OpCode::LayoutGet => {
                    assert!(opened);
                    assert!(!layout);
                    d.read_bool().unwrap();
                    let kind = LayoutType::decode(&mut d).unwrap();
                    assert!(matches!(
                        kind,
                        LayoutType::NfsV4_1Files | LayoutType::FlexFiles
                    ));
                    flex = kind == LayoutType::FlexFiles;
                    d.read_u32().unwrap();
                    d.read_u64().unwrap();
                    d.read_u64().unwrap();
                    d.read_u64().unwrap();
                    assert_eq!(StateId::decode(&mut d).unwrap(), stateid(2));
                    d.read_u32().unwrap();
                    layout = true;
                    let mut body = Encoder::new();
                    if flex {
                        body.write_u64(0);
                        body.write_u32(2);
                        for n in 0..2u8 {
                            body.write_u32(1);
                            body.write_fixed_opaque(&[4 + n; 16]);
                            body.write_u32(10 - u32::from(n));
                            StateId {
                                seqid: 0,
                                other: [2; 12],
                            }
                            .encode(&mut body)
                            .unwrap();
                            body.write_u32(1);
                            FileHandle::new(vec![10 + n])
                                .unwrap()
                                .encode(&mut body)
                                .unwrap();
                            body.write_u32(0);
                            body.write_u32(0);
                        }
                        body.write_u32(0);
                        body.write_u32(0);
                    } else {
                        body.write_fixed_opaque(&[4; 16]);
                        body.write_u32(64 | u32::from(state.dense));
                        body.write_u32(0);
                        body.write_u64(0);
                        body.write_u32(if state.dense { 2 } else { 1 });
                        FileHandle::new(vec![10])
                            .unwrap()
                            .encode(&mut body)
                            .unwrap();
                        if state.dense {
                            FileHandle::new(vec![11])
                                .unwrap()
                                .encode(&mut body)
                                .unwrap();
                        }
                    }
                    e.write_bool(true);
                    stateid(3).encode(&mut e).unwrap();
                    e.write_u32(1);
                    Layout {
                        offset: 0,
                        length: u64::MAX,
                        iomode: LayoutIomode::ReadWrite,
                        content: LayoutContent {
                            layout_type: kind,
                            body: body.into_bytes(),
                        },
                    }
                    .encode(&mut e)
                    .unwrap();
                }
                OpCode::GetDeviceInfo => {
                    let id = d.read_fixed_opaque(16).unwrap()[0];
                    assert_eq!(d.read_u32().unwrap(), if flex { 4 } else { 1 });
                    d.read_u32().unwrap();
                    Bitmap::decode(&mut d).unwrap();
                    let mut body = Encoder::new();
                    if flex {
                        body.write_u32(1);
                    } else {
                        for n in [2, 0, 0, 1, 1] {
                            body.write_u32(n);
                        }
                    }
                    NetAddr {
                        netid: "tcp".into(),
                        addr: format!("127.0.0.1.{}.{}", addr.port() / 256, addr.port() % 256),
                    }
                    .encode(&mut body)
                    .unwrap();
                    if flex {
                        // Secondary mirror deliberately has a smaller WRITE limit.
                        for v in [1, 4, 2, 64, if id == 4 { 64 } else { 11 }, 1] {
                            body.write_u32(v);
                        }
                    }
                    e.write_u32(if flex { 4 } else { 1 });
                    e.write_opaque(body.as_slice(), 1 << 20).unwrap();
                    e.write_u32(0);
                }
                OpCode::Read | OpCode::Write => {
                    assert!(ds);
                    let stateid = StateId::decode(&mut d).unwrap();
                    assert_eq!(stateid.seqid, 0);
                    assert_eq!(stateid.other, [2; 12]);
                    let offset = d.read_u64().unwrap();
                    assert!((10..=11).contains(&handle));
                    // With sparse holes disabled, a sparse layout is our mirrored fixture.
                    let mirrored = !state.dense && !state.holes;
                    if mirrored
                        && ((op == OpCode::Read && handle == 10)
                            || (op == OpCode::Write
                                && handle == 11
                                && state.flex_fail_second.load(Ordering::Acquire)))
                    {
                        let mut reply = e.into_bytes();
                        reply[24..28].copy_from_slice(&Status::Io.as_u32().to_be_bytes());
                        let n = reply.len();
                        reply[n - 4..].copy_from_slice(&Status::Io.as_u32().to_be_bytes());
                        write_record(&mut stream, &reply);
                        continue 'records;
                    }
                    let storage = if mirrored && handle == 11 {
                        &state.mirror
                    } else {
                        &state.data
                    };
                    let logical = if state.dense {
                        ((offset / 64) * 2 + u64::from(handle - 10)) * 64 + offset % 64
                    } else {
                        offset
                    };
                    state.io_started.store(true, Ordering::Release);
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    while state.pause_io && !state.resume_io.load(Ordering::Acquire) {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "test did not resume pNFS I/O"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    if op == OpCode::Read {
                        let count = d.read_u32().unwrap() as usize;
                        assert!(mirrored || count as u64 <= 64 - offset % 64);
                        let data = storage.lock().unwrap();
                        let start = (logical as usize).min(data.len());
                        let end = (start + count).min(data.len());
                        if state.holes && logical < 128 {
                            e.write_bool(true);
                            e.write_opaque(&[], 1 << 20).unwrap();
                        } else {
                            e.write_bool(end == data.len());
                            e.write_opaque(&data[start..end], 1 << 20).unwrap();
                        }
                    } else {
                        assert_eq!(d.read_u32().unwrap(), 2);
                        let bytes = d.read_opaque(1 << 20).unwrap();
                        assert!(mirrored || bytes.len() as u64 <= 64 - offset % 64);
                        if state.recall_write {
                            assert!(
                                !state.recall_sent.swap(true, Ordering::AcqRel),
                                "WRITE was repeated or continued after layout recall"
                            );
                        }
                        state.events.lock().unwrap().push("write");
                        write_reply = true;
                        let mut data = storage.lock().unwrap();
                        let end = logical as usize + bytes.len();
                        if end > data.len() {
                            data.resize(end, 0);
                        }
                        data[logical as usize..end].copy_from_slice(bytes);
                        drop(data);
                        if state.recall_write {
                            let (acknowledge, received) = mpsc::sync_channel(1);
                            state
                                .backchannel
                                .lock()
                                .unwrap()
                                .as_ref()
                                .expect("layout I/O started before backchannel BIND")
                                .send(acknowledge)
                                .expect("backchannel closed before recall");
                            received.recv_timeout(Duration::from_secs(3))
                                .expect("client did not acknowledge the layout recall while WRITE was pending");
                        }
                        if state.fail_write {
                            return;
                        }
                        e.write_u32(bytes.len() as u32);
                        e.write_u32(0);
                        e.write_fixed_opaque(&[7; 8]);
                    }
                }
                OpCode::Commit => {
                    assert!(ds);
                    d.read_u64().unwrap();
                    d.read_u32().unwrap();
                    state.events.lock().unwrap().push("commit");
                    e.write_fixed_opaque(&[if state.fail_commit { 8 } else { 7 }; 8]);
                }
                OpCode::LayoutCommit => {
                    assert!(opened && layout);
                    d.read_u64().unwrap();
                    d.read_u64().unwrap();
                    assert!(!d.read_bool().unwrap());
                    let expected = if state.recall_write {
                        assert!(
                            state.recall_acknowledged.load(Ordering::Acquire),
                            "recalled stateid used before callback acknowledgement"
                        );
                        StateId {
                            seqid: 2,
                            other: [3; 12],
                        }
                    } else {
                        stateid(3)
                    };
                    assert_eq!(StateId::decode(&mut d).unwrap(), expected);
                    assert!(d.read_bool().unwrap());
                    d.read_u64().unwrap();
                    assert!(!d.read_bool().unwrap());
                    assert_eq!(d.read_u32().unwrap(), if flex { 4 } else { 1 });
                    assert!(d.read_opaque(1024).unwrap().is_empty());
                    e.write_bool(false);
                    state.events.lock().unwrap().push("layout_commit");
                }
                OpCode::LayoutReturn => {
                    assert!(opened && layout);
                    assert!(!d.read_bool().unwrap());
                    assert_eq!(d.read_u32().unwrap(), if flex { 4 } else { 1 });
                    assert_eq!(d.read_u32().unwrap(), 3);
                    assert_eq!(d.read_u32().unwrap(), 1);
                    d.read_u64().unwrap();
                    d.read_u64().unwrap();
                    let expected = if state.recall_write {
                        assert!(
                            state.recall_acknowledged.load(Ordering::Acquire),
                            "recalled stateid used before callback acknowledgement"
                        );
                        StateId {
                            seqid: 2,
                            other: [3; 12],
                        }
                    } else {
                        stateid(3)
                    };
                    assert_eq!(StateId::decode(&mut d).unwrap(), expected);
                    let report = d.read_opaque(1024).unwrap();
                    if flex {
                        let mut errors = Decoder::new(report);
                        for _ in 0..errors.read_u32().unwrap() {
                            errors.read_u64().unwrap();
                            errors.read_u64().unwrap();
                            assert_eq!(StateId::decode(&mut errors).unwrap(), stateid(3));
                            assert_eq!(errors.read_u32().unwrap(), 1);
                            let device = errors.read_fixed_opaque(16).unwrap()[0];
                            assert_eq!(errors.read_u32().unwrap(), Status::Io.as_u32());
                            state
                                .reports
                                .lock()
                                .unwrap()
                                .push((device, errors.read_u32().unwrap()));
                        }
                        assert_eq!(errors.read_u32().unwrap(), 0);
                        errors.finish().unwrap();
                    }
                    layout = false;
                    e.write_bool(false);
                    state.events.lock().unwrap().push("layout_return");
                }
                OpCode::Close => {
                    assert!(opened && !layout);
                    d.read_u32().unwrap();
                    StateId::decode(&mut d).unwrap().encode(&mut e).unwrap();
                    opened = false;
                }
                OpCode::DestroySession => {
                    d.read_fixed_opaque(16).unwrap();
                    assert!(!opened && !layout);
                }
                OpCode::DestroyClientId => {
                    assert_eq!(d.read_u64().unwrap(), id);
                    assert!(!opened && !layout);
                }
                other => panic!("unexpected pNFS operation {other:?}"),
            }
        }
        d.finish().unwrap();
        write_record(&mut stream, e.as_slice());
        if write_reply {
            state.events.lock().unwrap().push("write_reply");
        }
        if let Some((session, receiver)) = backchannel.take() {
            serve_backchannel(stream, session, minor, state, receiver);
            return;
        }
    }
}

fn serve_backchannel(
    mut stream: TcpStream,
    session: SessionId,
    minor: u32,
    state: Arc<State>,
    receiver: mpsc::Receiver<mpsc::SyncSender<()>>,
) {
    while !state.stop.load(Ordering::Acquire) {
        let acknowledge = match receiver.recv_timeout(Duration::from_millis(20)) {
            Ok(acknowledge) => acknowledge,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                stream
                    .set_read_timeout(Some(Duration::from_millis(10)))
                    .unwrap();
                match stream.peek(&mut [0; 1]) {
                    Ok(0) => return,
                    Ok(_) => panic!("unexpected unsolicited backchannel record"),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => return,
                }
            }
        };
        let xid = 0x5245_4341;
        let mut request = Encoder::new();
        for word in [
            xid,
            0,
            2,
            crate::v4::callback::CALLBACK_PROGRAM,
            1,
            1,
            0,
            0,
            0,
            0,
        ] {
            request.write_u32(word);
        }
        request.write_string("layout-recall", 1024).unwrap();
        request.write_u32(minor);
        request.write_u32(0);
        request.write_u32(2);
        request.write_u32(11); // CB_SEQUENCE
        request.write_fixed_opaque(&session);
        for word in [1, 0, 0, 1, 0] {
            request.write_u32(word);
        }
        request.write_u32(5); // CB_LAYOUTRECALL
        request.write_u32(LayoutType::NfsV4_1Files.as_u32());
        request.write_u32(LayoutIomode::ReadWrite.as_u32());
        request.write_bool(false);
        request.write_u32(1); // LAYOUTRECALL4_FILE
        FileHandle::new(vec![99])
            .unwrap()
            .encode(&mut request)
            .unwrap();
        request.write_u64(0);
        request.write_u64(u64::MAX);
        StateId {
            seqid: 2,
            other: [3; 12],
        }
        .encode(&mut request)
        .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write_record(&mut stream, request.as_slice());
        let reply =
            read_record(&mut stream).expect("client closed callback before recall acknowledgement");
        let payload = crate::rpc::decode_reply(xid, &reply).unwrap();
        let mut result = Decoder::new(&payload);
        assert_eq!(result.read_u32().unwrap(), Status::Ok.as_u32());
        assert_eq!(result.read_string(1024).unwrap(), "layout-recall");
        assert_eq!(result.read_u32().unwrap(), 2);
        assert_eq!(result.read_u32().unwrap(), 11);
        assert_eq!(result.read_u32().unwrap(), Status::Ok.as_u32());
        assert_eq!(result.read_fixed_opaque(16).unwrap(), session);
        for expected in [1, 0, 0, 0] {
            assert_eq!(result.read_u32().unwrap(), expected);
        }
        assert_eq!(result.read_u32().unwrap(), 5);
        assert_eq!(result.read_u32().unwrap(), Status::Ok.as_u32());
        result.finish().unwrap();
        state.events.lock().unwrap().push("recall_ack");
        state.recall_acknowledged.store(true, Ordering::Release);
        acknowledge
            .send(())
            .expect("data-server WRITE stopped waiting for recall acknowledgement");
    }
}
