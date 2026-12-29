use super::*;
use crate::server::{LocalFileSystem, Server};
use crate::v4::proto as p;
use crate::xdr::{Decode, Encode};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

#[test]
#[ignore = "subprocess helper for distributed pNFS integration"]
fn node_process() {
    let Some(base) = std::env::var_os("NFS_DIST_NODE_ROOT") else {
        return;
    };
    let base = PathBuf::from(base);
    let role = std::env::var("NFS_DIST_NODE_ROLE").unwrap();
    let config = if role == "mds" {
        let addresses = std::env::var("NFS_DIST_DS_ADDRESSES").unwrap();
        Config::metadata(
            base.join("control"),
            addresses
                .split(',')
                .enumerate()
                .map(|(i, address)| DataServer {
                    id: [(i + 1) as u8; 16],
                    address: address.parse().unwrap(),
                })
                .collect(),
        )
    } else {
        Config::data(base.join("control"), [role.parse::<u8>().unwrap(); 16])
    };
    let mirrors = if role == "mds" && base.join("mirrored").exists() {
        2
    } else {
        1
    };
    let server = Server::builder(LocalFileSystem::new(base.join("files")).unwrap())
        .flex_mirrors(mirrors)
        .root_squash(false)
        .distributed_pnfs(config)
        .request_timeout(Duration::from_secs(30))
        .bind(std::env::var("NFS_DIST_LISTEN").unwrap_or_else(|_| "127.0.0.1:0".into()))
        .unwrap();
    std::fs::write(
        base.join(format!("ready-{role}")),
        server.local_addr().to_string(),
    )
    .unwrap();
    loop {
        std::thread::sleep(Duration::from_millis(100));
    }
}
struct NodeProcess {
    child: Child,
    address: SocketAddr,
}
impl NodeProcess {
    fn start(base: &Path, role: &str, addresses: &[SocketAddr]) -> Self {
        Self::start_at(base, role, addresses, "127.0.0.1:0".parse().unwrap())
    }
    fn start_at(base: &Path, role: &str, addresses: &[SocketAddr], listen: SocketAddr) -> Self {
        let ready = base.join(format!("ready-{role}"));
        let _ = std::fs::remove_file(&ready);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "server::distributed::linux::tests::node_process",
                "--nocapture",
            ])
            .env("NFS_DIST_NODE_ROOT", base)
            .env("NFS_DIST_NODE_ROLE", role)
            .env("NFS_DIST_LISTEN", listen.to_string())
            .env(
                "NFS_DIST_DS_ADDRESSES",
                addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut result = Self {
            child,
            address: "127.0.0.1:0".parse().unwrap(),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(text) = std::fs::read_to_string(&ready)
                && let Ok(address) = text.parse()
            {
                result.address = address;
                return result;
            }
            assert!(
                result.child.try_wait().unwrap().is_none(),
                "{role} child exited before ready"
            );
            assert!(Instant::now() < deadline, "{role} startup timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for NodeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
struct Tree(PathBuf);
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Recall {
    state: Mutex<(Option<p::StateId>, bool)>,
}
impl crate::v4::callback::CallbackHandler for Recall {
    fn layout_recall(
        &self,
        _: p::LayoutType,
        _: p::LayoutIomode,
        _: bool,
        recall: crate::v4::callback::LayoutRecall,
    ) -> p::Status {
        if let crate::v4::callback::LayoutRecall::File { stateid, .. } = recall {
            self.state.lock().unwrap().0 = Some(stateid);
            p::Status::Ok
        } else {
            p::Status::NoMatchingLayout
        }
    }
    fn reply_sent(&self) {
        self.state.lock().unwrap().1 = true;
    }
}
impl Recall {
    fn wait(&self) -> p::StateId {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let state = self.state.lock().unwrap();
            if let (Some(id), true) = *state {
                return id;
            }
            drop(state);
            assert!(Instant::now() < deadline, "layout recall callback missing");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

struct Session {
    stream: TcpStream,
    client: u64,
    session: [u8; 16],
    sequence: u32,
    xid: u32,
    uid: u32,
}
impl Session {
    fn connect(address: SocketAddr, owner: &[u8], uid: u32, ds: bool) -> Self {
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut result = Self {
            stream,
            client: 0,
            session: [0; 16],
            sequence: 0,
            xid: 0,
            uid,
        };
        let exchange = result.direct(vec![p::Operation::ExchangeId(p::ExchangeIdArgs {
            client_owner: p::ClientOwner {
                owner_id: owner.to_vec(),
                verifier: [3; 8],
            },
            flags: if ds { 0x40000 } else { 0x20000 },
        })]);
        assert_eq!(exchange.status, p::Status::Ok, "{exchange:?}");
        result.client = match &exchange.results[0] {
            p::OperationResult::ExchangeId {
                result: Some(value),
                ..
            } => value.client_id,
            value => panic!("{value:?}"),
        };
        let create = result.direct(vec![p::Operation::CreateSession(p::CreateSessionArgs {
            client_id: result.client,
            sequence_id: 1,
            flags: 0,
            fore_channel_attrs: p::ChannelAttrs::fore_channel_default(),
            back_channel_attrs: p::ChannelAttrs::back_channel_disabled(),
            callback_program: if ds {
                0
            } else {
                crate::v4::callback::CALLBACK_PROGRAM
            },
            callback_sec_parms: vec![p::CallbackSecParms::AuthSys(crate::AuthSys::default())],
        })]);
        result.session = match &create.results[0] {
            p::OperationResult::CreateSession {
                result: Some(value),
                ..
            } => value.session_id,
            value => panic!("{value:?}"),
        };
        result
    }
    fn direct(&mut self, operations: Vec<p::Operation>) -> p::CompoundResponse {
        self.xid += 1;
        let mut auth = Encoder::new();
        auth.write_u32(0);
        auth.write_string("dist-test", 255).unwrap();
        auth.write_u32(self.uid);
        auth.write_u32(0);
        auth.write_u32(0);
        let mut call = Encoder::new();
        for value in [self.xid, 0, 2, 100003, 4, 1, 1] {
            call.write_u32(value);
        }
        call.write_opaque(auth.as_slice(), 400).unwrap();
        call.write_u32(0);
        call.write_u32(0);
        p::CompoundArgs {
            tag: String::new(),
            minor_version: 2,
            operations,
        }
        .encode(&mut call)
        .unwrap();
        self.stream
            .write_all(&(0x8000_0000 | call.as_slice().len() as u32).to_be_bytes())
            .unwrap();
        self.stream.write_all(call.as_slice()).unwrap();
        let mut marker = [0; 4];
        self.stream.read_exact(&mut marker).unwrap();
        let mut bytes = vec![0; (u32::from_be_bytes(marker) & 0x7fff_ffff) as usize];
        self.stream.read_exact(&mut bytes).unwrap();
        let mut d = Decoder::new(&bytes);
        assert_eq!(d.read_u32().unwrap(), self.xid);
        assert_eq!(d.read_u32().unwrap(), 1);
        assert_eq!(d.read_u32().unwrap(), 0);
        d.read_u32().unwrap();
        d.read_opaque(400).unwrap();
        assert_eq!(d.read_u32().unwrap(), 0);
        let result = p::CompoundResponse::decode(&mut d).unwrap();
        d.finish().unwrap();
        result
    }
    fn call(&mut self, operations: Vec<p::Operation>) -> p::CompoundResponse {
        self.sequence += 1;
        let mut ops = vec![p::Operation::Sequence(p::SequenceArgs {
            session_id: self.session,
            sequence_id: self.sequence,
            slot_id: 0,
            highest_slot_id: 0,
            cache_this: true,
        })];
        ops.extend(operations);
        self.direct(ops)
    }
    fn open(&mut self) -> (p::FileHandle, p::StateId) {
        let response = self.call(vec![
            p::Operation::PutRootFh,
            p::Operation::Lookup("export".into()),
            p::Operation::Open(p::OpenArgs {
                seqid: 0,
                share_access: 3,
                share_deny: 0,
                owner: p::OpenOwner {
                    client_id: self.client,
                    owner: b"open".to_vec(),
                },
                openhow: p::OpenHow::NoCreate,
                claim: p::OpenClaim::Null("file".into()),
            }),
            p::Operation::GetFh,
        ]);
        assert_eq!(response.status, p::Status::Ok, "{response:?}");
        let stateid = response
            .results
            .iter()
            .find_map(|value| match value {
                p::OperationResult::Open {
                    result: Some(value),
                    ..
                } => Some(value.stateid),
                _ => None,
            })
            .unwrap();
        let handle = response
            .results
            .iter()
            .find_map(|value| match value {
                p::OperationResult::GetFh {
                    handle: Some(value),
                    ..
                } => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        (handle, stateid)
    }
    fn layout(&mut self, handle: &p::FileHandle, stateid: p::StateId) -> p::LayoutGetResult {
        self.layout_type(handle, stateid, p::LayoutType::NfsV4_1Files)
    }
    fn layout_type(
        &mut self,
        handle: &p::FileHandle,
        stateid: p::StateId,
        layout_type: p::LayoutType,
    ) -> p::LayoutGetResult {
        let response = self.call(vec![
            p::Operation::PutFh(handle.clone()),
            p::Operation::LayoutGet(p::LayoutGetArgs {
                signal_layout_avail: false,
                layout_type,
                iomode: p::LayoutIomode::ReadWrite,
                offset: 0,
                length: u64::MAX,
                min_length: 1,
                stateid,
                max_count: 8192,
            }),
        ]);
        assert_eq!(response.status, p::Status::Ok, "{response:?}");
        match response.results.last().unwrap() {
            p::OperationResult::LayoutGet {
                result: Some(value),
                ..
            } => value.clone(),
            value => panic!("{value:?}"),
        }
    }
    fn read(
        &mut self,
        handle: &p::FileHandle,
        mut stateid: p::StateId,
        offset: u64,
    ) -> p::CompoundResponse {
        stateid.seqid = 0;
        self.call(vec![
            p::Operation::PutFh(handle.clone()),
            p::Operation::Read {
                stateid,
                offset,
                count: 8,
            },
        ])
    }
    fn write(
        &mut self,
        handle: &p::FileHandle,
        mut stateid: p::StateId,
        offset: u64,
        data: &[u8],
    ) -> p::CompoundResponse {
        stateid.seqid = 0;
        self.call(vec![
            p::Operation::PutFh(handle.clone()),
            p::Operation::Write {
                stateid,
                offset,
                stable: p::StableHow::FileSync,
                data: data.to_vec(),
            },
        ])
    }
}

// Independently decode RFC 8435's ff_layout4, including the DS stateid
// and handle for each advertised data protocol.
fn flex_servers(
    layout: &p::LayoutGetResult,
    stripes: usize,
) -> Vec<(p::DeviceId, p::FileHandle, p::StateId)> {
    assert_eq!(layout.layouts.len(), 1);
    let content = &layout.layouts[0].content;
    assert_eq!(content.layout_type, p::LayoutType::FlexFiles);
    let mut d = Decoder::new(&content.body);
    assert_eq!(d.read_u64().unwrap(), if stripes == 1 { 0 } else { 65536 });
    assert_eq!(d.read_u32().unwrap(), 1); // mirrors
    assert_eq!(d.read_u32().unwrap() as usize, stripes);
    let mut result = Vec::new();
    for _ in 0..stripes {
        let device = p::DeviceId::decode(&mut d).unwrap();
        d.read_u32().unwrap(); // efficiency
        let state = p::StateId::decode(&mut d).unwrap();
        assert_eq!(state.seqid, 0);
        assert_ne!(state.other, layout.stateid.other);
        assert_eq!(d.read_u32().unwrap(), 2);
        let handle = p::FileHandle::decode(&mut d).unwrap();
        assert_eq!(p::FileHandle::decode(&mut d).unwrap(), handle);
        d.read_string(255).unwrap();
        d.read_string(255).unwrap();
        result.push((device, handle, state));
    }
    assert_eq!(d.read_u32().unwrap(), 0);
    d.read_u32().unwrap();
    d.finish().unwrap();
    result
}

#[test]
fn colocated_flex_io_uses_current_open_and_keeps_layout_types_separate() {
    let path = std::env::temp_dir().join(format!("nfs-flex-{}", hex(&random().unwrap())));
    std::fs::create_dir(&path).unwrap();
    let _tree = Tree(path.clone());
    std::fs::write(path.join("file"), b"old data").unwrap();
    let server = Server::builder(LocalFileSystem::new(&path).unwrap())
        .root_squash(false)
        .pnfs(true)
        .bind("127.0.0.1:0")
        .unwrap();
    let address = server.local_addr();
    let mut session = Session::connect(
        address,
        b"flex-colocated",
        crate::AuthSys::current().uid,
        false,
    );
    let (fh, open) = session.open();
    let layout = session.layout_type(&fh, open, p::LayoutType::FlexFiles);
    let servers = flex_servers(&layout, 1);
    let (device, data_handle, authority) = &servers[0];
    assert_eq!(authority.other, open.other);
    let info = session.call(vec![p::Operation::GetDeviceInfo(p::GetDeviceInfoArgs {
        device_id: *device,
        layout_type: p::LayoutType::FlexFiles,
        max_count: 8192,
        notify_types: p::Bitmap::empty(),
    })]);
    let Some(p::OperationResult::GetDeviceInfo {
        result: Some(info), ..
    }) = info.results.last()
    else {
        panic!("{info:?}")
    };
    let mut d = Decoder::new(&info.device_addr.body);
    assert_eq!(d.read_u32().unwrap(), 1);
    let net = p::NetAddr::decode(&mut d).unwrap();
    assert_eq!(net.netid, "tcp");
    assert_eq!(
        net.addr,
        format!(
            "127.0.0.1.{}.{}",
            address.port() / 256,
            address.port() % 256
        )
    );
    assert_eq!(d.read_u32().unwrap(), 2);
    for minor in [2, 1] {
        assert_eq!(d.read_u32().unwrap(), 4);
        assert_eq!(d.read_u32().unwrap(), minor);
        assert_eq!(d.read_u32().unwrap(), 1024 * 1024);
        assert_eq!(d.read_u32().unwrap(), 1024 * 1024);
        assert!(d.read_bool().unwrap());
    }
    d.finish().unwrap();
    assert_eq!(
        session.read(data_handle, *authority, 0).status,
        p::Status::Ok
    );
    assert_eq!(
        session
            .write(data_handle, *authority, 0, b"flexfile")
            .status,
        p::Status::Ok
    );
    assert_eq!(std::fs::read(path.join("file")).unwrap(), b"flexfile");
    let commit = |layout_type| {
        p::Operation::LayoutCommit(p::LayoutCommitArgs {
            offset: 0,
            length: 8,
            reclaim: false,
            stateid: layout.stateid,
            last_write_offset: Some(7),
            time_modify: None,
            layout_update: p::LayoutUpdate {
                layout_type,
                body: vec![],
            },
        })
    };
    assert_eq!(
        session
            .call(vec![
                p::Operation::PutFh(fh.clone()),
                commit(p::LayoutType::NfsV4_1Files)
            ])
            .status,
        p::Status::BadLayout
    );
    assert_eq!(
        session
            .call(vec![
                p::Operation::PutFh(fh.clone()),
                commit(p::LayoutType::FlexFiles)
            ])
            .status,
        p::Status::Ok
    );
    let ret = |body| {
        p::Operation::LayoutReturn(p::LayoutReturnArgs {
            reclaim: false,
            layout_type: p::LayoutType::FlexFiles,
            iomode: p::LayoutIomode::Any,
            layout_return: p::LayoutReturn::File(p::LayoutReturnFile {
                offset: 0,
                length: u64::MAX,
                stateid: layout.stateid,
                body,
            }),
        })
    };
    // One missing report array must fail without changing state.
    assert_eq!(
        session
            .call(vec![p::Operation::PutFh(fh.clone()), ret(vec![0; 4])])
            .status,
        p::Status::BadXdr
    );
    assert_eq!(
        session
            .call(vec![p::Operation::PutFh(fh.clone()), ret(vec![0; 8])])
            .status,
        p::Status::Ok
    );
    assert_eq!(
        session
            .call(vec![
                p::Operation::PutFh(fh),
                p::Operation::Close {
                    seqid: 0,
                    stateid: open
                }
            ])
            .status,
        p::Status::Ok
    );
    assert_ne!(
        session.read(data_handle, *authority, 0).status,
        p::Status::Ok
    );
    drop(session);
    server.shutdown().unwrap();
}

#[test]
#[ignore = "requires Linux CAP_DAC_READ_SEARCH and a native-handle-capable filesystem; run with NFS_DISTRIBUTED_TEST_ROOT on tmpfs"]
fn independent_processes_enforce_identity_stripes_revoke_expiry_and_restart() {
    let root = std::env::var_os("NFS_DISTRIBUTED_TEST_ROOT")
        .expect("explicit native-handle test filesystem required");
    let path = PathBuf::from(root).join(format!(
        "nfs-distributed-{}-{}",
        std::process::id(),
        hex(&random().unwrap())
    ));
    std::fs::create_dir(&path).unwrap();
    let _tree = Tree(path.clone());
    std::fs::create_dir(path.join("files")).unwrap();
    let payload: Vec<u8> = (0..200_000).map(|n| (n % 251) as u8).collect();
    std::fs::write(path.join("files/file"), &payload).unwrap();
    let ds1 = NodeProcess::start(&path, "1", &[]);
    let ds2 = NodeProcess::start(&path, "2", &[]);
    let addresses = [ds1.address, ds2.address];
    let mds_process = NodeProcess::start(&path, "mds", &addresses);
    // High-level client crosses stripe boundaries and separate OS processes.
    let mut high = crate::v4::blocking::Client::builder("127.0.0.1")
        .port(mds_process.address.port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(10)))
        .connect()
        .unwrap();
    assert_eq!(
        high.read_pnfs_range("/export/file", 7, 180_000).unwrap(),
        payload[7..180_007]
    );
    assert_eq!(
        high.read_pnfs_range_with_layout("/export/file", 7, 180_000, p::LayoutType::FlexFiles)
            .unwrap(),
        payload[7..180_007]
    );
    high.write_pnfs_at_with_layout(
        "/export/file",
        65_532,
        b"flex stripes!",
        p::LayoutType::FlexFiles,
    )
    .unwrap();
    assert_eq!(
        &std::fs::read(path.join("files/file")).unwrap()[65_532..65_545],
        b"flex stripes!"
    );
    high.write_pnfs_at("/export/file", 65_532, b"two DS writes")
        .unwrap();
    assert_eq!(
        &std::fs::read(path.join("files/file")).unwrap()[65_532..65_545],
        b"two DS writes"
    );
    let first_page = high
        .list_device_page_limited(p::LayoutType::FlexFiles, None, 1)
        .unwrap();
    assert!(!first_page.is_eof());
    let second_page = high
        .list_device_page_limited(p::LayoutType::FlexFiles, first_page.next_cursor, 1)
        .unwrap();
    assert!(second_page.is_eof());
    let mut flex = Session::connect(mds_process.address, b"flex-distributed", 0, false);
    let (flex_fh, flex_open) = flex.open();
    let flex_layout = flex.layout_type(&flex_fh, flex_open, p::LayoutType::FlexFiles);
    let stripes = flex_servers(&flex_layout, 2);
    assert_eq!(
        [stripes[0].0, stripes[1].0],
        [first_page.device_ids[0], second_page.device_ids[0]]
    );
    let mut first_flex = Session::connect(ds1.address, b"flex-distributed", 0, true);
    let mut second_flex = Session::connect(ds2.address, b"flex-distributed", 0, true);
    assert_eq!(
        first_flex.read(&stripes[0].1, stripes[0].2, 0).status,
        p::Status::Ok
    );
    assert_eq!(
        second_flex
            .write(&stripes[1].1, stripes[1].2, 66000, b"flex")
            .status,
        p::Status::Ok
    );
    assert_eq!(
        &std::fs::read(path.join("files/file")).unwrap()[66000..66004],
        b"flex"
    );
    assert_ne!(
        first_flex.read(&stripes[0].1, stripes[0].2, 66000).status,
        p::Status::Ok
    );
    assert_eq!(
        flex.call(vec![p::Operation::LayoutReturn(p::LayoutReturnArgs {
            reclaim: false,
            layout_type: p::LayoutType::FlexFiles,
            iomode: p::LayoutIomode::Any,
            layout_return: p::LayoutReturn::All,
        })])
        .status,
        p::Status::Ok
    );
    assert_ne!(
        second_flex.read(&stripes[1].1, stripes[1].2, 66000).status,
        p::Status::Ok
    );
    assert_eq!(
        flex.call(vec![
            p::Operation::PutFh(flex_fh),
            p::Operation::Close {
                seqid: 0,
                stateid: flex_open
            }
        ])
        .status,
        p::Status::Ok
    );
    high.shutdown().unwrap();
    // A missing DS cannot acknowledge a newly granted OPEN descriptor. The
    // MDS refuses the layout, then retries successfully after that DS restarts.
    let ds2_address = ds2.address;
    drop(ds2);
    let mut outage_client = Session::connect(mds_process.address, b"ds-restart", 0, false);
    let (outage_fh, outage_state) = outage_client.open();
    let failed = outage_client.call(vec![
        p::Operation::PutFh(outage_fh.clone()),
        p::Operation::LayoutGet(p::LayoutGetArgs {
            signal_layout_avail: false,
            layout_type: p::LayoutType::NfsV4_1Files,
            iomode: p::LayoutIomode::ReadWrite,
            offset: 0,
            length: u64::MAX,
            min_length: 1,
            stateid: outage_state,
            max_count: 8192,
        }),
    ]);
    assert_eq!(
        failed.status,
        p::Status::Delay,
        "unavailable DS must not fabricate a layout ACK"
    );
    let ds2 = NodeProcess::start_at(&path, "2", &[], ds2_address);
    let restored_layout = outage_client.layout(&outage_fh, outage_state);
    let restored_handle = crate::v4::pnfs::FileLayout::decode(&restored_layout.layouts[0].content)
        .unwrap()
        .file_handles[0]
        .clone();
    let mut restored_ds = Session::connect(ds1.address, b"ds-restart", 0, true);
    assert_eq!(
        restored_ds.read(&restored_handle, outage_state, 0).status,
        p::Status::Ok
    );
    let closed = outage_client.call(vec![
        p::Operation::PutFh(outage_fh),
        p::Operation::Close {
            seqid: 0,
            stateid: outage_state,
        },
    ]);
    assert_eq!(closed.status, p::Status::Ok);
    assert_eq!(
        restored_ds.read(&restored_handle, outage_state, 0).status,
        p::Status::BadStateId
    );
    drop(outage_client);
    let mut mds = Session::connect(mds_process.address, b"authorized", 0, false);
    let (handle, open) = mds.open();
    let layout = mds.layout(&handle, open);
    let decoded = crate::v4::pnfs::FileLayout::decode(&layout.layouts[0].content).unwrap();
    let ds_handle = decoded.file_handles[0].clone();
    std::fs::create_dir(path.join("different-root")).unwrap();
    let wrong_root = Runtime::new(
        Arc::new(LocalFileSystem::new(path.join("different-root")).unwrap()),
        Config::data(path.join("control"), [9; 16]),
    )
    .unwrap();
    assert_eq!(
        wrong_root.resolve(
            ds_handle.as_bytes(),
            &Identity {
                principal: None,
                service: None,
                owner: b"authorized".to_vec(),
                verifier: [3; 8],
                uid: 0
            }
        ),
        Err(NfsStatus::Xdev)
    );
    drop(wrong_root);
    let mut first = Session::connect(ds1.address, b"authorized", 0, true);
    let mut second = Session::connect(ds2.address, b"authorized", 0, true);
    assert_eq!(first.read(&ds_handle, open, 0).status, p::Status::Ok);
    assert_eq!(second.read(&ds_handle, open, 65_536).status, p::Status::Ok);
    assert_eq!(
        second.read(&ds_handle, open, 0).status,
        p::Status::PnfsIoHole
    );
    assert_eq!(
        first.call(vec![p::Operation::PutRootFh]).status,
        p::Status::NotSupported
    );
    let mut v3 = TcpStream::connect(ds1.address).unwrap();
    v3.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut request = Encoder::new();
    for value in [77, 0, 2, 100003, 3, 0, 0, 0, 0, 0] {
        request.write_u32(value);
    }
    v3.write_all(&(0x8000_0000 | request.as_slice().len() as u32).to_be_bytes())
        .unwrap();
    v3.write_all(request.as_slice()).unwrap();
    let mut marker = [0; 4];
    v3.read_exact(&mut marker).unwrap();
    let mut response = vec![0; (u32::from_be_bytes(marker) & 0x7fff_ffff) as usize];
    v3.read_exact(&mut response).unwrap();
    let mut response = Decoder::new(&response);
    for value in [77, 1, 0, 0, 0, 2, 4, 4] {
        assert_eq!(response.read_u32().unwrap(), value);
    }
    response.finish().unwrap();
    let forged = p::FileHandle::new(vec![0; 24]).unwrap();
    assert_eq!(
        first.call(vec![p::Operation::PutFh(forged)]).status,
        p::Status::BadHandle
    );
    let mut wrong = Session::connect(ds1.address, b"another-client", 0, true);
    assert_eq!(wrong.read(&ds_handle, open, 0).status, p::Status::Access);
    let mut wrong_uid = Session::connect(ds1.address, b"uid-attacker", 1234, true);
    assert_eq!(
        wrong_uid.read(&ds_handle, open, 0).status,
        p::Status::Access
    );
    assert_eq!(
        first
            .call(vec![
                p::Operation::PutFh(ds_handle.clone()),
                p::Operation::Read {
                    stateid: open,
                    offset: 0,
                    count: 8
                }
            ])
            .status,
        p::Status::BadStateId
    );
    // Expire the private lease record under the same distributed exclusion lock.
    let gate = private_file(&path.join("control/gate"), false).unwrap();
    lock(&gate, libc::LOCK_EX).unwrap();
    let token: [u8; 16] = ds_handle.as_bytes()[8..].try_into().unwrap();
    let grant_path = path.join("control").join(grant_name(&token));
    let original = read(&grant_path).unwrap();
    let mut expired = original.clone();
    let mut d = Decoder::new(&original);
    d.read_fixed_opaque(24).unwrap();
    d.read_opaque(1024).unwrap();
    d.read_fixed_opaque(24).unwrap();
    d.read_opaque(1024).unwrap();
    d.read_fixed_opaque(12).unwrap();
    let position = d.position();
    expired[position..position + 8].copy_from_slice(&0u64.to_be_bytes());
    replace(
        &path.join("control"),
        grant_path.file_name().unwrap().to_str().unwrap(),
        &expired,
    )
    .unwrap();
    drop(gate);
    assert_eq!(first.read(&ds_handle, open, 0).status, p::Status::Delay);
    let gate = private_file(&path.join("control/gate"), false).unwrap();
    lock(&gate, libc::LOCK_EX).unwrap();
    replace(
        &path.join("control"),
        grant_path.file_name().unwrap().to_str().unwrap(),
        &original,
    )
    .unwrap();
    drop(gate);
    // A real callback on a separate TCP backchannel advances the layout
    // sequence, while an acknowledged recall blocks new layout acquisition.
    let recall = Arc::new(Recall::default());
    let _callbacks = crate::v4::callback::CallbackServer::backchannel(
        mds_process.address,
        mds.session,
        2,
        crate::AuthSys::default(),
        Duration::from_secs(10),
        recall.clone(),
    )
    .unwrap();
    let reported = mds.call(vec![
        p::Operation::PutFh(handle.clone()),
        p::Operation::LayoutError(p::LayoutErrorArgs {
            offset: 0,
            length: u64::MAX,
            stateid: layout.stateid,
            errors: vec![p::DeviceError {
                device_id: decoded.device_id,
                status: p::Status::Io,
                opnum: p::OpCode::Read,
            }],
        }),
    ]);
    assert_eq!(reported.status, p::Status::Ok, "{reported:?}");
    let recalled = recall.wait();
    assert_eq!(recalled.other, layout.stateid.other);
    assert_eq!(recalled.seqid, layout.stateid.seqid + 1);
    let conflict = mds.call(vec![
        p::Operation::PutFh(handle.clone()),
        p::Operation::LayoutGet(p::LayoutGetArgs {
            signal_layout_avail: false,
            layout_type: p::LayoutType::NfsV4_1Files,
            iomode: p::LayoutIomode::ReadWrite,
            offset: 0,
            length: u64::MAX,
            min_length: 1,
            stateid: recalled,
            max_count: 8192,
        }),
    ]);
    assert!(matches!(
        conflict.status,
        p::Status::RecallConflict | p::Status::ReturnConflict
    ));
    // Layout return fences old DS authority before the successful response.
    let gate = private_file(&path.join("control/gate"), false).unwrap();
    lock(&gate, libc::LOCK_SH).unwrap();
    let busy = mds.call(vec![
        p::Operation::PutFh(handle.clone()),
        p::Operation::LayoutReturn(p::LayoutReturnArgs {
            reclaim: false,
            layout_type: p::LayoutType::NfsV4_1Files,
            iomode: p::LayoutIomode::Any,
            layout_return: p::LayoutReturn::File(p::LayoutReturnFile {
                offset: 0,
                length: u64::MAX,
                stateid: recalled,
                body: vec![],
            }),
        }),
    ]);
    assert_eq!(
        busy.status,
        p::Status::Delay,
        "revocation must wait for in-flight DS I/O"
    );
    drop(gate);
    let returned = mds.call(vec![
        p::Operation::PutFh(handle.clone()),
        p::Operation::LayoutReturn(p::LayoutReturnArgs {
            reclaim: false,
            layout_type: p::LayoutType::NfsV4_1Files,
            iomode: p::LayoutIomode::Any,
            layout_return: p::LayoutReturn::File(p::LayoutReturnFile {
                offset: 0,
                length: u64::MAX,
                stateid: recalled,
                body: vec![],
            }),
        }),
    ]);
    assert_eq!(returned.status, p::Status::Ok, "{returned:?}");
    assert_ne!(
        first.write(&ds_handle, open, 0, b"revoked!").status,
        p::Status::Ok
    );
    let layout = mds.layout(&handle, open);
    let ds_handle = crate::v4::pnfs::FileLayout::decode(&layout.layouts[0].content)
        .unwrap()
        .file_handles[0]
        .clone();
    // Held DS descriptors preserve OPEN rights after chmod and unlink.
    std::fs::set_permissions(
        path.join("files/file"),
        std::fs::Permissions::from_mode(0o0),
    )
    .unwrap();
    std::fs::remove_file(path.join("files/file")).unwrap();
    assert_eq!(first.read(&ds_handle, open, 0).status, p::Status::Ok);
    assert_eq!(
        second.write(&ds_handle, open, 65_536, b"held fd!").status,
        p::Status::Ok
    );
    // SIGKILL releases the leader lock; stale capabilities cannot survive a
    // new leader epoch even though the DS processes and TCP sessions survive.
    // A control-plane outage may fence the MDS permanently. Recovery requires
    // a new leader epoch; the test never relies on racing the monitor tick.
    std::fs::rename(path.join("control"), path.join("unavailable-control")).unwrap();
    assert_ne!(
        first.write(&ds_handle, open, 0, b"badwrite").status,
        p::Status::Ok
    );
    std::thread::sleep(Duration::from_millis(200));
    std::fs::rename(path.join("unavailable-control"), path.join("control")).unwrap();
    drop(mds_process);
    assert_ne!(first.read(&ds_handle, open, 0).status, p::Status::Ok);
    std::fs::write(path.join("files/file"), &payload).unwrap();
    let restarted = NodeProcess::start(&path, "mds", &addresses);
    assert_ne!(first.read(&ds_handle, open, 0).status, p::Status::Ok);
    let mut next = Session::connect(restarted.address, b"fresh-client", 0, false);
    let (fh, stateid) = next.open();
    let next_layout = next.layout(&fh, stateid);
    let next_handle = crate::v4::pnfs::FileLayout::decode(&next_layout.layouts[0].content)
        .unwrap()
        .file_handles[0]
        .clone();
    let mut next_ds = Session::connect(ds1.address, b"fresh-client", 0, true);
    assert_eq!(next_ds.read(&next_handle, stateid, 0).status, p::Status::Ok);
}

#[test]
fn publication_and_revocation_failures_release_the_leader_fence() {
    for publish in [true, false] {
        let path = std::env::temp_dir().join(format!(
            "nfs-dist-fence-{}-{}",
            std::process::id(),
            hex(&random().unwrap())
        ));
        std::fs::create_dir(&path).unwrap();
        let _tree = Tree(path.clone());
        let leader = private_file(&path.join("leader"), true).unwrap();
        lock(&leader, libc::LOCK_EX).unwrap();
        let observer = private_file(&path.join("leader"), false).unwrap();
        assert_eq!(
            lock(&observer, libc::LOCK_EX).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let runtime = Runtime {
            config: Config::metadata(&path, vec![]),
            store: Arc::new(Store {
                directory: path.clone(),
                filesystem: Arc::new(LocalFileSystem::new(&path).unwrap()),
                root: vec![],
                id: [0; 16],
                skew: 0,
                cache: Mutex::default(),
                stopped: AtomicBool::new(false),
                next: AtomicU64::new(1),
            }),
            epoch: [0; 16],
            leader: Mutex::new(Some(leader)),
            worker: None,
        };
        let token = [1; 16];
        // A directory where the record must be guarantees rename/unlink fails.
        std::fs::create_dir(path.join(grant_name(&token))).unwrap();
        let result = if publish {
            runtime.issue(&Grant {
                token,
                revision: 1,
                identity: Identity {
                    principal: None,
                    service: None,
                    owner: vec![],
                    verifier: [0; 8],
                    uid: 0,
                },
                expires: 0,
                authorities: vec![],
                extents: vec![],
                handle: vec![],
                access: 3,
                stripe_unit: 65536,
                mirrors: 1,
                servers: vec![[1; 16]],
            })
        } else {
            runtime.revoke(&token)
        };
        assert!(result.is_err());
        assert!(runtime.leader.lock().unwrap().is_none());
        // DS leader probing now succeeds, so every old capability fails closed.
        lock(&observer, libc::LOCK_EX).unwrap();
    }
}

#[test]
fn control_record_binds_principal_and_protection_level() {
    let path = std::env::temp_dir();
    let store = Store {
        directory: path.clone(),
        filesystem: Arc::new(LocalFileSystem::new(path).unwrap()),
        root: vec![1],
        id: [1; 16],
        skew: 0,
        cache: Mutex::default(),
        stopped: AtomicBool::new(false),
        next: AtomicU64::new(1),
    };
    let epoch = [7; 16];
    let mut grant = Grant {
        token: [2; 16],
        revision: 1,
        identity: Identity {
            owner: b"owner".to_vec(),
            verifier: [4; 8],
            uid: 42,
            principal: Some("user@NFS.TEST".into()),
            service: Some(GssService::Privacy),
        },
        expires: 42,
        authorities: vec![],
        extents: vec![],
        handle: vec![9],
        access: 3,
        stripe_unit: 65536,
        mirrors: 1,
        servers: vec![store.id],
    };
    let wire = encode(&grant, &epoch, &store.root).unwrap();
    let loaded = decode(&store, &wire, &epoch).unwrap();
    assert_eq!(loaded.identity, grant.identity);
    grant.identity.service = Some(GssService::Integrity);
    assert_ne!(loaded.identity, grant.identity);
    grant.identity.service = Some(GssService::Privacy);
    grant.identity.principal = Some("other@NFS.TEST".into());
    assert_ne!(loaded.identity, grant.identity);
    grant.identity.principal = None;
    assert_eq!(encode(&grant, &epoch, &store.root), Err(NfsStatus::Inval));
    let mut legacy = wire;
    legacy[..8].copy_from_slice(b"NFSPNDS1");
    assert!(decode(&store, &legacy, &epoch).is_err());
}

#[test]
fn invalid_flex_mirror_groups_fail_before_startup() {
    for mirrors in [0, 2, 4] {
        let servers = (1..=3)
            .map(|i| DataServer {
                id: [i; 16],
                address: SocketAddr::from(([127, 0, 0, 1], 2049 + u16::from(i))),
            })
            .collect();
        let result = Server::builder(LocalFileSystem::new(std::env::temp_dir()).unwrap())
            .distributed_pnfs(Config::metadata("unused", servers))
            .flex_mirrors(mirrors)
            .bind("127.0.0.1:0");
        assert!(
            matches!(result, Err(crate::Error::Protocol(message)) if message.contains("mirrors"))
        );
    }
}

#[test]
#[ignore = "requires Linux CAP_DAC_READ_SEARCH and NFS_DISTRIBUTED_TEST_ROOT on tmpfs"]
fn flex_mirrors_share_storage_and_enforce_stripe_authority() {
    let root = std::env::var_os("NFS_DISTRIBUTED_TEST_ROOT").unwrap();
    let path = PathBuf::from(root).join(format!("nfs-mirrors-{}", hex(&random().unwrap())));
    std::fs::create_dir(&path).unwrap();
    let _tree = Tree(path.clone());
    std::fs::create_dir(path.join("files")).unwrap();
    std::fs::write(path.join("mirrored"), []).unwrap();
    std::fs::write(path.join("files/file"), vec![1; 180_000]).unwrap();
    let nodes = ["1", "2", "3", "4"].map(|id| NodeProcess::start(&path, id, &[]));
    let addresses = nodes.each_ref().map(|node| node.address);
    let mds = NodeProcess::start(&path, "mds", &addresses);
    let mut high = crate::v4::blocking::Client::builder("127.0.0.1")
        .port(mds.address.port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(10)))
        .connect()
        .unwrap();
    let payload = vec![42; 90_000];
    high.write_pnfs_at_with_layout("/export/file", 64000, &payload, p::LayoutType::FlexFiles)
        .unwrap();
    assert_eq!(
        high.read_pnfs_range_with_layout("/export/file", 64000, 90000, p::LayoutType::FlexFiles)
            .unwrap(),
        payload
    );
    // A regular file layout on the same server still has four stripes.
    assert_eq!(
        high.read_pnfs_range("/export/file", 64000, 90000).unwrap(),
        payload
    );
    high.shutdown().unwrap();
    let mut session = Session::connect(mds.address, b"mirrored", 0, false);
    let (fh, open) = session.open();
    let grant = session.layout_type(&fh, open, p::LayoutType::FlexFiles);
    let layout = crate::v4::pnfs::FlexLayout::decode(&grant.layouts[0].content).unwrap();
    assert_eq!(layout.mirrors.len(), 2);
    assert_eq!(layout.flags & 8, 8);
    assert_eq!(layout.stripe_unit, 65536);
    for (index, address) in addresses.into_iter().enumerate() {
        let mirror = &layout.mirrors[index / 2];
        assert_eq!(mirror.len(), 2);
        let stripe = &mirror[index % 2];
        let handle = &stripe.file_handles[0];
        let mut ds = Session::connect(address, b"mirrored", 0, true);
        let offset = (index % 2) as u64 * 65536;
        assert_eq!(
            ds.read(handle, stripe.stateid, offset).status,
            p::Status::Ok
        );
        assert_ne!(
            ds.read(handle, stripe.stateid, 65536 - offset).status,
            p::Status::Ok
        );
        assert_ne!(
            ds.write(handle, stripe.stateid, 65532, b"cross-limit")
                .status,
            p::Status::Ok
        );
        assert_eq!(
            ds.write(handle, stripe.stateid, offset, &[index as u8; 8])
                .status,
            p::Status::Ok
        );
    }
    let bytes = std::fs::read(path.join("files/file")).unwrap();
    assert_eq!(&bytes[..8], &[2; 8]);
    assert_eq!(&bytes[65536..65544], &[3; 8]);
}
