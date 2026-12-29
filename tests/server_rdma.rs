#![cfg(all(feature = "server", feature = "rdma", target_os = "linux"))]
use nfs::{
    Auth, AuthSys, Error, Result,
    rdma::{Client, Endpoint, RemoteMemory, Segment},
    server::{LocalFileSystem, Server},
    v3::protocol::{MountClient, Nfs3Client, StableHow},
    v4::protocol::{CompoundArgs, Operation},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[derive(Debug, Default)]
struct Memory {
    call: Vec<u8>,
    reply: Vec<u8>,
    capacity: usize,
}
impl RemoteMemory for Memory {
    fn read(&mut self, s: Segment) -> Result<Vec<u8>> {
        assert_eq!(
            (s.key, s.offset, s.length as usize),
            (17, 64, self.call.len())
        );
        Ok(self.call.clone())
    }
    fn write(&mut self, s: Segment, bytes: &[u8]) -> Result<()> {
        assert_eq!(
            (s.key, s.offset, s.length as usize),
            (29, 8192, bytes.len())
        );
        assert!(bytes.len() <= self.capacity);
        self.reply = bytes.to_vec();
        Ok(())
    }
}
#[derive(Debug)]
struct Queue {
    server: Arc<Server>,
    memory: Memory,
    released: Arc<AtomicUsize>,
    corrupt: bool,
}
impl Endpoint for Queue {
    fn register_call(&mut self, bytes: &[u8]) -> Result<Segment> {
        assert!(self.memory.call.is_empty());
        self.memory.call = bytes.to_vec();
        Ok(Segment {
            key: 17,
            length: bytes.len() as u32,
            offset: 64,
        })
    }
    fn register_reply(&mut self, capacity: usize) -> Result<Segment> {
        assert_eq!(self.memory.capacity, 0);
        self.memory.capacity = capacity;
        Ok(Segment {
            key: 29,
            length: capacity as u32,
            offset: 8192,
        })
    }
    fn send_receive(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        assert!(bytes.len() <= 1024);
        assert_eq!(bytes[15], u8::from(!self.memory.call.is_empty()));
        let mut reply = self
            .server
            .handle_rdma(
                "127.0.0.1:900".parse().unwrap(),
                "127.0.0.1:20049".parse().unwrap(),
                1024,
                bytes,
                &mut self.memory,
            )?
            .ok_or(Error::RpcConnectionInvalid)?;
        if self.corrupt {
            reply[35] ^= 1;
        }
        Ok(reply)
    }
    fn read_reply(&mut self, len: usize) -> Result<Vec<u8>> {
        assert!(!self.corrupt);
        assert_eq!(len, self.memory.reply.len());
        Ok(self.memory.reply.clone())
    }
    fn release(&mut self) {
        self.memory = Memory::default();
        self.released.fetch_add(1, Ordering::Relaxed);
    }
    fn set_timeout(&self, _: Option<Duration>) -> Result<()> {
        Ok(())
    }
}
struct Dir(std::path::PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn start(name: &str) -> Result<(Dir, Arc<Server>)> {
    let path = std::env::temp_dir().join(format!("nfs-rdma-{name}-{}", std::process::id()));
    std::fs::create_dir(&path)?;
    let dir = Dir(path);
    let server = Server::builder(LocalFileSystem::new(&dir.0)?)
        .root_squash(false)
        .bind("127.0.0.1:0")?;
    Ok((dir, Arc::new(server)))
}
#[test]
fn registered_transfers_and_rejected_reply_keys() -> Result<()> {
    let (dir, server) = start("io")?;
    std::fs::write(dir.0.join("data"), b"")?;
    let released = Arc::new(AtomicUsize::new(0));
    let client = |corrupt| {
        Client::new(
            Queue {
                server: server.clone(),
                memory: Memory::default(),
                released: released.clone(),
                corrupt,
            },
            Auth::sys(AuthSys::current()),
        )
    };
    let mut mount = MountClient::from_rdma(client(false));
    let mut nfs = Nfs3Client::from_rdma(client(false));
    let root = mount.mount("/export")?.file_handle;
    let file = nfs.lookup(&root, "data")?.object;
    let bytes = vec![123; 64 * 1024];
    nfs.write(&file, 0, StableHow::FileSync, &bytes)?;
    assert_eq!(nfs.read(&file, 0, bytes.len() as u32)?.data, bytes);
    mount.unmount("/export")?;
    client(false)
        .compound(&CompoundArgs {
            tag: "check".into(),
            minor_version: 0,
            operations: vec![Operation::PutRootFh, Operation::GetFh],
        })?
        .ensure_ok()?;
    assert!(
        client(true)
            .call(100003, 3, 0, &())
            .unwrap_err()
            .is_outcome_unknown()
    );
    assert_eq!(released.load(Ordering::Relaxed), 7);
    let stats = server.statistics();
    assert_eq!((stats.rdma_calls, stats.tcp_calls), (7, 0));
    Ok(())
}
#[test]
fn inline_null_and_malformed_chunks() -> Result<()> {
    let (_dir, s) = start("inline")?;
    let send = |words: &[u32]| {
        let bytes = words
            .iter()
            .flat_map(|n| n.to_be_bytes())
            .collect::<Vec<_>>();
        s.handle_rdma(
            "127.0.0.1:900".parse().unwrap(),
            "127.0.0.1:20049".parse().unwrap(),
            1024,
            &bytes,
            &mut Memory::default(),
        )
        .unwrap()
        .map(|b| {
            b.as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(u32::from_be_bytes)
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(send(&[1, 1, 1, 0]), None);
    assert_eq!(send(&[1, 2, 1, 0, 0, 0, 0]).unwrap(), [1, 2, 1, 4, 1, 1, 1]);
    for bad in [
        &[1, 1, 1, 1, 1, 0, 12, u32::MAX, 0, 0, 0, 0, 0][..],
        &[1, 1, 1, 1, 1, 0, 12, 24, u32::MAX, u32::MAX, 0, 0, 0],
        &[1, 1, 1, 0, 0, 0, 1, u32::MAX],
        &[1, 1, 1, 0, 0, 0, 0, 2, 0, 2, 100003, 3, 0, 0, 0, 0, 0],
    ] {
        assert_eq!(send(bad).unwrap(), [1, 1, 1, 4, 2]);
    }
    let reply = send(&[1, 1, 1, 0, 0, 0, 0, 1, 0, 2, 100003, 3, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(reply, [1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0]);
    assert_eq!(s.statistics().rdma_calls, 1);
    Ok(())
}

#[test]
fn separate_v3_write_and_read_payloads_preserve_xdr_lengths() -> Result<()> {
    use nfs::xdr::{Decoder, Encoder};
    let (dir, server) = start("placement")?;
    std::fs::write(dir.0.join("file"), b"")?;
    let client = || {
        Client::new(
            Queue {
                server: server.clone(),
                memory: Memory::default(),
                released: Arc::default(),
                corrupt: false,
            },
            Auth::sys(AuthSys::current()),
        )
    };
    let root = MountClient::from_rdma(client())
        .mount("/export")?
        .file_handle;
    let file = Nfs3Client::from_rdma(client())
        .lookup(&root, "file")?
        .object;
    let call = |xid, op| {
        let mut e = Encoder::new();
        let id = AuthSys::current();
        for n in [
            xid, 0, 2, 100003, 3, op, 1, 20, 1, 0, id.uid, id.gid, 0, 0, 0,
        ] {
            e.write_u32(n);
        }
        e.write_opaque(file.as_bytes(), 64).unwrap();
        e.write_u64(0);
        e.write_u32(5);
        e
    };
    let send = |header: &[u32], args: &Encoder, mem: &mut Memory| -> Result<Vec<u8>> {
        let mut bytes = header
            .iter()
            .flat_map(|n| n.to_be_bytes())
            .collect::<Vec<_>>();
        bytes.extend_from_slice(args.as_slice());
        server
            .handle_rdma(
                "127.0.0.1:900".parse().unwrap(),
                "127.0.0.1:20049".parse().unwrap(),
                1024,
                &bytes,
                mem,
            )?
            .ok_or(Error::RpcConnectionInvalid)
    };
    let mut mem = Memory {
        call: b"hello".to_vec(),
        reply: vec![],
        capacity: 16,
    };
    let mut write = call(20, 7);
    write.write_u32(2);
    write.write_u32(5);
    let pos = write.len() as u32;
    let wire = send(
        &[20, 1, 1, 0, 1, pos, 17, 5, 0, 64, 0, 0, 0],
        &write,
        &mut mem,
    )?;
    assert_eq!(wire[15], 0);
    assert_eq!(std::fs::read(dir.0.join("file"))?, b"hello");
    let wire = send(
        &[21, 1, 1, 0, 0, 1, 1, 29, 16, 0, 8192, 0, 0],
        &call(21, 6),
        &mut mem,
    )?;
    let mut d = Decoder::new(&wire);
    for n in [
        21, 1, 1, 0, 0, 1, 1, 29, 5, 0, 8192, 0, 0, 21, 1, 0, 0, 0, 0, 0,
    ] {
        assert_eq!(d.read_u32()?, n);
    }
    if d.read_bool()? {
        d.read_fixed_opaque(84)?;
    }
    assert_eq!(d.read_u32()?, 5);
    assert!(d.read_bool()?);
    assert_eq!(d.read_u32()?, 5);
    d.finish()?;
    assert_eq!(mem.reply, b"hello");
    Ok(())
}

#[cfg(feature = "blocking")]
#[test]
fn path_clients_reconnect_over_the_provider() -> Result<()> {
    use nfs::rdma::{Connection, Connector, NFS_PORT};
    #[derive(Debug)]
    struct Factory(Arc<Server>, Arc<AtomicUsize>);
    impl Connector for Factory {
        fn connect(
            &self,
            host: &str,
            port: u16,
            _timeout: Option<Duration>,
            _: bool,
        ) -> Result<Connection> {
            assert_eq!((host, port), ("127.0.0.1", NFS_PORT));
            self.1.fetch_add(1, Ordering::SeqCst);
            Ok(Connection {
                local: "127.0.0.1:900".parse().unwrap(),
                peer: "127.0.0.1:20049".parse().unwrap(),
                inline_limit: 1024,
                endpoint: Box::new(Queue {
                    server: self.0.clone(),
                    memory: Memory::default(),
                    released: Arc::default(),
                    corrupt: false,
                }),
            })
        }
    }
    let (_dir, server) = start("paths")?;
    let opened = Arc::new(AtomicUsize::new(0));
    let make = || Factory(server.clone(), opened.clone());
    let mut v3 = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
        .mount_port(server.local_addr().port())
        .rdma(make())
        .connect()?;
    let data = vec![7; 42000];
    v3.write("/item", &data)?;
    v3.reconnect()?;
    assert_eq!(v3.read("/item")?, data);
    v3.unmount()?;
    let tcp = server.statistics().tcp_calls;
    let mut v4 = nfs::v4::blocking::Client::builder("127.0.0.1")
        .rdma(make())
        .initial_path("/export")
        .connect()?;
    assert_eq!(v4.read("/export/item")?, data);
    v4.write("/export/item", b"sent")?;
    v4.reconnect()?;
    assert_eq!(v4.read("/export/item")?, b"sent");
    v4.shutdown()?;
    assert_eq!(server.statistics().tcp_calls, tcp);
    assert!(opened.load(Ordering::SeqCst) >= 4);
    Ok(())
}
