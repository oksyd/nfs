//! End-to-end RFC 5664 I/O over a trusted test object adapter.
#![cfg(all(
    feature = "server",
    any(feature = "blocking", feature = "tokio"),
    target_os = "linux"
))]
use nfs::server::{
    FsResult, LocalFileSystem, Server,
    layout::{Grant, Provider, Request},
};
use nfs::v4::{DeviceAddr, DeviceId, Layout, LayoutIomode, LayoutType, pnfs::object::*};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Debug)]
struct Store {
    root: PathBuf,
    raid: Raid,
    reject_write: Mutex<Option<u64>>,
    reject_read: Mutex<Option<u64>>,
    bytes: Mutex<[Vec<u8>; 4]>,
    updates: Mutex<Vec<Update>>,
    reports: Mutex<Vec<Report>>,
}
impl Store {
    fn start(suffix: &str) -> (Arc<Self>, Server) {
        Self::with_raid(suffix, Raid::Raid0)
    }
    fn with_raid(suffix: &str, raid: Raid) -> (Arc<Self>, Server) {
        let root = std::env::temp_dir().join(format!("nfs-object-{suffix}-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("file"), b"abcdefghijklmnop").unwrap();
        let store = Arc::new(Store {
            root,
            raid,
            reject_write: Mutex::new(None),
            reject_read: Mutex::new(None),
            bytes: Mutex::new([
                b"abcdijkl".to_vec(),
                b"abcdijkl".to_vec(),
                b"efghmnop".to_vec(),
                b"efghmnop".to_vec(),
            ]),
            updates: Mutex::default(),
            reports: Mutex::default(),
        });
        let server = Server::builder(LocalFileSystem::new(&store.root).unwrap())
            .pnfs_layout(Adapter(store.clone()))
            .root_squash(false)
            .bind("127.0.0.1:0")
            .unwrap();
        (store, server)
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
impl Storage for Store {
    fn read(
        &self,
        device: &Device,
        c: &Credential,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ErrorCode> {
        assert_eq!(device.system_id, b"test");
        assert_eq!(c.key, b"secret");
        if *self.reject_read.lock().unwrap() == Some(c.id.object) {
            return Err(ErrorCode::Io);
        }
        if c.id.object == 1 {
            return Err(ErrorCode::Unreachable);
        }
        let bytes = self.bytes.lock().unwrap();
        let part = &bytes[c.id.object as usize - 1][offset as usize..];
        let n = part.len().min(out.len());
        out[..n].copy_from_slice(&part[..n]);
        Ok(n)
    }
    fn write(
        &self,
        device: &Device,
        c: &Credential,
        offset: u64,
        data: &[u8],
    ) -> Result<Option<i64>, ErrorCode> {
        assert_eq!(device.system_id, b"test");
        assert_eq!(c.key, b"secret");
        if *self.reject_write.lock().unwrap() == Some(c.id.object) {
            return Err(ErrorCode::NoSpace);
        }
        self.bytes.lock().unwrap()[c.id.object as usize - 1][offset as usize..][..data.len()]
            .copy_from_slice(data);
        Ok(Some(data.len() as i64))
    }
}
fn cred(device: DeviceId, object: u64) -> Credential {
    Credential {
        id: ObjectId {
            device,
            partition: 0,
            object,
        },
        version: Version::V2,
        security: KeySecurity::Plain,
        key: b"secret".to_vec(),
        capability: b"cap".to_vec(),
    }
}
#[derive(Debug)]
struct Adapter(Arc<Store>);
impl Provider for Adapter {
    fn layout_type(&self) -> LayoutType {
        LayoutType::Osd2Objects
    }
    fn block_size(&self) -> u32 {
        512
    }
    fn device(&self, _: u64, id: DeviceId) -> FsResult<DeviceAddr> {
        Ok(Device {
            target: Target::Anonymous,
            address: None,
            lun: [0; 8],
            system_id: b"test".to_vec(),
            root: cred(id, 0),
            name: vec![],
        }
        .encode()
        .unwrap())
    }
    fn grant(&self, req: Request<'_>) -> FsResult<Box<dyn Grant>> {
        let parity = self.0.raid != Raid::Raid0;
        let count = if parity { 3 } else { 4 };
        let content = nfs::v4::pnfs::object::Layout {
            map: DataMap {
                count,
                stripe_unit: 4,
                group_width: 0,
                group_depth: 0,
                mirror_count: u32::from(!parity),
                raid: self.0.raid,
            },
            first: 0,
            components: (1..=u64::from(count))
                .map(|object| cred(req.device_id, object))
                .collect(),
        }
        .encode()
        .unwrap();
        Ok(Box::new(Mapping(
            self.0.clone(),
            Layout {
                offset: 0,
                length: u64::MAX,
                iomode: if req.write {
                    LayoutIomode::ReadWrite
                } else {
                    LayoutIomode::Read
                },
                content,
            },
        )))
    }
}

struct Mapping(Arc<Store>, Layout);
impl Grant for Mapping {
    fn layout(&self) -> Layout {
        self.1.clone()
    }
    fn commit(&self, offset: u64, len: u64, last: Option<u64>, body: &[u8]) -> FsResult<()> {
        assert_eq!((offset, len), (0, 0));
        self.0
            .updates
            .lock()
            .unwrap()
            .push(Update::decode(body).unwrap());
        let b = self.0.bytes.lock().unwrap();
        if self.0.raid != Raid::Raid0 {
            if Update::decode(body).unwrap().io_error {
                assert!(last.is_none());
                return Ok(());
            }
            assert_eq!(last, Some(15));
            let (c, d) = if self.0.raid == Raid::Raid5 {
                (2, 0)
            } else {
                (0, 1)
            };
            let logical = [&b[0][..4], &b[1][..4], &b[c][4..], &b[d][4..]].concat();
            fs::write(self.0.root.join("file"), logical).unwrap();
            return Ok(());
        }
        assert_eq!(last, Some(10));
        assert_eq!(b[0], b[1]);
        assert_eq!(b[2], b[3]);
        let data = [&b[0][..4], &b[2][..4], &b[0][4..], &b[2][4..]].concat();
        fs::write(self.0.root.join("file"), data).unwrap();
        Ok(())
    }
    fn report(&self, body: &[u8]) -> FsResult<()> {
        self.0
            .reports
            .lock()
            .unwrap()
            .push(Report::decode(body).unwrap());
        Ok(())
    }
}
#[test]
#[cfg(feature = "blocking")]
fn object_stripes_mirror_retry_commit_and_return() -> nfs::Result<()> {
    let (store, server) = Store::start("blocking");
    let mut client = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .connect()?;
    assert_eq!(
        client.read_pnfs_object_range("/export/file", 2, 80, store.clone())?,
        b"cdefghijklmnop"
    );
    let error = store.reports.lock().unwrap()[0].errors[0];
    assert_eq!(error.component.object, 1);
    assert_eq!(error.error, ErrorCode::Unreachable);
    assert_eq!((error.offset, error.length, error.write), (2, 6, false));
    client.write_pnfs_object_at("/export/file", 3, b"12345678", store.clone())?;
    assert_eq!(
        store.updates.lock().unwrap().as_slice(),
        &[Update {
            delta: Some(16),
            io_error: false
        }]
    );
    assert_eq!(client.read("/export/file")?, b"abc12345678lmnop");
    client.shutdown()?;
    server.shutdown()?;
    Ok(())
}
#[cfg(feature = "tokio")]
#[tokio::test]
async fn object_tokio_read_and_write() -> nfs::Result<()> {
    let (store, server) = Store::start("tokio");
    let mut client = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .connect()
        .await?;
    client
        .write_pnfs_object_at("/export/file", 3, b"12345678", store.clone())
        .await?;
    assert_eq!(
        client
            .read_pnfs_object_range("/export/file", 2, 80, store)
            .await?,
        b"c12345678lmnop"
    );
    client.shutdown().await?;
    server.shutdown()?;
    Ok(())
}

#[test]
#[cfg(feature = "blocking")]
fn full_parity_stripes_reconstruct_missing_data_and_reject_partial_writes() -> nfs::Result<()> {
    for raid in [Raid::Raid4, Raid::Raid5] {
        let (store, server) = Store::with_raid(&format!("parity-{raid:?}"), raid);
        let mut client = nfs::v4::blocking::Client::builder("127.0.0.1")
            .port(server.local_addr().port())
            .initial_path("/export")
            .connect()?;
        let original = store.bytes.lock().unwrap().clone();
        for (start, len) in [(0, 7), (1, 8), (0, 15)] {
            assert!(
                client
                    .write_pnfs_object_at("/export/file", start, &vec![42; len], store.clone())
                    .is_err()
            );
            assert_eq!(*store.bytes.lock().unwrap(), original);
            assert!(store.updates.lock().unwrap().is_empty());
        }
        let data = b"0123456789abcdef";
        client.write_pnfs_object_at("/export/file", 0, data, store.clone())?;
        assert_eq!(client.read("/export/file")?, data);
        assert_eq!(
            store.updates.lock().unwrap()[0],
            Update {
                delta: Some(24),
                io_error: false
            }
        );
        {
            let objects = store.bytes.lock().unwrap();
            for row in 0..2 {
                let parity = if raid == Raid::Raid5 { 2 - row } else { 2 };
                for n in 0..4 {
                    assert_eq!(
                        objects[parity][4 * row + n],
                        data[8 * row + n] ^ data[8 * row + 4 + n]
                    );
                }
            }
        }
        // Object 1 is deliberately unavailable for reads, including the second
        // data column of the rotated stripe.
        assert_eq!(
            client.read_pnfs_object_range("/export/file", 1, 14, store.clone())?,
            data[1..15]
        );
        assert!(
            store
                .reports
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .errors
                .iter()
                .any(|err| err.component.object == 1)
        );
        *store.reject_read.lock().unwrap() = Some(3);
        assert!(
            client
                .read_pnfs_object_range("/export/file", 0, 1, store.clone())
                .is_err()
        );
        *store.reject_write.lock().unwrap() = Some(3);
        let err = client
            .write_pnfs_object_at("/export/file", 0, &[33; 8], store.clone())
            .unwrap_err();
        assert!(err.is_outcome_unknown(), "{err:?}");
        assert_eq!(
            store.updates.lock().unwrap().last().copied(),
            Some(Update {
                delta: None,
                io_error: true
            })
        );
        assert!(
            store
                .reports
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .errors
                .iter()
                .any(|err| err.write && err.component.object == 3)
        );
        client.shutdown()?;
        server.shutdown()?;
    }
    Ok(())
}

#[tokio::test]
#[cfg(feature = "tokio")]
async fn parity_tokio_rotated_stripe_round_trip() -> nfs::Result<()> {
    let (store, server) = Store::with_raid("parity-tokio", Raid::Raid5);
    let mut client = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .connect()
        .await?;
    let data = b"0123456789abcdef";
    client
        .write_pnfs_object_at("/export/file", 0, data, store.clone())
        .await?;
    assert_eq!(
        client
            .read_pnfs_object_range("/export/file", 0, 16, store)
            .await?,
        data
    );
    client.shutdown().await?;
    server.shutdown()?;
    Ok(())
}
