//! SCSI layout I/O against two in-process LUs, including reservation lifetime.
#![cfg(all(
    feature = "server",
    any(feature = "blocking", feature = "tokio"),
    target_os = "linux"
))]
use nfs::server::{
    FsResult, LocalFileSystem, Server,
    layout::{Grant, Provider, Request},
};
use nfs::v4::{
    DeviceAddr, DeviceId, Layout, LayoutContent, LayoutIomode, LayoutType,
    pnfs::{
        block::{Extent, ExtentState, encode_extents},
        scsi::*,
        volume::Volume,
    },
};
use std::{
    fs, io,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

#[derive(Debug)]
struct Store {
    root: PathBuf,
    units: Mutex<[Vec<u8>; 2]>,
    active: AtomicUsize,
    commits: AtomicUsize,
    returned: AtomicUsize,
}
impl Store {
    fn start(case: &str) -> nfs::Result<(Arc<Self>, Server)> {
        let root = std::env::temp_dir().join(format!("nfs-scsi-{case}-{}", std::process::id()));
        fs::create_dir(&root)?;
        let store = Arc::new(Self {
            root,
            units: Mutex::new([vec![1; 4096], vec![2; 4096]]),
            active: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            returned: AtomicUsize::new(0),
        });
        store.sync().unwrap();
        let server = Server::builder(LocalFileSystem::new(&store.root)?)
            .root_squash(false)
            .pnfs_layout(Backend(store.clone()))
            .bind("127.0.0.1:0")?;
        Ok((store, server))
    }
    fn sync(&self) -> io::Result<()> {
        let units = self.units.lock().unwrap();
        let mut data = Vec::new();
        for n in 0..8 {
            for unit in units.iter() {
                data.extend_from_slice(&unit[n * 512..n * 512 + 512]);
            }
        }
        fs::write(self.root.join("file"), data)
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
#[derive(Debug)]
struct Backend(Arc<Store>);
struct Pinned(Layout, Arc<Store>);
impl Provider for Backend {
    fn layout_type(&self) -> LayoutType {
        LayoutType::Scsi
    }
    fn block_size(&self) -> u32 {
        512
    }
    fn device(&self, client: u64, _: DeviceId) -> FsResult<DeviceAddr> {
        let base = |index| {
            Volume::Base(LogicalUnit {
                code_set: CodeSet::Binary,
                kind: Designator::Eui64,
                identifier: vec![index; 8],
                reservation_key: client.max(1),
            })
        };
        Ok(Device {
            volumes: vec![
                base(0),
                base(1),
                Volume::Stripe {
                    unit: 512,
                    volumes: vec![0, 1],
                },
            ],
        }
        .encode()
        .unwrap())
    }
    fn grant(&self, req: Request<'_>) -> FsResult<Box<dyn Grant>> {
        let extent = Extent {
            device_id: req.device_id,
            file_offset: 0,
            storage_offset: 0,
            length: 8192,
            state: if req.write {
                ExtentState::ReadWrite
            } else {
                ExtentState::Read
            },
        };
        Ok(Box::new(Pinned(
            Layout {
                offset: 0,
                length: 8192,
                iomode: if req.write {
                    LayoutIomode::ReadWrite
                } else {
                    LayoutIomode::Read
                },
                content: LayoutContent {
                    layout_type: LayoutType::Scsi,
                    body: encode_extents(&[extent]).unwrap(),
                },
            },
            self.0.clone(),
        )))
    }
}
impl Grant for Pinned {
    fn layout(&self) -> Layout {
        self.0.clone()
    }
    fn commit(&self, _: u64, _: u64, _: Option<u64>, body: &[u8]) -> FsResult<()> {
        assert!(decode_update(body, 512).unwrap().is_empty());
        self.1.sync().unwrap();
        self.1.commits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
impl Drop for Pinned {
    fn drop(&mut self) {
        self.1.returned.fetch_add(1, Ordering::SeqCst);
    }
}
struct Registration<'a>(&'a Store);
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}
impl Initiator for Backend {
    fn register<'a>(&'a self, unit: &'a LogicalUnit) -> io::Result<Box<dyn Send + Sync + 'a>> {
        assert_ne!(unit.reservation_key, 0);
        self.0.active.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Registration(&self.0)))
    }
    fn capacity(&self, _: &LogicalUnit) -> io::Result<u64> {
        Ok(4096)
    }
    fn read_at(&self, unit: &LogicalUnit, offset: u64, out: &mut [u8]) -> io::Result<()> {
        assert_eq!(self.0.active.load(Ordering::SeqCst), 2);
        out.copy_from_slice(
            &self.0.units.lock().unwrap()[unit.identifier[0] as usize][offset as usize..]
                [..out.len()],
        );
        Ok(())
    }
    fn write_at(&self, unit: &LogicalUnit, offset: u64, data: &[u8]) -> io::Result<()> {
        assert_eq!(self.0.active.load(Ordering::SeqCst), 2);
        assert_eq!(data.len(), 512);
        self.0.units.lock().unwrap()[unit.identifier[0] as usize][offset as usize..][..data.len()]
            .copy_from_slice(data);
        Ok(())
    }
}
#[cfg(feature = "blocking")]
#[test]
fn scsi_striped_partial_blocks_and_release() -> nfs::Result<()> {
    let (store, server) = Store::start("sync")?;
    let storage = Arc::new(MappedStorage(Backend(store.clone())));
    let mut c = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .connect()?;
    assert_eq!(
        c.read_pnfs_scsi_range("/export/file", 510, 4, storage.clone())?,
        [1, 1, 2, 2]
    );
    c.write_pnfs_scsi_at("/export/file", 510, &[9; 6], storage.clone())?;
    assert_eq!(
        c.read_pnfs_scsi_range("/export/file", 509, 8, storage)?,
        [1, 9, 9, 9, 9, 9, 9, 2]
    );
    assert_eq!(
        &c.read("/export/file")?[509..517],
        &[1, 9, 9, 9, 9, 9, 9, 2]
    );
    assert_eq!(store.active.load(Ordering::SeqCst), 0);
    assert_eq!(store.returned.load(Ordering::SeqCst), 3);
    assert_eq!(store.commits.load(Ordering::SeqCst), 1);
    c.shutdown()
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn async_scsi_io_and_release() -> nfs::Result<()> {
    let (store, server) = Store::start("async")?;
    let storage = Arc::new(MappedStorage(Backend(store.clone())));
    let mut c = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .max_minor_version(1)
        .connect()
        .await?;
    c.write_pnfs_scsi_at("/export/file", 1023, &[7; 2], storage.clone())
        .await?;
    assert_eq!(
        c.read_pnfs_scsi_range("/export/file", 1022, 4, storage)
            .await?,
        [2, 7, 7, 1]
    );
    assert_eq!(store.active.load(Ordering::SeqCst), 0);
    assert_eq!(store.returned.load(Ordering::SeqCst), 2);
    c.shutdown().await
}
