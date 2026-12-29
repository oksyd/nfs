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
    DeviceAddr, DeviceId, Layout, LayoutContent, LayoutIomode, LayoutType, pnfs::block::*,
};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug)]
struct VolumeState {
    data: Vec<u8>,
    file: PathBuf,
    commits: Vec<Vec<Extent>>,
    releases: usize,
    fail: bool,
}
#[derive(Clone, Debug)]
struct Adapter(Arc<Mutex<VolumeState>>);
struct Allocation {
    state: Adapter,
    layout: Layout,
}
impl Drop for Allocation {
    fn drop(&mut self) {
        self.state.0.lock().unwrap().releases += 1;
    }
}
impl Grant for Allocation {
    fn layout(&self) -> Layout {
        self.layout.clone()
    }
    fn commit(&self, _: u64, _: u64, last: Option<u64>, body: &[u8]) -> FsResult<()> {
        let mut state = self.state.0.lock().unwrap();
        let xs = decode_extents(body).unwrap();
        state.commits.push(xs);
        let size = (last.unwrap() + 1).max(1024);
        fs::write(&state.file, &state.data[..size as usize]).unwrap();
        Ok(())
    }
}
fn device() -> Device {
    Device {
        volumes: vec![Volume::Base(Simple {
            signatures: vec![Signature {
                offset: -4,
                contents: b"disk".to_vec(),
            }],
        })],
    }
}
impl Provider for Adapter {
    fn layout_type(&self) -> LayoutType {
        LayoutType::BlockVolume
    }
    fn block_size(&self) -> u32 {
        512
    }
    fn device(&self, _: u64, _: DeviceId) -> FsResult<DeviceAddr> {
        Ok(device().encode().unwrap())
    }
    fn grant(&self, req: Request<'_>) -> FsResult<Box<dyn Grant>> {
        assert_eq!(req.maximum_io_time, Some(u64::MAX));
        let mut xs = vec![];
        let state = self.0.lock().unwrap();
        let allocated = !state.commits.is_empty();
        drop(state);
        let mut add = |off, storage, state| {
            xs.push(Extent {
                device_id: req.device_id,
                file_offset: off,
                storage_offset: storage,
                length: 512,
                state,
            })
        };
        if req.write && !allocated {
            add(0, 1024, ExtentState::Read);
            add(0, 0, ExtentState::Invalid);
            add(512, 512, ExtentState::Invalid);
        } else if req.write {
            add(0, 0, ExtentState::ReadWrite);
            add(512, 512, ExtentState::ReadWrite);
        } else if allocated {
            add(0, 0, ExtentState::Read);
            add(512, 512, ExtentState::Read);
        } else {
            add(0, 1024, ExtentState::Read);
            add(512, 0, ExtentState::None);
        }
        Ok(Box::new(Allocation {
            state: self.clone(),
            layout: Layout {
                offset: 0,
                length: 1024,
                iomode: if req.write {
                    LayoutIomode::ReadWrite
                } else {
                    LayoutIomode::Read
                },
                content: LayoutContent {
                    layout_type: self.layout_type(),
                    body: encode_extents(&xs).unwrap(),
                },
            },
        }))
    }
}
impl Storage for Adapter {
    fn read_at(&self, _: DeviceId, addr: &Device, off: u64, out: &mut [u8]) -> std::io::Result<()> {
        assert_eq!(addr, &device());
        let state = self.0.lock().unwrap();
        if state.fail {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        out.copy_from_slice(&state.data[off as usize..off as usize + out.len()]);
        Ok(())
    }
    fn write_at(&self, _: DeviceId, addr: &Device, off: u64, data: &[u8]) -> std::io::Result<()> {
        assert_eq!(addr, &device());
        let mut state = self.0.lock().unwrap();
        state.data[off as usize..off as usize + data.len()].copy_from_slice(data);
        Ok(())
    }
}
struct Root(PathBuf);
impl Root {
    fn new(kind: &str) -> (Self, Server, Arc<Adapter>) {
        let path = std::env::temp_dir().join(format!("nfs-block-{kind}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let file = path.join("file");
        let mut contents = vec![0; 1024];
        contents[..512].fill(4);
        fs::write(&file, &contents).unwrap();
        let mut data = vec![0xcd; 1536];
        data[1024..].fill(4);
        let backend = Adapter(Arc::new(Mutex::new(VolumeState {
            data,
            file,
            commits: vec![],
            releases: 0,
            fail: false,
        })));
        let server = Server::builder(LocalFileSystem::new(&path).unwrap())
            .pnfs_layout(backend.clone())
            .root_squash(false)
            .bind("127.0.0.1:0")
            .unwrap();
        (Root(path), server, Arc::new(backend))
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
const FILE: &str = "/export/file";

#[cfg(feature = "blocking")]
#[test]
fn blocking_sparse_copy_on_write_and_cleanup() -> nfs::Result<()> {
    let (root, server, storage) = Root::new("blocking");
    let mut client = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(5)))
        .connect()?;
    assert_eq!(
        client.read_pnfs_block_range(FILE, 508, 8, storage.clone())?,
        [4, 4, 4, 4, 0, 0, 0, 0]
    );
    client.write_pnfs_block_at(FILE, 510, b"abcd", storage.clone())?;
    let mut expected = vec![0; 1024];
    expected[..510].fill(4);
    expected[510..514].copy_from_slice(b"abcd");
    assert_eq!(fs::read(root.0.join("file"))?, expected);
    assert_eq!(
        client.read_pnfs_block_range(FILE, 0, 8192, storage.clone())?,
        expected
    );
    client.write_pnfs_block_at(FILE, 0, b"Z", storage.clone())?;
    storage.0.lock().unwrap().fail = true;
    assert!(
        client
            .read_pnfs_block_range(FILE, 0, 1, storage.clone())
            .is_err()
    );
    let state = storage.0.lock().unwrap();
    assert_eq!(state.releases, 5);
    assert_eq!(state.commits[0].len(), 1);
    assert_eq!(state.commits[0][0].length, 1024);
    assert!(state.commits[1].is_empty());
    drop(state);
    client.shutdown()
}
#[cfg(feature = "tokio")]
#[tokio::test]
async fn async_block_io() -> nfs::Result<()> {
    let (_root, server, storage) = Root::new("tokio");
    let mut client = nfs::v4::tokio::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/export")
        .max_minor_version(1)
        .timeout(Some(Duration::from_secs(5)))
        .connect()
        .await?;
    client
        .write_pnfs_block_at(FILE, 511, b"xy", storage.clone())
        .await?;
    assert_eq!(
        client
            .read_pnfs_block_range(FILE, 510, 4, storage.clone())
            .await?,
        [4, b'x', b'y', 0]
    );
    assert_eq!(storage.0.lock().unwrap().releases, 2);
    client.shutdown().await
}
