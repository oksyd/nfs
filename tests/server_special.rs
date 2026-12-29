#![cfg(all(feature = "server", feature = "blocking", target_os = "linux"))]

use nfs::server::{LocalFileSystem, Server};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;
use std::time::Duration;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn special_nodes(allow_devices: bool) {
    let dir = TempDir(std::env::temp_dir().join(format!(
        "nfs-special-{}-{allow_devices}",
        std::process::id()
    )));
    fs::create_dir(&dir.0).unwrap();
    let backend = LocalFileSystem::new(&dir.0)
        .unwrap()
        .allow_device_nodes(allow_devices);
    let server = Server::builder(backend)
        .root_squash(false)
        .bind("127.0.0.1:0")
        .unwrap();
    let port = server.local_addr().port();
    let mut three = nfs::v3::blocking::ClientBuilder::from_target("127.0.0.1:/export")
        .unwrap()
        .mount_port(port)
        .nfs_port(port)
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    let mut four = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(port)
        .initial_path("/export")
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    three.create_fifo("/fifo", 0o640).unwrap();
    four.create_socket("/export/socket", 0o660).unwrap();
    assert_eq!(
        four.metadata("/export/fifo").unwrap().file_type,
        Some(nfs::v4::FileType::Fifo)
    );
    assert_eq!(
        three.metadata("/socket").unwrap().file_type,
        nfs::v3::FileType::Socket
    );
    assert!(three.create_fifo("/fifo", 0o400).is_err());
    assert_eq!(three.metadata("/fifo").unwrap().mode, 0o640);
    assert!(
        fs::metadata(dir.0.join("fifo"))
            .unwrap()
            .file_type()
            .is_fifo()
    );
    assert!(
        fs::metadata(dir.0.join("socket"))
            .unwrap()
            .file_type()
            .is_socket()
    );
    four.set_mode("/export/fifo", 0o600).unwrap();
    three.set_mode("/socket", 0o600).unwrap();
    for name in ["socket", "fifo"] {
        assert_eq!(
            fs::metadata(dir.0.join(name)).unwrap().mode() & 0o777,
            0o600
        );
        assert!(three.read(&format!("/{name}")).is_err());
        assert!(four.read(&format!("/export/{name}")).is_err());
    }
    let character = three.create_character_device("/char", 1, 3, 0o600);
    let block = four.create_block_device("/export/block", 7, 123, 0o600);
    if allow_devices {
        character.unwrap();
        block.unwrap();
        for (name, major, minor) in [("char", 1, 3), ("block", 7, 123)] {
            let meta = fs::metadata(dir.0.join(name)).unwrap();
            assert_eq!(libc::major(meta.rdev()), major);
            assert_eq!(libc::minor(meta.rdev()), minor);
            let attr = three.metadata(&format!("/{name}")).unwrap();
            assert_eq!((attr.rdev.specdata1, attr.rdev.specdata2), (major, minor));
            assert!(three.read(&format!("/{name}")).is_err());
        }
        assert!(
            three
                .create_block_device("/overflow", u32::MAX, 0, 0o600)
                .is_err()
        );
        assert!(!dir.0.join("overflow").exists());
    } else {
        assert!(character.is_err() && block.is_err());
        assert!(!dir.0.join("char").exists() && !dir.0.join("block").exists());
    }
    three.unmount().unwrap();
    four.shutdown().unwrap();
    server.shutdown().unwrap();
}

#[test]
fn mknod_and_create_special_files_with_device_creation_disabled() {
    special_nodes(false);
}

#[test]
#[ignore = "requires root and CAP_MKNOD on the test filesystem"]
fn mknod_and_create_devices_with_opt_in() {
    special_nodes(true);
}
