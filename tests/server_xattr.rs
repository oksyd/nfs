#![cfg(all(
    feature = "server",
    any(feature = "blocking", feature = "tokio"),
    target_os = "linux"
))]

use nfs::server::{LocalFileSystem, Server};
#[cfg(feature = "blocking")]
use nfs::v4::{
    ACCESS4_XALIST, ACCESS4_XAREAD, ACCESS4_XAWRITE, SetXattrOption, Status, blocking::Client,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nfs-xattrs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.join("file"), b"data").unwrap();
        fs::set_permissions(dir.join("file"), fs::Permissions::from_mode(0o600)).unwrap();
        Self(dir)
    }

    fn start(&self) -> Server {
        Server::builder(LocalFileSystem::new(&self.0).unwrap())
            .root_squash(false)
            .bind("127.0.0.1:0")
            .unwrap()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "blocking")]
fn builder(server: &Server) -> nfs::v4::blocking::ClientBuilder {
    Client::builder("127.0.0.1")
        .initial_path("/export")
        .port(server.local_addr().port())
        .timeout(Some(Duration::from_secs(3)))
}

#[cfg(feature = "blocking")]
fn failure<T: std::fmt::Debug>(result: nfs::Result<T>, expected: Status) {
    let err = result.unwrap_err();
    assert!(
        matches!(err, nfs::Error::NfsV4{status, ..} if status == expected),
        "{err:?}, expected {expected:?}"
    );
}

const FILE: &str = "/export/file";

#[cfg(feature = "blocking")]
#[test]
fn xattrs_round_trip_atomic_conditions_pagination_and_access() {
    let root = Root::new();
    let server = root.start();
    let mut client = builder(&server).connect().unwrap();
    assert!(client.xattr_support(FILE).unwrap());
    assert!(client.xattr_support("/export").unwrap());
    let bits = ACCESS4_XAREAD | ACCESS4_XAWRITE | ACCESS4_XALIST;
    let mask = client.access(FILE, bits).unwrap();
    assert_eq!(mask.supported, bits);
    assert_eq!(mask.access, bits);
    failure(client.get_xattr(FILE, "missing"), Status::NoXattr);
    failure(client.remove_xattr(FILE, "missing"), Status::NoXattr);
    failure(
        client.set_xattr_with_option(FILE, "name", b"old", SetXattrOption::Replace),
        Status::NoXattr,
    );
    client
        .set_xattr_with_option(FILE, "name", b"\0\xff\0", SetXattrOption::Create)
        .unwrap();
    failure(
        client.set_xattr_with_option(FILE, "name", b"new", SetXattrOption::Create),
        Status::Exist,
    );
    assert_eq!(client.get_xattr(FILE, "name").unwrap(), b"\0\xff\0");
    client
        .set_xattr_with_option(FILE, "name", b"", SetXattrOption::Replace)
        .unwrap();
    assert_eq!(client.get_xattr(FILE, "name").unwrap(), b"");
    client.set_xattr(FILE, [0xff], b"binary name").unwrap();
    client.set_xattr(FILE, b"a", b"first").unwrap();
    failure(client.list_xattrs_page(FILE, 0, 23), Status::TooSmall);
    let page = client.list_xattrs_page(FILE, 0, 24).unwrap();
    assert_eq!(page.names, [b"a"]);
    assert!(!page.eof);
    let rest = client.list_xattrs_page(FILE, page.cookie, 32).unwrap();
    assert!(rest.eof);
    assert_eq!(rest.names, [b"name".to_vec(), vec![0xff]]);
    failure(client.list_xattrs_page(FILE, u64::MAX, 32), Status::Inval);
    assert_eq!(
        client.list_xattrs(FILE).unwrap(),
        [b"a".to_vec(), b"name".to_vec(), vec![0xff]]
    );
    client.remove_xattr(FILE, [0xff]).unwrap();
    failure(client.get_xattr(FILE, [0xff]), Status::NoXattr);
    client.set_xattr("/export", "key", b"directory").unwrap();
    assert_eq!(client.get_xattr("/export", "key").unwrap(), b"directory");
    failure(
        client.set_xattr(FILE, "big", &vec![0; 65537]),
        Status::XattrTooBig,
    );
    assert!(client.set_xattr(FILE, "a\0b", b"bad").is_err());
    assert!(client.get_xattr(FILE, "").is_err());
    client.shutdown().unwrap();

    let mut limited = builder(&server).max_dir_entries(1).connect().unwrap();
    assert!(limited.list_xattrs(FILE).is_err());
    limited.shutdown().unwrap();
    let mut old = builder(&server).max_minor_version(1).connect().unwrap();
    assert!(!old.xattr_support(FILE).unwrap());
    assert!(old.get_xattr(FILE, "name").is_err());
    failure(old.access(FILE, bits), Status::Inval);
    old.shutdown().unwrap();
}

#[cfg(feature = "blocking")]
#[test]
fn xattrs_protect_private_keys_symlinks_and_readonly_exports() {
    use nfs::server::{ClientRule, Export, ExportPolicy};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    let root = Root::new();
    let path = std::ffi::CString::new(root.0.join("file").as_os_str().as_bytes()).unwrap();
    // SAFETY: path and key are NUL-terminated and the verifier is eight bytes.
    assert_eq!(
        unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"user.nfs_rs.create_verifier".as_ptr(),
                b"original".as_ptr().cast(),
                8,
                0,
            )
        },
        0
    );
    symlink("file", root.0.join("link")).unwrap();
    let export = |read_only, all_squash| {
        Export::new(
            "/export",
            LocalFileSystem::new(&root.0).unwrap(),
            vec![
                ClientRule::new(
                    "127.0.0.1",
                    ExportPolicy {
                        read_only,
                        require_reserved_port: false,
                        root_squash: false,
                        all_squash,
                        anonuid: nfs::AuthSys::current().uid.wrapping_add(1),
                        ..ExportPolicy::default()
                    },
                )
                .unwrap(),
            ],
        )
    };
    let start = |ro, squash| {
        Server::from_exports(vec![export(ro, squash)])
            .unwrap()
            .bind("127.0.0.1:0")
            .unwrap()
    };
    {
        let server = start(false, false);
        let mut client = builder(&server).connect().unwrap();
        assert!(client.xattr_support(FILE).unwrap());
        let reserved = "nfs_rs.create_verifier";
        failure(client.get_xattr(FILE, reserved), Status::Access);
        failure(
            client.set_xattr(FILE, reserved, b"overwrite"),
            Status::Access,
        );
        failure(client.remove_xattr(FILE, reserved), Status::Access);
        failure(
            client.set_xattr("/export/link", "via-link", b"bad"),
            Status::WrongType,
        );
        client
            .set_xattr(FILE, "security.capability", b"value")
            .unwrap();
        assert_eq!(client.list_xattrs(FILE).unwrap(), [b"security.capability"]);
        let mut bytes = [0u8; 8];
        // SAFETY: these are terminated names and an eight-byte writable buffer.
        let size = unsafe {
            libc::getxattr(
                path.as_ptr(),
                c"user.security.capability".as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        assert_eq!(size, 5);
        assert_eq!(&bytes[..5], b"value");
        client.shutdown().unwrap();
    }
    {
        let server = start(true, false);
        let mut client = builder(&server).connect().unwrap();
        assert_eq!(
            client.get_xattr(FILE, "security.capability").unwrap(),
            b"value"
        );
        failure(client.set_xattr(FILE, "a", b"x"), Status::ReadOnlyFs);
        failure(
            client.remove_xattr(FILE, "security.capability"),
            Status::ReadOnlyFs,
        );
        let mask = client.access(FILE, ACCESS4_XAWRITE).unwrap();
        assert_eq!(mask.access, 0);
        assert_eq!(mask.supported, ACCESS4_XAWRITE);
        client.shutdown().unwrap();
    }
    {
        let server = start(false, true);
        let mut client = builder(&server).connect().unwrap();
        failure(client.set_xattr(FILE, "a", b"x"), Status::Access);
        failure(
            client.remove_xattr(FILE, "security.capability"),
            Status::Access,
        );
        failure(
            client.get_xattr(FILE, "security.capability"),
            Status::Access,
        );
        failure(client.list_xattrs(FILE), Status::Access);
        client.shutdown().unwrap();
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_xattrs_mutate_and_list() -> nfs::Result<()> {
    let root = Root::new();
    let server = root.start();
    let mut client = nfs::v4::tokio::Client::builder("127.0.0.1")
        .initial_path("/export")
        .port(server.local_addr().port())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .await?;
    assert!(client.xattr_support(FILE).await?);
    client.set_xattr(FILE, "tag", b"tokio").await?;
    assert_eq!(client.get_xattr(FILE, "tag").await?, b"tokio");
    assert_eq!(client.list_xattrs(FILE).await?, [b"tag"]);
    client.remove_xattr(FILE, "tag").await?;
    assert!(client.list_xattrs(FILE).await?.is_empty());
    client.shutdown().await
}
