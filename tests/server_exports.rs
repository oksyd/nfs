#![cfg(all(feature = "server", feature = "blocking", target_os = "linux"))]
use nfs::server::{ClientRule, Export, Server};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};

struct Paths(PathBuf);
impl Paths {
    fn new() -> Self {
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes).unwrap();
        let path = std::env::temp_dir().join(format!("nfs-exports-{}", u64::from_le_bytes(bytes)));
        fs::create_dir(&path).unwrap();
        for name in ["a", "b", "private"] {
            fs::create_dir(path.join(name)).unwrap();
            fs::set_permissions(path.join(name), fs::Permissions::from_mode(0o777)).unwrap();
            fs::write(path.join(name).join("same"), name).unwrap();
        }
        Self(path)
    }
    fn config(&self, client: &str) -> String {
        let root = self.0.display();
        format!(
            "/files/a={root}/a *(ro,insecure) {client}\n/files/b={root}/b 127.*.*.*(ro,insecure)\n/hidden={root}/private 192.0.2.0/24(insecure,rw)\n"
        )
    }
    fn start(&self) -> Server {
        Server::from_exports(
            Export::parse(&self.config("127.0.0.0/8(insecure,rw,no_root_squash)")).unwrap(),
        )
        .unwrap()
        .bind("127.0.0.1:0")
        .unwrap()
    }
}
impl Drop for Paths {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn three(server: &Server, path: &str) -> nfs::Result<nfs::v3::blocking::Client> {
    nfs::v3::blocking::ClientBuilder::from_target(&format!("127.0.0.1:{path}"))?
        .mount_port(server.local_addr().port())
        .nfs_port(server.local_addr().port())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
}
fn four(server: &Server) -> nfs::v4::blocking::Client {
    nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(server.local_addr().port())
        .initial_path("/files/a")
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap()
}
#[test]
fn overlapping_backend_node_numbers_have_distinct_handles_and_permissions() {
    let dirs = Paths::new();
    let server = dirs.start();
    let mut a = three(&server, "/files/a").unwrap();
    let mut b = three(&server, "/files/b").unwrap();
    let mut v4 = four(&server);
    assert_eq!(a.read("/same").unwrap(), b"a");
    assert_eq!(b.read("/same").unwrap(), b"b");
    assert_ne!(a.getattr("/").unwrap().fsid, b.getattr("/").unwrap().fsid);
    assert!(three(&server, "/hidden").is_err());
    assert!(v4.getattr("/hidden").is_err());
    assert_eq!(
        v4.read_dir("/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect::<Vec<_>>(),
        ["files"]
    );
    assert_eq!(
        v4.read_dir("/files")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(v4.read("/files/b/same").unwrap(), b"b");
    a.write("/first", b"abc").unwrap();
    assert_eq!(v4.read("/files/a/first").unwrap(), b"abc");
    assert!(v4.write("/files/b/second", b"second").is_err());
    assert!(b.mkdir("/dir", 0o755).is_err());
    assert!(v4.rename("/files/b/same", "/files/a/stolen").is_err());
    assert!(v4.hard_link("/files/b/same", "/files/a/link").is_err());
    assert!(!dirs.0.join("a/stolen").exists());
    assert!(!dirs.0.join("a/link").exists());
    assert_eq!(server.mounts().len(), 2);
}
#[test]
fn reload_rechecks_issued_handles_and_validates_before_publication() {
    let dirs = Paths::new();
    let server = dirs.start();
    let mut a = three(&server, "/files/a").unwrap();
    let mut v4 = four(&server);
    a.write("/first", b"initial").unwrap();
    assert!(
        server
            .reload_exports_text(&dirs.config("127.0.0.1(typo)"))
            .is_err()
    );
    v4.write("/files/a/first", b"updated").unwrap();
    server
        .reload_exports_text(&dirs.config("127.0.0.1(ro,insecure)"))
        .unwrap();
    assert!(a.write("/first", b"forbidden").is_err());
    assert!(v4.write("/files/a/first", b"forbidden").is_err());
    assert_eq!(a.read("/first").unwrap(), b"updated");
    let denied = dirs
        .config("")
        .replacen("*(ro,insecure)", "192.0.2.1(rw,insecure)", 1);
    server.reload_exports_text(&denied).unwrap();
    assert!(a.getattr("/").is_err());
    assert!(v4.getattr("/files/a").is_err());
    assert_eq!(v4.read("/files/b/same").unwrap(), b"b");
    let replace = format!("/files/a={}/private *(rw,insecure)", dirs.0.display());
    server.reload_exports_text(&replace).unwrap();
    assert!(a.read("/same").is_err());
    assert_eq!(
        three(&server, "/files/a").unwrap().read("/same").unwrap(),
        b"private"
    );
}
#[test]
fn rejects_invalid_rules_duplicate_exports_and_aliases() {
    for rule in [
        "127.0.0.1/33",
        "127.*",
        "::1/129",
        "*(rw,ro)",
        "*(anonuid=4294967295)",
        "*(async)",
        "*(rw,foo)",
        "*(secure,insecure)",
    ] {
        assert!(rule.parse::<ClientRule>().is_err(), "{rule}");
    }
    let dirs = Paths::new();
    let root = dirs.0.display();
    for text in [
        format!("/a={root}/a *\n/b={root}/a *"),
        format!("/a={root}/a *\n/a/b={root}/b *"),
        format!("/a={root} *\n/b={root}/b *"),
        format!("/a={root}/a"),
    ] {
        assert!(Export::parse(&text).is_err(), "{text}");
    }
    assert!("192.168.*.*(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,no_root_squash,no_all_squash)".parse::<ClientRule>().is_ok());
}
#[test]
fn drained_local_migration_preserves_data_and_rejects_old_handles() {
    let dirs = Paths::new();
    let server = dirs.start();
    let mut v4 = four(&server);
    let mut old = three(&server, "/files/a").unwrap();
    let mut unaffected = three(&server, "/files/b").unwrap();
    old.write("/data", b"before").unwrap();
    let lock = v4.write_lock("/files/a/data", 0, 1).unwrap();
    let destination = dirs.0.join("destination");
    assert!(
        server
            .migrate_local_export("/files/a", &destination)
            .is_err()
    );
    assert!(!destination.exists());
    v4.unlock(lock).unwrap();
    assert!(
        server
            .migrate_local_export("/files/a", dirs.0.join("b/bad"))
            .is_err()
    );
    assert!(server.migrate_local_export("/files/a", &dirs.0).is_err());
    assert_eq!(old.read("/data").unwrap(), b"before");
    server
        .migrate_local_export("/files/a", &destination)
        .unwrap();
    assert!(old.read("/data").is_err());
    assert_eq!(unaffected.read("/same").unwrap(), b"b");
    let mut fresh = three(&server, "/files/a").unwrap();
    assert_eq!(fresh.read("/data").unwrap(), b"before");
    v4.write("/files/a/data", b"after").unwrap();
    assert_eq!(fs::read(destination.join("data")).unwrap(), b"after");
    assert_eq!(fs::read(dirs.0.join("a/data")).unwrap(), b"before");
}
#[test]
fn moved_export_returns_referral_but_no_local_data() {
    use nfs::v4::{Bitmap, Status};
    let dirs = Paths::new();
    let server = dirs.start();
    let mut old = three(&server, "/files/a").unwrap();
    let mut v4 = four(&server);
    assert!(
        server
            .redirect_export("/files/a", "target.example.test", "/../bad")
            .is_err()
    );
    server
        .redirect_export("/files/a", "target.example.test", "/new/files")
        .unwrap();
    assert!(matches!(
        v4.file_handle("/files/a"),
        Err(nfs::Error::NfsV4 {
            status: Status::Moved,
            ..
        })
    ));
    assert!(matches!(
        v4.read("/files/a/same"),
        Err(nfs::Error::NfsV4 {
            status: Status::Moved,
            ..
        })
    ));
    let f = v4
        .getattr_values("/files/a", Bitmap::from_attrs(&[1, 24]).unwrap())
        .unwrap();
    assert_eq!(f.attrmask, Bitmap::from_attrs(&[24]).unwrap());
    let mut expected = Vec::new();
    fn component(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
        out.resize(out.len().next_multiple_of(4), 0);
    }
    expected.extend_from_slice(&2u32.to_be_bytes());
    component(&mut expected, "files");
    component(&mut expected, "a");
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend_from_slice(&1u32.to_be_bytes());
    component(&mut expected, "target.example.test");
    expected.extend_from_slice(&2u32.to_be_bytes());
    component(&mut expected, "new");
    component(&mut expected, "files");
    assert_eq!(f.attr_vals, expected);
    assert!(old.read("/same").is_err());
    assert!(three(&server, "/files/a").is_err());
    assert_eq!(v4.read("/files/b/same").unwrap(), b"b");
    server
        .reload_exports_text(&dirs.config("127.0.0.1(rw,insecure)"))
        .unwrap();
    assert_eq!(v4.read("/files/a/same").unwrap(), b"a");
}

#[test]
fn squash_and_reserved_port_follow_the_most_specific_rule() {
    use std::os::unix::fs::MetadataExt;
    let dirs = Paths::new();
    let file = dirs.0.join("a/same");
    let meta = fs::metadata(&file).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let server = dirs.start();
    let auth = nfs::AuthSys::new("example", 90001, 90002, vec![0, 1]);
    let port = server.local_addr().port();
    let mut a = nfs::v3::blocking::Client::builder("127.0.0.1", "/files/a")
        .nfs_port(port)
        .mount_port(port)
        .auth_sys(auth.clone())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    let mut v4 = nfs::v4::blocking::Client::builder("127.0.0.1")
        .port(port)
        .initial_path("/files/a")
        .auth_sys(auth)
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    assert!(a.read("/same").is_err());
    assert!(v4.read("/files/a/same").is_err());
    let policy = format!(
        "127.0.0.1(sec=sys,rw,insecure,all_squash,anonuid={},anongid={})",
        meta.uid(),
        meta.gid()
    );
    server.reload_exports_text(&dirs.config(&policy)).unwrap();
    assert_eq!(a.read("/same").unwrap(), b"a");
    assert_eq!(v4.read("/files/a/same").unwrap(), b"a");
    assert!(
        server
            .reload_exports_text(&dirs.config("127.0.0.1(sec=krb5p)"))
            .is_err()
    );
    assert_eq!(a.read("/same").unwrap(), b"a");
    server
        .reload_exports_text(&dirs.config("127.0.0.1(secure,rw)"))
        .unwrap();
    assert!(three(&server, "/files/a").is_err());
    assert!(a.getattr("/").is_err());
    assert!(v4.getattr("/files/a").is_err());
}

#[test]
fn rejects_unsupported_security_and_separately_constructed_aliases() {
    let dirs = Paths::new();
    let root = dirs.0.display();
    for rule in [
        "*(sec=sys:sys)",
        "*(sec=)",
        "*(sec=krb)",
        "*(sec=sys,sec=krb5p)",
    ] {
        assert!(rule.parse::<ClientRule>().is_err());
    }
    let entries = Export::parse(&format!("/a={root}/a *(sec=krb5p:krb5i)")).unwrap();
    assert_eq!(entries[0].rules()[0].security_flavors(), [390005, 390004]);
    assert!(
        Server::from_exports(entries)
            .unwrap()
            .bind("127.0.0.1:0")
            .is_err()
    );
    let mut entries = Export::parse(&format!("/a={root}/a *")).unwrap();
    entries.extend(Export::parse(&format!("/b={root} *")).unwrap());
    assert!(
        Server::from_exports(entries)
            .unwrap()
            .bind("127.0.0.1:0")
            .is_err()
    );
}
