//! Optional Linux interoperability checks. Only run against disposable exports.
#![cfg(feature = "blocking")]

use nfs::{Result, v3, v4};

fn unique(prefix: &str) -> String {
    format!(
        "{}/nfs-extended-{}-{}",
        prefix.trim_end_matches('/'),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

#[test]
fn linux_nfsacl_interoperability() -> Result<()> {
    let Ok(target) = std::env::var("NFS_RS_V3_TARGET") else {
        return Ok(());
    };
    if std::env::var_os("NFS_RS_EXTENDED_LIVE").is_none() {
        return Ok(());
    }
    let mut c = v3::blocking::Client::connect(&target)?;
    let path = unique(&std::env::var("NFS_RS_TEST_PREFIX").unwrap_or_else(|_| "/".into()));
    c.write(&path, b"acl")?;
    let result = (|| -> Result<()> {
        let mut attrs = c.get_posix_acl(&path)?;
        attrs.access.mask = Some(4);
        attrs.access.users.insert(19231, 4);
        c.set_posix_acl(&path, &attrs)?;
        assert_eq!(c.get_posix_acl(&path)?, attrs);
        Ok(())
    })();
    let cleanup = c.remove(&path);
    let stop = c.unmount();
    result.and(cleanup).and(stop)
}

#[test]
fn linux_parallel_raw_names_xattr_and_acl() -> Result<()> {
    let Ok(host) = std::env::var("NFS_RS_V4_HOST") else {
        return Ok(());
    };
    if std::env::var_os("NFS_RS_EXTENDED_LIVE").is_none() {
        return Ok(());
    }
    let mut c = v4::blocking::Client::builder(host)
        .session_slots(4)
        .read_size(8192)
        .connect()?;
    let prefix = std::env::var("NFS_RS_V4_PREFIX").unwrap_or_else(|_| "/".into());
    let path = nfs::path::from_bytes(&[unique(&prefix).as_bytes(), b"-\xff"].concat())?;
    let data = (0..120187).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    c.write(&path, &data)?;
    let result = (|| -> Result<()> {
        assert!(c.session_slots() > 1);
        assert_eq!(c.read_range_parallel(&path, 11, 150000)?, data[11..]);
        assert_eq!(c.read_range_parallel(&path, 45, 24000)?, data[45..24045]);
        assert!(!c.get_acl(&path)?.is_empty());
        if c.xattr_support(&path)? {
            c.set_xattr(&path, b"opaque", b"\x00\xff")?;
            assert_eq!(c.get_xattr(&path, b"opaque")?, b"\x00\xff");
            assert!(c.list_xattrs(&path)?.contains(&b"opaque".to_vec()));
            c.remove_xattr(&path, b"opaque")?;
        }
        Ok(())
    })();
    let cleanup = c.remove(&path);
    let stop = c.shutdown();
    result.and(cleanup).and(stop)
}
