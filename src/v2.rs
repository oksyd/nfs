//! Legacy NFSv2 client over TCP or UDP with MOUNT v1.
//!
//! Paths are relative to the mounted export. A transfer uses at most 8192 bytes
//! per call. The protocol has 32-bit sizes, offsets and directory cookies.
//! Use [`crate::path`] for byte-oriented names. NFSv2 has no atomic exclusive
//! create or session recovery. After an interrupted write, check the file.
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! # {
//! let mut c = nfs::v2::blocking::Client::connect("files.example.com:/export")?;
//! let bytes = c.read("/report.txt")?;
//! c.unmount()?;
//! # }
//! # Ok::<(), nfs::Error>(())
//! ```
use crate::v3::{
    FileAttr, FileType, MountStatus, NfsStatus, NfsTime, RemoteTarget, SetAttr, SetTime, Transport,
    client::normalize_path, proto::SpecData,
};
use crate::xdr::{Decoder, Encode, Encoder};
use crate::{Auth, AuthSys, Error, Result};

const NFS: u32 = 100003;
const MOUNT: u32 = 100005;
const MAX: u32 = 8192;
type Handle = [u8; 32];

/// Connection and authentication options shared by both clients.
#[derive(Clone, Debug)]
pub struct Options {
    /// RPC transport. Defaults to TCP.
    pub transport: Transport,
    /// Use this NFS port instead of portmapper discovery.
    pub nfs_port: Option<u16>,
    /// Use this MOUNT v1 port instead of portmapper discovery.
    pub mount_port: Option<u16>,
    /// Require a privileged local source port. Disabled by default.
    pub reserved_port: bool,
    /// Per-operation socket timeout. Defaults to five seconds.
    pub timeout: Option<std::time::Duration>,
    /// Credentials for MOUNT and NFS. Defaults to the process identity.
    pub auth: Auth,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            transport: Transport::Tcp,
            nfs_port: None,
            mount_port: None,
            reserved_port: false,
            timeout: Some(std::time::Duration::from_secs(5)),
            auth: Auth::sys(AuthSys::current()),
        }
    }
}

/// Capacity and transfer size reported by STATFS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space {
    /// Preferred transfer size in bytes.
    pub transfer_size: u32,
    /// Size of one filesystem block in bytes.
    pub block_size: u32,
    /// Total filesystem blocks.
    pub blocks: u32,
    /// Free blocks, including those reserved for privileged users.
    pub free_blocks: u32,
    /// Blocks available to unprivileged users.
    pub available_blocks: u32,
}

struct Args(Encoder);
impl Args {
    fn handle(handle: &Handle) -> Self {
        let mut e = Encoder::new();
        e.write_fixed_opaque(handle);
        Self(e)
    }
    fn path(path: &str) -> Result<Self> {
        let mut e = Encoder::new();
        e.write_string(path, 1024)?;
        Ok(Self(e))
    }
    fn entry(handle: &Handle, name: &str) -> Result<Self> {
        let mut a = Self::handle(handle);
        a.0.write_name(name, 255)?;
        Ok(a)
    }
    fn attrs(mut self, set: &SetAttr) -> Result<Self> {
        if [set.mode, set.uid, set.gid].contains(&Some(u32::MAX))
            || set.size.is_some_and(|n| n >= u32::MAX.into())
        {
            return Err(Error::Protocol(
                "attribute collides with NFSv2 unset sentinel".into(),
            ));
        }
        for v in [set.mode, set.uid, set.gid, set.size.map(|n| n as u32)] {
            self.0.write_u32(v.unwrap_or(u32::MAX));
        }
        for t in [set.atime, set.mtime] {
            let (sec, micro) = match t {
                SetTime::DontChange => (u32::MAX, u32::MAX),
                SetTime::ServerTime => (0, 1_000_000),
                SetTime::ClientTime(t) if t.nseconds < 1_000_000_000 => {
                    (t.seconds, t.nseconds / 1000)
                }
                _ => return Err(Error::Protocol("invalid timestamp".into())),
            };
            self.0.write_u32(sec);
            self.0.write_u32(micro);
        }
        Ok(self)
    }
}
impl Encode for Args {
    fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
        e.write_fixed_opaque(self.0.as_slice());
        Ok(())
    }
}
fn handle(d: &mut Decoder<'_>) -> Result<Handle> {
    let mut h = [0; 32];
    h.copy_from_slice(d.read_fixed_opaque(32)?);
    Ok(h)
}
fn time(d: &mut Decoder<'_>) -> Result<NfsTime> {
    let seconds = d.read_u32()?;
    let micros = d.read_u32()?;
    if micros >= 1_000_000 {
        return Err(Error::Protocol("invalid NFSv2 microseconds".into()));
    }
    Ok(NfsTime {
        seconds,
        nseconds: micros * 1000,
    })
}
fn attrs(d: &mut Decoder<'_>) -> Result<FileAttr> {
    let kind = d.read_u32()?;
    let mode = d.read_u32()?;
    let nlink = d.read_u32()?;
    let uid = d.read_u32()?;
    let gid = d.read_u32()?;
    let size = d.read_u32()?.into();
    d.read_u32()?;
    let dev = d.read_u32()?;
    let file_type = match kind {
        1 => FileType::Regular,
        2 => FileType::Directory,
        3 => FileType::BlockDevice,
        4 if dev == u32::MAX => FileType::Fifo,
        4 => FileType::CharacterDevice,
        5 => FileType::Symlink,
        6 => FileType::Socket,
        8 => FileType::Fifo,
        _ => return Err(Error::Protocol("unknown NFSv2 file type".into())),
    };
    Ok(FileAttr {
        file_type,
        mode: mode & 0o7777,
        nlink,
        uid,
        gid,
        size,
        used: u64::from(d.read_u32()?) * 512,
        rdev: SpecData {
            specdata1: dev >> 8,
            specdata2: dev & 255,
        },
        fsid: d.read_u32()?.into(),
        fileid: d.read_u32()?.into(),
        atime: time(d)?,
        mtime: time(d)?,
        ctime: time(d)?,
    })
}
fn entry(d: &mut Decoder<'_>) -> Result<Handle> {
    let h = handle(d)?;
    attrs(d)?;
    Ok(h)
}
fn empty(_: &mut Decoder<'_>) -> Result<()> {
    Ok(())
}
fn response<T>(
    body: &[u8],
    op: u32,
    decode: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
) -> Result<T> {
    const NAMES: [&str; 18] = [
        "NULL",
        "GETATTR",
        "SETATTR",
        "ROOT",
        "LOOKUP",
        "READLINK",
        "READ",
        "WRITECACHE",
        "WRITE",
        "CREATE",
        "REMOVE",
        "RENAME",
        "LINK",
        "SYMLINK",
        "MKDIR",
        "RMDIR",
        "READDIR",
        "STATFS",
    ];
    let mut d = Decoder::new(body);
    let status = NfsStatus::from_u32(d.read_u32()?);
    if status != NfsStatus::Ok {
        d.finish()?;
        return Err(Error::nfs(NAMES[op as usize], status));
    }
    let value = decode(&mut d)?;
    d.finish()?;
    Ok(value)
}

macro_rules! client {
    ($rpc:ident, $port:path, [$($async:tt)*], [$($wait:tt)*], [$($unpin:tt)*]) => {
        use super::*;
        use crate::v3::$rpc::RpcClient;

        /// An NFSv2 connection and its MOUNT v1 registration.
        #[derive(Debug)]
        pub struct Client {
            rpc: RpcClient,
            mount: RpcClient,
            export: String,
            root: Handle,
            transfer: u32,
        }
        impl Client {
            /// Mounts `host:/export` with default options.
            ///
            /// # Errors
            ///
            /// Returns discovery, connection, MOUNT or STATFS failures.
            pub $($async)* fn connect(target: &str) -> Result<Self> {
                Self::connect_with_options(target, Options::default())$($wait)*
            }
            /// Resolves any unspecified ports and mounts an export with explicit options.
            ///
            /// # Errors
            ///
            /// Rejects malformed targets and zero ports. Propagates discovery, RPC and server errors.
            pub $($async)* fn connect_with_options(target: &str, o: Options) -> Result<Self> {
                let RemoteTarget { host, export } = RemoteTarget::parse(target)?;
                if export.contains('\0')
                    || export.len() > 1024
                    || o.mount_port == Some(0)
                    || o.nfs_port == Some(0)
                {
                    return Err(Error::InvalidTarget(target.into()));
                }
                let port = match o.nfs_port {
                    Some(p) => p,
                    None => $port(&host, NFS, 2, o.timeout, o.transport, o.reserved_port)$($wait)*?,
                };
                let mport = match o.mount_port {
                    Some(p) => p,
                    None => $port(&host, MOUNT, 1, o.timeout, o.transport, o.reserved_port)$($wait)*?,
                };
                let rpc = RpcClient::connect_transport_with_reserved_port(
                    (host.as_str(), port),
                    o.auth.clone(),
                    o.timeout,
                    o.transport,
                    o.reserved_port,
                )
                $($wait)*?;
                let mut mount = RpcClient::connect_transport_with_reserved_port(
                    (host.as_str(), mport),
                    o.auth,
                    o.timeout,
                    o.transport,
                    o.reserved_port,
                )
                $($wait)*?;
                let reply = mount.call(MOUNT, 1, 1, &Args::path(&export)?)$($wait)*?;
                let mut d = Decoder::new(&reply);
                let status = MountStatus::from_u32(d.read_u32()?);
                if status != MountStatus::Ok {
                    d.finish()?;
                    return Err(Error::Mount { status });
                }
                let root = handle(&mut d)?;
                d.finish()?;
                let mut c = Self {
                    rpc,
                    mount,
                    export,
                    root,
                    transfer: MAX,
                };
                match c.statfs()$($wait)* {
                    Ok(stat) => c.transfer = stat.transfer_size.clamp(1, MAX),
                    Err(e) => {
                        let _ = c.unmount()$($wait)*;
                        return Err(e);
                    }
                }
                Ok(c)
            }
            $($async)* fn call<T>(
                &mut self,
                op: u32,
                args: Args,
                parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
            ) -> Result<T> {
                response(&self.rpc.call(NFS, 2, op, &args)$($wait)*?, op, parse)
            }
            $($async)* fn walk(&mut self, parts: &[&str]) -> Result<Handle> {
                let mut current = self.root;
                for component in parts {
                    current = self
                        .call(4, Args::entry(&current, component)?, entry)
                        $($wait)*?;
                }
                Ok(current)
            }
            $($async)* fn object(&mut self, path: &str) -> Result<Handle> {
                self.walk(&normalize_path(path)?)$($wait)*
            }
            $($async)* fn name(&mut self, path: &str) -> Result<Args> {
                let mut parts = normalize_path(path)?;
                let name = parts.pop().ok_or_else(|| Error::InvalidPath(path.into()))?;
                Args::entry(&self.walk(&parts)$($wait)*?, name)
            }
            /// Retrieves filesystem statistics for the mounted export.
            ///
            /// # Errors
            ///
            /// Returns STATFS, decoding or transport errors.
            pub $($async)* fn statfs(&mut self) -> Result<Space> {
                self.call(17, Args::handle(&self.root), |d| {
                    Ok(Space {
                        transfer_size: d.read_u32()?,
                        block_size: d.read_u32()?,
                        blocks: d.read_u32()?,
                        free_blocks: d.read_u32()?,
                        available_blocks: d.read_u32()?,
                    })
                })
                $($wait)*
            }
            /// Returns file attributes without following a final symbolic link.
            ///
            /// # Errors
            ///
            /// Returns lookup, GETATTR or RPC errors.
            pub $($async)* fn getattr(&mut self, path: &str) -> Result<FileAttr> {
                let h = self.object(path)$($wait)*?;
                self.call(1, Args::handle(&h), attrs)$($wait)*
            }
            /// Updates selected fields, truncating timestamps to microseconds.
            ///
            /// # Errors
            ///
            /// Rejects attributes outside the v2 range and returns lookup or SETATTR errors.
            pub $($async)* fn setattr(&mut self, path: &str, set: &SetAttr) -> Result<FileAttr> {
                let h = self.object(path)$($wait)*?;
                self.call(2, Args::handle(&h).attrs(set)?, attrs)$($wait)*
            }
            /// Reads all file contents into memory.
            ///
            /// # Errors
            ///
            /// Returns lookup, read or response validation errors.
            pub $($async)* fn read(&mut self, path: &str) -> Result<Vec<u8>> {
                self.read_range(path, 0, u32::MAX)$($wait)*
            }
            /// Reads at most `count` bytes from a 32-bit file offset.
            ///
            /// # Errors
            ///
            /// Returns errors on overflow, lookup failure or failed READ requests.
            pub $($async)* fn read_range(
                &mut self,
                path: &str,
                offset: u32,
                count: u32,
            ) -> Result<Vec<u8>> {
                let mut bytes=Vec::new();
                self.read_range_to_writer(path,offset,count,&mut bytes)$($wait)*?;
                Ok(bytes)
            }

            /// Streams the entire file to a writer, returning its length.
            /// The caller is responsible for flushing the writer.
            ///
            /// # Errors
            ///
            /// Returns lookup, read or writer errors. The writer may already
            /// contain a prefix of the file.
            pub $($async)* fn read_to_writer<W: Writer + $($unpin)* ?Sized>(
                &mut self,
                path: &str,
                writer: &mut W,
            ) -> Result<u64> {
                self.read_range_to_writer(path, 0, u32::MAX, writer)$($wait)*
            }

            /// Copies at most `count` bytes from the file starting at `offset`.
            /// Short reads resume at the first byte not yet delivered.
            ///
            /// # Errors
            ///
            /// Returns errors for overflowing ranges, remote I/O failures or
            /// local writer failures. On error a partial result may remain.
            pub $($async)* fn read_range_to_writer<W: Writer + $($unpin)* ?Sized>(
                &mut self,
                path: &str,
                mut offset: u32,
                mut count: u32,
                writer: &mut W,
            ) -> Result<u64> {
                let start = offset;
                offset
                    .checked_add(count)
                    .ok_or_else(|| Error::Protocol("NFSv2 read range overflows".into()))?;
                let h = self.object(path)$($wait)*?;
                while count > 0 {
                    let n = count.min(self.transfer);
                    let mut args = Args::handle(&h);
                    for value in [offset, n, n] {
                        args.0.write_u32(value);
                    }
                    let (data, size) = self
                        .call(6, args, |d| {
                            Ok({
                                let a = attrs(d)?;
                                (d.read_opaque_vec(n as usize)?, a.size)
                            })
                        })
                        $($wait)*?;
                    if data.is_empty() {
                        break;
                    }
                    offset += data.len() as u32;
                    count -= data.len() as u32;
                    writer.write_all(&data)$($wait)*?;
                    if u64::from(offset) >= size {
                        break;
                    }
                }
                Ok(u64::from(offset - start))
            }
            /// Creates or truncates a regular file, then writes synchronous chunks.
            /// A failed transfer may leave partial contents.
            ///
            /// # Errors
            ///
            /// Returns errors for oversized data, invalid paths or failed CREATE or WRITE operations.
            pub $($async)* fn write(&mut self, path: &str, data: &[u8]) -> Result<()> {
                u32::try_from(data.len()).map_err(|_| Error::LengthOutOfRange { len: data.len() })?;
                let mut set = SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                };
                let h = match self.object(path)$($wait)* {
                    Ok(h) => {
                        self.call(2, Args::handle(&h).attrs(&set)?, attrs)$($wait)*?;
                        h
                    }
                    Err(e) if e.is_not_found() => {
                        set.mode = Some(0o644);
                        let args = self.name(path)$($wait)*?.attrs(&set)?;
                        self.call(9, args, entry)$($wait)*?
                    }
                    Err(e) => return Err(e),
                };
                self.write_handle(h, 0, data)$($wait)*
            }
            /// Writes data to an existing file without truncation.
            ///
            /// # Errors
            ///
            /// Returns overflow, lookup, transport or WRITE errors. Earlier chunks may persist.
            pub $($async)* fn write_at(&mut self, path: &str, offset: u32, data: &[u8]) -> Result<()> {
                let h = self.object(path)$($wait)*?;
                self.write_handle(h, offset, data)$($wait)*
            }
            $($async)* fn write_handle(&mut self, h: Handle, mut offset: u32, data: &[u8]) -> Result<()> {
                if data.len() > (u32::MAX - offset) as usize {
                    return Err(Error::LengthOutOfRange { len: data.len() });
                }
                for chunk in data.chunks(self.transfer as usize) {
                    let mut args = Args::handle(&h);
                    for n in [offset, offset, chunk.len() as u32] {
                        args.0.write_u32(n);
                    }
                    args.0.write_opaque(chunk, MAX as usize)?;
                    self.call(8, args, attrs)$($wait)*?;
                    offset += chunk.len() as u32;
                }
                Ok(())
            }
            /// Creates a directory with the requested permission bits.
            ///
            /// # Errors
            ///
            /// Returns lookup, MKDIR or transport failures.
            pub $($async)* fn mkdir(&mut self, path: &str, mode: u32) -> Result<()> {
                let args = self.name(path)$($wait)*?.attrs(&SetAttr::mode(mode))?;
                self.call(14, args, entry)$($wait)*.map(|_| ())
            }
            /// Unlinks a non-directory entry.
            ///
            /// # Errors
            ///
            /// Returns path, permission or REMOVE errors.
            pub $($async)* fn remove(&mut self, path: &str) -> Result<()> {
                let args = self.name(path)$($wait)*?;
                self.call(10, args, empty)$($wait)*
            }
            /// Removes an empty directory.
            ///
            /// # Errors
            ///
            /// Returns lookup and RMDIR errors, including a non-empty directory.
            pub $($async)* fn rmdir(&mut self, path: &str) -> Result<()> {
                let args = self.name(path)$($wait)*?;
                self.call(15, args, empty)$($wait)*
            }
            /// Renames an entry within the mounted filesystem.
            ///
            /// # Errors
            ///
            /// Returns lookup, RENAME or transport failures.
            pub $($async)* fn rename(&mut self, from: &str, to: &str) -> Result<()> {
                let mut args = self.name(from)$($wait)*?;
                args.0.write_fixed_opaque(self.name(to)$($wait)*?.0.as_slice());
                self.call(11, args, empty)$($wait)*
            }
            /// Creates another hard link to a file.
            ///
            /// # Errors
            ///
            /// Returns lookup, LINK or transport failures.
            pub $($async)* fn link(&mut self, source: &str, to: &str) -> Result<()> {
                let mut args = Args::handle(&self.object(source)$($wait)*?);
                args.0.write_fixed_opaque(self.name(to)$($wait)*?.0.as_slice());
                self.call(12, args, empty)$($wait)*
            }
            /// Creates a symbolic link with the given stored target.
            ///
            /// # Errors
            ///
            /// Returns lookup, target encoding or SYMLINK errors.
            pub $($async)* fn symlink(&mut self, target: &str, path: &str) -> Result<()> {
                let mut args = self.name(path)$($wait)*?;
                args.0.write_path(target, 1024)?;
                self.call(13, args.attrs(&SetAttr::mode(0o777))?, empty)
                    $($wait)*
            }
            /// Reads the stored symbolic link target.
            ///
            /// # Errors
            ///
            /// Returns lookup, READLINK or target decoding errors.
            pub $($async)* fn readlink(&mut self, path: &str) -> Result<String> {
                let h = self.object(path)$($wait)*?;
                self.call(5, Args::handle(&h), |d| Ok(d.read_path(1024)?))
                    $($wait)*
            }
            /// Collects names across READDIR pages, omitting dot entries.
            ///
            /// # Errors
            ///
            /// Returns errors on invalid paths, malformed pages, repeated cookies,
            /// more than one million entries or RPC failure.
            pub $($async)* fn read_dir(&mut self, path: &str) -> Result<Vec<String>> {
                let h = self.object(path)$($wait)*?;
                let mut cookie = 0;
                let mut seen = std::collections::HashSet::new();
                let mut names = Vec::new();
                loop {
                    let previous = cookie;
                    let mut args = Args::handle(&h);
                    args.0.write_u32(cookie);
                    args.0.write_u32(MAX);
                    let eof = self
                        .call(16, args, |d| {
                            while d.read_bool()? {
                                d.read_u32()?;
                                let name = d.read_name(255)?;
                                cookie = d.read_u32()?;
                                if cookie == 0 || seen.len() >= 1_000_000 || !seen.insert(cookie) {
                                    return Err(Error::Protocol(
                                        "invalid or excessive NFSv2 directory cookies".into(),
                                    ));
                                }
                                if !matches!(name.as_str(), "." | "..") {
                                    names.push(name);
                                }
                            }
                            Ok(d.read_bool()?)
                        })
                        $($wait)*?;
                    if eof {
                        break;
                    }
                    if cookie == previous {
                        return Err(Error::Protocol("READDIR returned an empty page".into()));
                    }
                }
                Ok(names)
            }
            /// Removes this export's advisory MOUNT registration.
            ///
            /// # Errors
            ///
            /// Returns UMNT or authentication context cleanup errors.
            pub $($async)* fn unmount(mut self) -> Result<()> {
                let reply = self
                    .mount
                    .call(MOUNT, 1, 3, &Args::path(&self.export)?)
                    $($wait)*;
                let m = self.mount.destroy_gss_context()$($wait)*;
                let n = self.rpc.destroy_gss_context()$($wait)*;
                Decoder::new(&reply?).finish()?;
                m.and(n)
            }
        }
    }
}
#[cfg(feature = "blocking")]
/// Synchronous NFSv2 file operations.
pub mod blocking {
    use std::io::Write as Writer;
    client!(
        blocking_rpc,
        crate::v3::portmap::get_port_with_transport_and_reserved_port,
        [],
        [],
        []
    );
}
#[cfg(feature = "tokio")]
/// Asynchronous NFSv2 file operations.
pub mod tokio {
    use ::tokio::io::{AsyncWrite as Writer, AsyncWriteExt};
    client!(tokio_rpc, crate::v3::tokio::get_port_with_transport, [async], [.await], [Unpin +]);
}
