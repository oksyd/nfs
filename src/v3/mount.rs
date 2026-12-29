#![cfg_attr(not(feature = "protocol"), allow(dead_code))]

use std::net::ToSocketAddrs;
use std::time::Duration;

use super::blocking_rpc::RpcClient;
use crate::error::{Error, Result};
use crate::rpc::{Auth, AuthSys};
use crate::v3::proto::FileHandle;
use crate::xdr::{Decode, Decoder, Encode, Encoder};

/// RPC program number for the MOUNT service.
pub const MOUNT_PROGRAM: u32 = 100005;
/// MOUNT protocol version used to obtain NFSv3 handles.
pub const MOUNT_VERSION: u32 = 3;
/// Maximum encoded path length in bytes, excluding the length word and padding.
pub const MNTPATHLEN: usize = 1024;
/// Maximum host or group name length in bytes.
pub const MNTNAMLEN: usize = 255;

const MOUNTPROC3_MNT: u32 = 1;
const MOUNTPROC3_DUMP: u32 = 2;
const MOUNTPROC3_UMNT: u32 = 3;
const MOUNTPROC3_UMNTALL: u32 = 4;
const MOUNTPROC3_EXPORT: u32 = 5;

const MOUNT_MAX_LIST_ENTRIES: usize = 4096;

/// Status returned by MOUNT v3 when resolving an export path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MountStatus {
    /// The server supplied a root file handle.
    Ok = 0,
    /// The caller lacks a privilege required for the operation.
    Perm = 1,
    /// A path component does not exist.
    NoEnt = 2,
    /// The server encountered an I/O error during lookup.
    Io = 5,
    /// Access to the requested export was denied.
    Access = 13,
    /// A path component expected to be a directory has a different type.
    NotDir = 20,
    /// The server rejected an invalid argument.
    Invalid = 22,
    /// The path exceeds the server's length limit.
    NameTooLong = 63,
    /// The server does not support this operation.
    NotSupported = 10004,
    /// An internal server error prevented the mount.
    ServerFault = 10006,
    /// Unrecognized MOUNT status with the original wire value.
    Unknown(u32),
}

impl MountStatus {
    /// Decodes a MOUNT status, retaining unrecognized numeric values.
    pub fn from_u32(value: u32) -> Self {
        match value {
            0 => Self::Ok,
            1 => Self::Perm,
            2 => Self::NoEnt,
            5 => Self::Io,
            13 => Self::Access,
            20 => Self::NotDir,
            22 => Self::Invalid,
            63 => Self::NameTooLong,
            10004 => Self::NotSupported,
            10006 => Self::ServerFault,
            value => Self::Unknown(value),
        }
    }
}

/// Successful MNT response for a single export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    /// Starting handle for NFSv3 operations within the export.
    pub file_handle: FileHandle,
    /// RPC authentication flavor numbers the server advertises for this export.
    pub auth_flavors: Vec<u32>,
}

/// One record from the server's MOUNT bookkeeping table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// Client name or address recorded by the server.
    pub host: String,
    /// Export path recorded for the client.
    pub directory: String,
}

/// Directory and access groups advertised by the MOUNT service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// Path to pass to the MNT procedure.
    pub directory: String,
    /// Server-reported client or group names. An empty list supplies no group restriction.
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirPath<'a>(&'a str);

impl Encode for DirPath<'_> {
    fn encode(&self, encoder: &mut Encoder) -> crate::xdr::Result<()> {
        encoder.write_string(self.0, MNTPATHLEN)
    }
}

/// Blocking client for the separate MOUNT v3 service.
///
/// Use its service port, which can differ from the NFS data port. A successful [`Self::mount`]
/// returns a handle for NFS calls without changing the local mount table.
#[derive(Debug)]
pub struct MountClient {
    pub(super) rpc: RpcClient,
}

impl MountClient {
    /// Uses an already established RPC-over-RDMA endpoint.
    #[cfg(feature = "rdma")]
    pub fn from_rdma(client: crate::rdma::Client) -> Self {
        Self {
            rpc: RpcClient::Rdma(Box::new(client)),
        }
    }

    /// Opens a TCP connection to the MOUNT service with AUTH_SYS credentials and no socket
    /// timeout.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if address resolution or TCP connection setup fails.
    pub fn connect<A: ToSocketAddrs>(addr: A, auth: AuthSys) -> Result<Self> {
        Self::connect_with_timeout(addr, auth, None)
    }

    /// Opens a TCP connection with an optional timeout per connect, read and write operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the address cannot be resolved, the connection times out or
    /// the socket rejects the timeout.
    pub fn connect_with_timeout<A: ToSocketAddrs>(
        addr: A,
        auth: AuthSys,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        Ok(Self {
            rpc: RpcClient::connect_with_timeout(addr, Auth::sys(auth), timeout)?,
        })
    }

    /// Connects using the selected RPC transport and authentication flavor.
    ///
    /// # Errors
    ///
    /// Returns an error if no address works for the selected transport or timeout. A
    /// connected UDP socket does not guarantee a reachable peer.
    pub fn connect_transport<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
        transport: super::Transport,
    ) -> Result<Self> {
        Self::connect_transport_with_reserved_port(addr, auth, timeout, transport, false)
    }

    /// Connects with an optional reserved source port, without high-port fallback.
    ///
    /// # Errors
    ///
    /// Returns a socket error if the connection cannot be established, including when
    /// all permitted local ports are in use or binding is denied.
    pub fn connect_transport_with_reserved_port<A: ToSocketAddrs>(
        addr: A,
        auth: Auth,
        timeout: Option<Duration>,
        transport: super::Transport,
        reserved_port: bool,
    ) -> Result<Self> {
        Ok(Self {
            rpc: RpcClient::connect_transport_with_reserved_port(
                addr,
                auth,
                timeout,
                transport,
                reserved_port,
            )?,
        })
    }

    /// Sets read and write timeouts on this socket. Pass `None` to disable them.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if either socket timeout cannot be set, including a zero
    /// duration.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.rpc.set_timeout(timeout)
    }

    /// Requests a root file handle and the permitted RPC authentication flavors.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Mount`] for a rejected path, including export access failures.
    /// Encoding can fail if the path exceeds [`MNTPATHLEN`] bytes.
    pub fn mount(&mut self, export_path: &str) -> Result<MountInfo> {
        let payload = self.rpc.call(
            MOUNT_PROGRAM,
            MOUNT_VERSION,
            MOUNTPROC3_MNT,
            &DirPath(export_path),
        )?;
        let mut decoder = Decoder::new(&payload);
        let status = MountStatus::from_u32(u32::decode(&mut decoder)?);
        if status != MountStatus::Ok {
            decoder.finish()?;
            return Err(Error::Mount { status });
        }

        let file_handle = FileHandle::decode(&mut decoder)?;
        let auth_flavors = decoder.read_array::<u32>(128)?;
        decoder.finish()?;
        Ok(MountInfo {
            file_handle,
            auth_flavors,
        })
    }

    /// Retrieves recorded client mounts. Records can outlive disconnected clients.
    ///
    /// # Errors
    ///
    /// Returns an error for a failed DUMP call or a malformed or oversized list of
    /// client records.
    pub fn dump(&mut self) -> Result<Vec<MountEntry>> {
        let payload = self
            .rpc
            .call(MOUNT_PROGRAM, MOUNT_VERSION, MOUNTPROC3_DUMP, &())?;
        let mut decoder = Decoder::new(&payload);
        let mounts = decode_mount_list(&mut decoder)?;
        decoder.finish()?;
        Ok(mounts)
    }

    /// Asks the server to forget this client's mount record for `export_path`.
    ///
    /// # Errors
    ///
    /// Fails if the export path exceeds [`MNTPATHLEN`] bytes or the UMNT call fails. A
    /// lost reply leaves the server's bookkeeping uncertain.
    pub fn unmount(&mut self, export_path: &str) -> Result<()> {
        let payload = self.rpc.call(
            MOUNT_PROGRAM,
            MOUNT_VERSION,
            MOUNTPROC3_UMNT,
            &DirPath(export_path),
        )?;
        let decoder = Decoder::new(&payload);
        decoder.finish()?;
        Ok(())
    }

    /// Asks the server to forget all mount records for this client.
    ///
    /// # Errors
    ///
    /// Returns an error if the UMNTALL RPC fails or the server returns an unexpected
    /// payload.
    pub fn unmount_all(&mut self) -> Result<()> {
        let payload = self
            .rpc
            .call(MOUNT_PROGRAM, MOUNT_VERSION, MOUNTPROC3_UMNTALL, &())?;
        let decoder = Decoder::new(&payload);
        decoder.finish()?;
        Ok(())
    }

    /// Lists exports and any advertised group restrictions. The server still checks access when
    /// processing MNT.
    ///
    /// # Errors
    ///
    /// Returns an error for an RPC failure or an invalid export list, including
    /// oversized paths, group names or lists.
    pub fn exports(&mut self) -> Result<Vec<Export>> {
        let payload = self
            .rpc
            .call(MOUNT_PROGRAM, MOUNT_VERSION, MOUNTPROC3_EXPORT, &())?;
        let mut decoder = Decoder::new(&payload);
        let exports = decode_export_list(&mut decoder)?;
        decoder.finish()?;
        Ok(exports)
    }
}

pub(crate) fn decode_mount_list(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Vec<MountEntry>> {
    decode_linked_list(decoder, |decoder| {
        Ok(MountEntry {
            host: decoder.read_string(MNTNAMLEN)?,
            directory: decoder.read_string(MNTPATHLEN)?,
        })
    })
}

pub(crate) fn decode_export_list(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Vec<Export>> {
    decode_linked_list(decoder, |decoder| {
        Ok(Export {
            directory: decoder.read_string(MNTPATHLEN)?,
            groups: decode_group_list(decoder)?,
        })
    })
}

fn decode_group_list(decoder: &mut Decoder<'_>) -> crate::xdr::Result<Vec<String>> {
    decode_linked_list(decoder, |decoder| decoder.read_string(MNTNAMLEN))
}

fn decode_linked_list<T>(
    decoder: &mut Decoder<'_>,
    mut decode_entry: impl FnMut(&mut Decoder<'_>) -> crate::xdr::Result<T>,
) -> crate::xdr::Result<Vec<T>> {
    let mut entries = Vec::new();
    while decoder.read_bool()? {
        if entries.len() == MOUNT_MAX_LIST_ENTRIES {
            return Err(crate::xdr::Error::LengthLimitExceeded {
                len: MOUNT_MAX_LIST_ENTRIES + 1,
                max: MOUNT_MAX_LIST_ENTRIES,
            });
        }
        entries.push(decode_entry(decoder)?);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdr::Encoder;

    #[test]
    fn decodes_mount_dump_list() {
        let mut encoder = Encoder::new();
        encoder.write_bool(true);
        encoder.write_string("client-a", MNTNAMLEN).unwrap();
        encoder.write_string("/export/a", MNTPATHLEN).unwrap();
        encoder.write_bool(true);
        encoder.write_string("client-b", MNTNAMLEN).unwrap();
        encoder.write_string("/export/b", MNTPATHLEN).unwrap();
        encoder.write_bool(false);

        let mut decoder = Decoder::new(encoder.as_slice());
        let mounts = decode_mount_list(&mut decoder).unwrap();
        decoder.finish().unwrap();

        assert_eq!(
            mounts,
            vec![
                MountEntry {
                    host: "client-a".to_owned(),
                    directory: "/export/a".to_owned()
                },
                MountEntry {
                    host: "client-b".to_owned(),
                    directory: "/export/b".to_owned()
                }
            ]
        );
    }

    #[test]
    fn decodes_export_list_with_groups() {
        let mut encoder = Encoder::new();
        encoder.write_bool(true);
        encoder.write_string("/export", MNTPATHLEN).unwrap();
        encoder.write_bool(true);
        encoder.write_string("clients", MNTNAMLEN).unwrap();
        encoder.write_bool(true);
        encoder.write_string("admins", MNTNAMLEN).unwrap();
        encoder.write_bool(false);
        encoder.write_bool(true);
        encoder.write_string("/public", MNTPATHLEN).unwrap();
        encoder.write_bool(false);
        encoder.write_bool(false);

        let mut decoder = Decoder::new(encoder.as_slice());
        let exports = decode_export_list(&mut decoder).unwrap();
        decoder.finish().unwrap();

        assert_eq!(
            exports,
            vec![
                Export {
                    directory: "/export".to_owned(),
                    groups: vec!["clients".to_owned(), "admins".to_owned()]
                },
                Export {
                    directory: "/public".to_owned(),
                    groups: Vec::new()
                }
            ]
        );
    }
}
