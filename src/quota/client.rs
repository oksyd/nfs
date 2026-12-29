use super::{Quota, QuotaSubject, QuotaUpdate};
use crate::v3::Transport;
use crate::xdr::{Decoder, Encode, Encoder};
use crate::{Auth, AuthSys, Error, Result};
use std::time::Duration;

const PROGRAM: u32 = 100011;

/// Options for a connection to a known RQUOTA endpoint.
#[derive(Clone, Debug)]
pub struct Options {
    /// Defaults to AUTH_SYS with the current process identity.
    pub auth: Auth,
    /// TCP by default. UDP requests are not automatically retransmitted.
    pub transport: Transport,
    /// Per-operation timeout. Defaults to five seconds.
    pub timeout: Option<Duration>,
    /// Require a reserved source port. Defaults to false.
    pub reserved_port: bool,
    /// Use v1 for legacy servers. Group quotas require v2, the default.
    pub legacy_v1: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            auth: Auth::sys(AuthSys::current()),
            transport: Transport::Tcp,
            timeout: Some(Duration::from_secs(5)),
            reserved_port: false,
            legacy_v1: false,
        }
    }
}

struct Request<'a> {
    path: &'a str,
    id: u32,
    kind: u32,
    version: u32,
    command: Option<(u32, [u32; 8])>,
}
impl<'a> Request<'a> {
    fn new(
        path: &'a str,
        account: QuotaSubject,
        version: u32,
        update: Option<QuotaUpdate>,
    ) -> Result<Self> {
        if path.is_empty()
            || path.len() > 1024
            || path.contains('\0')
            || path.split('/').any(|s| matches!(s, "." | ".."))
        {
            return Err(Error::InvalidPath(path.into()));
        }
        let (kind, id) = match account {
            QuotaSubject::User(id) => (0, id),
            QuotaSubject::Group(id) if version == 2 => (1, id),
            _ => return Err(Error::Protocol("group quotas require RQUOTA v2".into())),
        };
        if id == u32::MAX {
            return Err(Error::Protocol("invalid quota subject".into()));
        }
        let command = if let Some(update) = update {
            let (cmd, q) = match update {
                QuotaUpdate::All(q) => (0x40000, q),
                QuotaUpdate::Usage(q) => (
                    0x50000,
                    Quota {
                        used_bytes: q.used_bytes,
                        used_files: q.used_files,
                        ..Quota::default()
                    },
                ),
                QuotaUpdate::Limits(mut q) => {
                    q.used_bytes = 0;
                    q.used_files = 0;
                    (0x70000, q)
                }
            };
            if !q.hard_bytes.is_multiple_of(1024)
                || !q.soft_bytes.is_multiple_of(1024)
                || !q.used_bytes.is_multiple_of(1024)
            {
                return Err(Error::Protocol("RQUOTA updates require whole KiB".into()));
            }
            let mut fields = [0; 8];
            for (dst, src) in fields.iter_mut().zip([
                q.hard_bytes / 1024,
                q.soft_bytes / 1024,
                q.used_bytes / 1024,
                q.hard_files,
                q.soft_files,
                q.used_files,
                q.space_grace_seconds,
                q.file_grace_seconds,
            ]) {
                *dst = u32::try_from(src)
                    .map_err(|_| Error::Protocol("RQUOTA field exceeds u32".into()))?;
            }
            Some((cmd | kind, fields))
        } else {
            None
        };
        Ok(Self {
            path,
            id,
            kind,
            version,
            command,
        })
    }
}
impl Encode for Request<'_> {
    fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
        if let Some((cmd, _)) = self.command {
            e.write_u32(cmd);
        }
        e.write_string(self.path, 1024)?;
        // ext_setquota_args reverses the order used by ext_getquota_args.
        if self.command.is_none() && self.version == 2 {
            e.write_u32(self.kind);
        }
        e.write_u32(self.id);
        if let Some((_, fields)) = self.command {
            if self.version == 2 {
                e.write_u32(self.kind);
            }
            for field in fields {
                e.write_u32(field);
            }
        }
        Ok(())
    }
}
fn decode(bytes: &[u8]) -> Result<Option<Quota>> {
    let mut d = Decoder::new(bytes);
    let result = match d.read_u32()? {
        1 => {
            let block = d.read_i32()?;
            if block <= 0 {
                return Err(Error::Protocol("invalid RQUOTA block size".into()));
            }
            let block = block as u64;
            Some(Quota {
                active: d.read_bool()?,
                hard_bytes: u64::from(d.read_u32()?) * block,
                soft_bytes: u64::from(d.read_u32()?) * block,
                used_bytes: u64::from(d.read_u32()?) * block,
                hard_files: d.read_u32()?.into(),
                soft_files: d.read_u32()?.into(),
                used_files: d.read_u32()?.into(),
                space_grace_seconds: d.read_u32()?.into(),
                file_grace_seconds: d.read_u32()?.into(),
            })
        }
        2 => None,
        3 => {
            d.finish()?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "RQUOTA access denied",
            )
            .into());
        }
        status => return Err(Error::Protocol(format!("invalid RQUOTA status {status}"))),
    };
    d.finish()?;
    Ok(result)
}

#[cfg(feature = "blocking")]
/// A blocking RQUOTA client for a single RPC endpoint.
#[derive(Debug)]
pub struct Client {
    rpc: crate::v3::blocking_rpc::RpcClient,
    version: u32,
}
#[cfg(feature = "blocking")]
impl Client {
    /// Connects directly to a quota service with explicit transport and credentials.
    ///
    /// # Errors
    ///
    /// Propagates resolution, connection and local socket configuration errors.
    pub fn connect(addr: impl std::net::ToSocketAddrs, options: Options) -> Result<Self> {
        let rpc = crate::v3::blocking_rpc::RpcClient::connect_transport_with_reserved_port(
            addr,
            options.auth,
            options.timeout,
            options.transport,
            options.reserved_port,
        )?;
        Ok(Self {
            rpc,
            version: if options.legacy_v1 { 1 } else { 2 },
        })
    }
    /// Queries an account. Set `active_only` to exclude inactive records.
    ///
    /// # Errors
    ///
    /// Rejects invalid paths, accounts and v1 group queries. Permission, RPC and
    /// malformed response errors propagate.
    pub fn get_quota(
        &mut self,
        export: &str,
        account: QuotaSubject,
        active_only: bool,
    ) -> Result<Option<Quota>> {
        let request = Request::new(export, account, self.version, None)?;
        decode(
            &self
                .rpc
                .call(PROGRAM, self.version, 1 + u32::from(active_only), &request)?,
        )
    }
    /// Updates an account and returns the service's reply. Use `active_only`
    /// to modify only an active quota. Query again after an ambiguous failure.
    ///
    /// # Errors
    ///
    /// Updates require whole KiB and 32-bit counters on the wire. Rejects invalid
    /// paths or accounts. Propagates administrative permission and RPC errors.
    pub fn set_quota(
        &mut self,
        export: &str,
        account: QuotaSubject,
        update: QuotaUpdate,
        active_only: bool,
    ) -> Result<Option<Quota>> {
        let request = Request::new(export, account, self.version, Some(update))?;
        decode(
            &self
                .rpc
                .call(PROGRAM, self.version, 3 + u32::from(active_only), &request)?,
        )
    }
}

#[cfg(feature = "tokio")]
/// A tokio RQUOTA client for a single RPC endpoint.
#[derive(Debug)]
pub struct AsyncClient {
    rpc: crate::v3::tokio_rpc::RpcClient,
    version: u32,
}
#[cfg(feature = "tokio")]
impl AsyncClient {
    /// Connects directly to a quota service with explicit transport and credentials.
    ///
    /// # Errors
    ///
    /// Propagates resolution, connection and local socket configuration errors.
    pub async fn connect(addr: impl ::tokio::net::ToSocketAddrs, options: Options) -> Result<Self> {
        let rpc = crate::v3::tokio_rpc::RpcClient::connect_transport_with_reserved_port(
            addr,
            options.auth,
            options.timeout,
            options.transport,
            options.reserved_port,
        )
        .await?;
        Ok(Self {
            rpc,
            version: if options.legacy_v1 { 1 } else { 2 },
        })
    }
    /// Queries an account. Set `active_only` to exclude inactive records.
    ///
    /// # Errors
    ///
    /// Rejects invalid paths, accounts and v1 group queries. Permission, RPC and
    /// malformed response errors propagate.
    pub async fn get_quota(
        &mut self,
        export: &str,
        account: QuotaSubject,
        active_only: bool,
    ) -> Result<Option<Quota>> {
        let request = Request::new(export, account, self.version, None)?;
        decode(
            &self
                .rpc
                .call(PROGRAM, self.version, 1 + u32::from(active_only), &request)
                .await?,
        )
    }
    /// Updates an account and returns the service's reply. Use `active_only`
    /// to modify only an active quota. Query again after an ambiguous failure.
    ///
    /// # Errors
    ///
    /// Updates require whole KiB and 32-bit counters on the wire. Rejects invalid
    /// paths or accounts. Propagates administrative permission and RPC errors.
    pub async fn set_quota(
        &mut self,
        export: &str,
        account: QuotaSubject,
        update: QuotaUpdate,
        active_only: bool,
    ) -> Result<Option<Quota>> {
        let request = Request::new(export, account, self.version, Some(update))?;
        decode(
            &self
                .rpc
                .call(PROGRAM, self.version, 3 + u32::from(active_only), &request)
                .await?,
        )
    }
}
