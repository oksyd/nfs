//! Network Lock Manager version 4 (RFC 1813, Appendix II).
//!
//! The high-level API acquires nonblocking, nonmonitored byte-range locks
//! using NM_LOCK. No local rpc.statd daemon is needed. Such locks must be
//! explicitly unlocked; they do not have a lease and are not automatically
//! recovered after a server restart. Applications with NSM monitoring can use
//! `lock_request` and `reclaim` with their own monitor state.
#![cfg_attr(not(any(feature = "blocking", feature = "tokio")), allow(dead_code))]

use super::FileHandle;
use crate::xdr::{Decode, Decoder, Encode, Encoder};
use crate::{Error, Result};
use std::sync::atomic::{AtomicU64, Ordering};

pub const NLM_PROGRAM: u32 = 100021;
pub const NLM_VERSION: u32 = 4;
const NETOBJ_MAX: usize = 1024;
const CALLER_MAX: usize = 1024;
static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

/// NLMv4 status, preserving unknown server extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NlmStatus {
    Granted,
    Denied,
    DeniedNoLocks,
    Blocked,
    DeniedGracePeriod,
    Deadlock,
    ReadOnlyFs,
    StaleFileHandle,
    FileTooBig,
    Failed,
    Unknown(u32),
}
impl NlmStatus {
    pub fn from_u32(value: u32) -> Self {
        match value {
            0 => Self::Granted,
            1 => Self::Denied,
            2 => Self::DeniedNoLocks,
            3 => Self::Blocked,
            4 => Self::DeniedGracePeriod,
            5 => Self::Deadlock,
            6 => Self::ReadOnlyFs,
            7 => Self::StaleFileHandle,
            8 => Self::FileTooBig,
            9 => Self::Failed,
            other => Self::Unknown(other),
        }
    }
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Granted => 0,
            Self::Denied => 1,
            Self::DeniedNoLocks => 2,
            Self::Blocked => 3,
            Self::DeniedGracePeriod => 4,
            Self::Deadlock => 5,
            Self::ReadOnlyFs => 6,
            Self::StaleFileHandle => 7,
            Self::FileTooBig => 8,
            Self::Failed => 9,
            Self::Unknown(value) => value,
        }
    }
}

/// Identifies an NLM owner and byte range. A zero length extends to EOF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlmLock {
    pub caller_name: String,
    pub file_handle: FileHandle,
    pub owner: Vec<u8>,
    pub process_id: i32,
    pub offset: u64,
    pub length: u64,
}
impl Encode for NlmLock {
    fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
        e.write_string(&self.caller_name, CALLER_MAX)?;
        self.file_handle.encode(e)?;
        e.write_opaque(&self.owner, NETOBJ_MAX)?;
        e.write_i32(self.process_id);
        e.write_u64(self.offset);
        e.write_u64(self.length);
        Ok(())
    }
}

/// Description of the conflicting lock returned by TEST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlmHolder {
    pub exclusive: bool,
    pub process_id: i32,
    pub owner: Vec<u8>,
    pub offset: u64,
    pub length: u64,
}
impl Decode for NlmHolder {
    fn decode(d: &mut Decoder<'_>) -> crate::xdr::Result<Self> {
        Ok(Self {
            exclusive: d.read_bool()?,
            process_id: d.read_i32()?,
            owner: d.read_opaque_vec(NETOBJ_MAX)?,
            offset: d.read_u64()?,
            length: d.read_u64()?,
        })
    }
}

/// Low-level LOCK/NM_LOCK request. Monitored requests require a functioning
/// NSM service at `lock.caller_name`; blocked requests require GRANTED callbacks.
#[derive(Debug, Clone)]
pub struct NlmLockRequest {
    pub lock: NlmLock,
    pub exclusive: bool,
    pub block: bool,
    pub reclaim: bool,
    pub monitor_state: i32,
}

/// An acquired lock. Dropping the token does not release the remote lock.
#[derive(Debug)]
pub struct NlmLockToken {
    client_id: u64,
    request: NlmLockRequest,
}
impl NlmLockToken {
    pub fn lock(&self) -> &NlmLock {
        &self.request.lock
    }
    pub fn exclusive(&self) -> bool {
        self.request.exclusive
    }
}

struct Request<'a> {
    cookie: &'a [u8],
    lock: &'a NlmLock,
    exclusive: bool,
    operation: RequestKind,
}
enum RequestKind {
    Test,
    Lock {
        block: bool,
        reclaim: bool,
        state: i32,
    },
    Cancel {
        block: bool,
    },
    Unlock,
}
impl Encode for Request<'_> {
    fn encode(&self, e: &mut Encoder) -> crate::xdr::Result<()> {
        e.write_opaque(self.cookie, NETOBJ_MAX)?;
        match self.operation {
            RequestKind::Test => e.write_bool(self.exclusive),
            RequestKind::Lock { block, .. } | RequestKind::Cancel { block } => {
                e.write_bool(block);
                e.write_bool(self.exclusive);
            }
            RequestKind::Unlock => {}
        }
        self.lock.encode(e)?;
        if let RequestKind::Lock { reclaim, state, .. } = self.operation {
            e.write_bool(reclaim);
            e.write_i32(state);
        }
        Ok(())
    }
}
fn cookie() -> [u8; 8] {
    NEXT_OWNER.fetch_add(1, Ordering::Relaxed).to_be_bytes()
}
fn decode_status<'a>(payload: &'a [u8], expected: &[u8]) -> Result<(NlmStatus, Decoder<'a>)> {
    let mut d = Decoder::new(payload);
    if d.read_opaque(NETOBJ_MAX)? != expected {
        return Err(Error::Protocol(
            "NLM reply cookie does not match request".into(),
        ));
    }
    let status = NlmStatus::from_u32(d.read_u32()?);
    Ok((status, d))
}
fn granted(status: NlmStatus) -> Result<()> {
    if status == NlmStatus::Granted {
        Ok(())
    } else {
        Err(Error::Nlm { status })
    }
}
fn new_lock(
    client_id: u64,
    file_handle: FileHandle,
    exclusive: bool,
    offset: u64,
    length: u64,
) -> Result<NlmLockToken> {
    if length != 0 && offset.checked_add(length - 1).is_none() {
        return Err(Error::Protocol("NLM lock range overflows u64".into()));
    }
    let mut owner = Vec::new();
    owner.extend_from_slice(&client_id.to_be_bytes());
    owner.extend_from_slice(&cookie());
    let process_id = ((u32::from_be_bytes(owner[4..8].try_into().unwrap())
        ^ u32::from_be_bytes(owner[12..16].try_into().unwrap()))
        & 0x7fff_ffff) as i32;
    Ok(NlmLockToken {
        client_id,
        request: NlmLockRequest {
            lock: NlmLock {
                caller_name: std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into()),
                file_handle,
                owner,
                process_id,
                offset,
                length,
            },
            exclusive,
            block: false,
            reclaim: false,
            monitor_state: 0,
        },
    })
}
fn new_client_id() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    nanos ^ NEXT_OWNER.fetch_add(1, Ordering::Relaxed) ^ (u64::from(std::process::id()) << 32)
}

#[cfg(any(feature = "blocking", feature = "tokio"))]
#[derive(Debug)]
pub struct NlmClient {
    rpc: super::blocking_rpc::RpcClient,
    client_id: u64,
    tracked: Vec<NlmLockRequest>,
}
#[cfg(any(feature = "blocking", feature = "tokio"))]
impl NlmClient {
    /// Connects to an explicit NLMv4 endpoint.
    pub fn connect<A: std::net::ToSocketAddrs>(
        addr: A,
        auth: crate::rpc::AuthSys,
        timeout: Option<std::time::Duration>,
        transport: super::Transport,
    ) -> Result<Self> {
        Ok(Self {
            rpc: super::blocking_rpc::RpcClient::connect_transport(
                addr,
                crate::rpc::Auth::sys(auth),
                timeout,
                transport,
            )?,
            client_id: new_client_id(),
            tracked: Vec::new(),
        })
    }
    /// Returns acquired or outcome-unknown lock requests retained for cleanup.
    pub fn tracked_locks(&self) -> &[NlmLockRequest] {
        &self.tracked
    }

    /// Replaces only the transport, preserving lock owner identities.
    pub fn reconnect<A: std::net::ToSocketAddrs>(
        &mut self,
        addr: A,
        auth: crate::rpc::AuthSys,
        timeout: Option<std::time::Duration>,
        transport: super::Transport,
    ) -> Result<()> {
        self.rpc = super::blocking_rpc::RpcClient::connect_transport(
            addr,
            crate::rpc::Auth::sys(auth),
            timeout,
            transport,
        )?;
        Ok(())
    }

    /// Releases every tracked lock, including requests with unknown outcomes.
    /// Successfully released entries are removed; failed entries remain.
    pub fn unlock_all(&mut self) -> Result<()> {
        let entries = self.tracked.clone();
        for entry in entries {
            self.unlock_request(&entry.lock)?;
        }
        Ok(())
    }

    /// Checks a range using a fresh owner identity without acquiring a lock.
    pub fn test_range(
        &mut self,
        handle: FileHandle,
        exclusive: bool,
        offset: u64,
        length: u64,
    ) -> Result<Option<NlmHolder>> {
        let token = new_lock(self.client_id, handle, exclusive, offset, length)?;
        self.test(&token.request.lock, exclusive)
    }

    /// Checks whether a byte range conflicts with another owner's lock.
    pub fn test(&mut self, lock: &NlmLock, exclusive: bool) -> Result<Option<NlmHolder>> {
        let cookie = cookie();
        let request = Request {
            cookie: &cookie,
            lock,
            exclusive,
            operation: RequestKind::Test,
        };
        let payload = self.rpc.call(NLM_PROGRAM, NLM_VERSION, 1, &request)?;
        let (status, mut d) = decode_status(&payload, &cookie)?;
        let holder = if status == NlmStatus::Denied {
            Some(NlmHolder::decode(&mut d)?)
        } else {
            granted(status)?;
            None
        };
        d.finish()?;
        Ok(holder)
    }
    /// Acquires a nonblocking, nonmonitored lock. A zero length extends to EOF.
    pub fn lock(
        &mut self,
        handle: FileHandle,
        exclusive: bool,
        offset: u64,
        length: u64,
    ) -> Result<NlmLockToken> {
        let token = new_lock(self.client_id, handle, exclusive, offset, length)?;
        // Register before the RPC so cancelled futures and lost replies retain
        // the owner identity needed to clean up a possibly acquired lock.
        self.tracked.push(token.request.clone());
        match self.lock_request(&token.request, false) {
            Ok(NlmStatus::Granted) => Ok(token),
            Ok(status) => {
                self.tracked
                    .retain(|entry| entry.lock.owner != token.request.lock.owner);
                Err(Error::Nlm { status })
            }
            Err(error) => Err(error),
        }
    }
    /// Sends LOCK (`monitored = true`) or NM_LOCK (`false`). Returns the exact
    /// server status; BLOCKED means pending, never an acquired lock.
    pub fn lock_request(&mut self, args: &NlmLockRequest, monitored: bool) -> Result<NlmStatus> {
        let cookie = cookie();
        let request = Request {
            cookie: &cookie,
            lock: &args.lock,
            exclusive: args.exclusive,
            operation: RequestKind::Lock {
                block: args.block,
                reclaim: args.reclaim,
                state: args.monitor_state,
            },
        };
        let payload = self.rpc.call(
            NLM_PROGRAM,
            NLM_VERSION,
            if monitored { 2 } else { 22 },
            &request,
        )?;
        let (status, d) = decode_status(&payload, &cookie)?;
        d.finish()?;
        Ok(status)
    }
    /// Reclaims a previous lock during the server's recovery grace period.
    /// The caller must first establish that the server restarted. This method
    /// never falls back to acquiring an ordinary new lock.
    pub fn reclaim(&mut self, token: &NlmLockToken) -> Result<()> {
        self.check_token(token)?;
        let mut request = token.request.clone();
        request.reclaim = true;
        granted(self.lock_request(&request, false)?)
    }
    /// Cancels a pending blocking lock request. A denied CANCEL can race with
    /// GRANTED; the caller must also process its GRANTED callback or unlock.
    pub fn cancel(&mut self, lock: &NlmLock, exclusive: bool, block: bool) -> Result<NlmStatus> {
        let cookie = cookie();
        let request = Request {
            cookie: &cookie,
            lock,
            exclusive,
            operation: RequestKind::Cancel { block },
        };
        let payload = self.rpc.call(NLM_PROGRAM, NLM_VERSION, 3, &request)?;
        let (status, d) = decode_status(&payload, &cookie)?;
        d.finish()?;
        Ok(status)
    }
    /// Releases a lock token owned by this client. On error the caller keeps
    /// the token and can resolve an unknown outcome or retry the unlock.
    pub fn unlock(&mut self, token: &NlmLockToken) -> Result<()> {
        self.check_token(token)?;
        self.unlock_request(&token.request.lock)
    }
    /// Releases a range using an explicit owner identity.
    pub fn unlock_request(&mut self, lock: &NlmLock) -> Result<()> {
        let cookie = cookie();
        let request = Request {
            cookie: &cookie,
            lock,
            exclusive: false,
            operation: RequestKind::Unlock,
        };
        let payload = self.rpc.call(NLM_PROGRAM, NLM_VERSION, 4, &request)?;
        let (status, d) = decode_status(&payload, &cookie)?;
        d.finish()?;
        granted(status)?;
        self.tracked.retain(|entry| entry.lock != *lock);
        Ok(())
    }
    fn check_token(&self, token: &NlmLockToken) -> Result<()> {
        if token.client_id != self.client_id {
            return Err(Error::Protocol(
                "NLM lock token belongs to a different client".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "tokio")]
#[derive(Debug)]
pub struct TokioNlmClient {
    rpc: super::tokio_rpc::RpcClient,
    client_id: u64,
    tracked: Vec<NlmLockRequest>,
}
#[cfg(feature = "tokio")]
impl TokioNlmClient {
    /// Connects to an explicit NLMv4 endpoint.
    pub async fn connect<A: ::tokio::net::ToSocketAddrs>(
        addr: A,
        auth: crate::rpc::AuthSys,
        timeout: Option<std::time::Duration>,
        transport: super::Transport,
    ) -> Result<Self> {
        Ok(Self {
            rpc: super::tokio_rpc::RpcClient::connect_transport(
                addr,
                crate::rpc::Auth::sys(auth),
                timeout,
                transport,
            )
            .await?,
            client_id: new_client_id(),
            tracked: Vec::new(),
        })
    }
    /// Returns acquired or outcome-unknown lock requests retained for cleanup.
    pub fn tracked_locks(&self) -> &[NlmLockRequest] {
        &self.tracked
    }

    /// Replaces only the transport, preserving lock owner identities.
    pub async fn reconnect<A: ::tokio::net::ToSocketAddrs>(
        &mut self,
        addr: A,
        auth: crate::rpc::AuthSys,
        timeout: Option<std::time::Duration>,
        transport: super::Transport,
    ) -> Result<()> {
        self.rpc = super::tokio_rpc::RpcClient::connect_transport(
            addr,
            crate::rpc::Auth::sys(auth),
            timeout,
            transport,
        )
        .await?;
        Ok(())
    }

    /// Releases every tracked lock, including requests with unknown outcomes.
    /// Successfully released entries are removed; failed entries remain.
    pub async fn unlock_all(&mut self) -> Result<()> {
        let entries = self.tracked.clone();
        for entry in entries {
            self.unlock_request(&entry.lock).await?;
        }
        Ok(())
    }

    /// Checks a range using a fresh owner identity without acquiring a lock.
    pub async fn test_range(
        &mut self,
        handle: FileHandle,
        exclusive: bool,
        offset: u64,
        length: u64,
    ) -> Result<Option<NlmHolder>> {
        let token = new_lock(self.client_id, handle, exclusive, offset, length)?;
        self.test(&token.request.lock, exclusive).await
    }

    /// Checks whether a byte range conflicts with another owner's lock.
    pub async fn test(&mut self, lock: &NlmLock, exclusive: bool) -> Result<Option<NlmHolder>> {
        let cookie = cookie();
        let request = Request {
            cookie: &cookie,
            lock,
            exclusive,
            operation: RequestKind::Test,
        };
        let payload = self.rpc.call(NLM_PROGRAM, NLM_VERSION, 1, &request).await?;
        let (status, mut d) = decode_status(&payload, &cookie)?;
        let holder = if status == NlmStatus::Denied {
            Some(NlmHolder::decode(&mut d)?)
        } else {
            granted(status)?;
            None
        };
        d.finish()?;
        Ok(holder)
    }
    /// Acquires a nonblocking, nonmonitored lock. A zero length extends to EOF.
    pub async fn lock(
        &mut self,
        handle: FileHandle,
        exclusive: bool,
        offset: u64,
        length: u64,
    ) -> Result<NlmLockToken> {
        let token = new_lock(self.client_id, handle, exclusive, offset, length)?;
        // Register before the RPC so cancelled futures and lost replies retain
        // the owner identity needed to clean up a possibly acquired lock.
        self.tracked.push(token.request.clone());
        match self.lock_request(&token.request, false).await {
            Ok(NlmStatus::Granted) => Ok(token),
            Ok(status) => {
                self.tracked
                    .retain(|entry| entry.lock.owner != token.request.lock.owner);
                Err(Error::Nlm { status })
            }
            Err(error) => Err(error),
        }
    }
    /// Sends LOCK (`monitored = true`) or NM_LOCK (`false`). Returns the exact
    /// server status; BLOCKED means pending, never an acquired lock.
    pub async fn lock_request(
        &mut self,
        args: &NlmLockRequest,
        monitored: bool,
    ) -> Result<NlmStatus> {
        let cookie = cookie();
        let request = Request {
            cookie: &cookie,
            lock: &args.lock,
            exclusive: args.exclusive,
            operation: RequestKind::Lock {
                block: args.block,
                reclaim: args.reclaim,
                state: args.monitor_state,
            },
        };
        let payload = self
            .rpc
            .call(
                NLM_PROGRAM,
                NLM_VERSION,
                if monitored { 2 } else { 22 },
                &request,
            )
            .await?;
        let (status, d) = decode_status(&payload, &cookie)?;
        d.finish()?;
        Ok(status)
    }
    /// Reclaims a previous lock during the server's recovery grace period.
    /// The caller must first establish that the server restarted. This method
    /// never falls back to acquiring an ordinary new lock.
    pub async fn reclaim(&mut self, token: &NlmLockToken) -> Result<()> {
        self.check_token(token)?;
        let mut request = token.request.clone();
        request.reclaim = true;
        granted(self.lock_request(&request, false).await?)
    }
    /// Cancels a pending blocking lock request. A denied CANCEL can race with
    /// GRANTED; the caller must also process its GRANTED callback or unlock.
    pub async fn cancel(
        &mut self,
        lock: &NlmLock,
        exclusive: bool,
        block: bool,
    ) -> Result<NlmStatus> {
        let cookie = cookie();
        let request = Request {
            cookie: &cookie,
            lock,
            exclusive,
            operation: RequestKind::Cancel { block },
        };
        let payload = self.rpc.call(NLM_PROGRAM, NLM_VERSION, 3, &request).await?;
        let (status, d) = decode_status(&payload, &cookie)?;
        d.finish()?;
        Ok(status)
    }
    /// Releases a lock token owned by this client. On error the caller keeps
    /// the token and can resolve an unknown outcome or retry the unlock.
    pub async fn unlock(&mut self, token: &NlmLockToken) -> Result<()> {
        self.check_token(token)?;
        self.unlock_request(&token.request.lock).await
    }
    /// Releases a range using an explicit owner identity.
    pub async fn unlock_request(&mut self, lock: &NlmLock) -> Result<()> {
        let cookie = cookie();
        let request = Request {
            cookie: &cookie,
            lock,
            exclusive: false,
            operation: RequestKind::Unlock,
        };
        let payload = self.rpc.call(NLM_PROGRAM, NLM_VERSION, 4, &request).await?;
        let (status, d) = decode_status(&payload, &cookie)?;
        d.finish()?;
        granted(status)?;
        self.tracked.retain(|entry| entry.lock != *lock);
        Ok(())
    }
    fn check_token(&self, token: &NlmLockToken) -> Result<()> {
        if token.client_id != self.client_id {
            return Err(Error::Protocol(
                "NLM lock token belongs to a different client".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(all(test, any(feature = "blocking", feature = "tokio")))]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::time::Duration;
    const OFFSET: u64 = (1u64 << 40) + 123;
    fn peer(script: Vec<(u32, NlmStatus, bool)>) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let task = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut previous_owner = None;
            for (procedure, status, reclaim) in script {
                let mut header = [0; 4];
                stream.read_exact(&mut header).unwrap();
                let size = u32::from_be_bytes(header);
                assert_ne!(size & 0x8000_0000, 0);
                let mut request = vec![0; (size & 0x7fff_ffff) as usize];
                stream.read_exact(&mut request).unwrap();
                let mut d = Decoder::new(&request);
                let xid = d.read_u32().unwrap();
                for word in [0, 2, NLM_PROGRAM, NLM_VERSION, procedure] {
                    assert_eq!(d.read_u32().unwrap(), word);
                }
                assert_eq!(d.read_u32().unwrap(), 1);
                d.read_opaque(400).unwrap();
                assert_eq!(d.read_u32().unwrap(), 0);
                d.read_opaque(400).unwrap();
                let cookie = d.read_opaque_vec(1024).unwrap();
                match procedure {
                    22 | 2 | 3 => {
                        assert!(!d.read_bool().unwrap());
                        assert!(d.read_bool().unwrap());
                    }
                    1 => assert!(d.read_bool().unwrap()),
                    4 => {}
                    other => panic!("unexpected procedure {other}"),
                }
                assert!(!d.read_string(1024).unwrap().is_empty());
                assert_eq!(d.read_opaque(64).unwrap(), b"filehandle");
                let owner = d.read_opaque_vec(1024).unwrap();
                if procedure == 4 || reclaim {
                    assert_eq!(previous_owner.as_ref(), Some(&owner));
                }
                if procedure == 22 && !reclaim && status == NlmStatus::Granted {
                    previous_owner = Some(owner);
                }
                let _pid = d.read_i32().unwrap();
                assert_eq!(d.read_u64().unwrap(), OFFSET);
                assert_eq!(d.read_u64().unwrap(), 0);
                if procedure == 22 || procedure == 2 {
                    assert_eq!(d.read_bool().unwrap(), reclaim);
                    assert_eq!(d.read_i32().unwrap(), 0);
                }
                d.finish().unwrap();
                let mut e = Encoder::new();
                for word in [xid, 1, 0, 0, 0, 0] {
                    e.write_u32(word);
                }
                e.write_opaque(&cookie, 1024).unwrap();
                e.write_u32(status.as_u32());
                if procedure == 1 && status == NlmStatus::Denied {
                    e.write_bool(true);
                    e.write_i32(7);
                    e.write_opaque(b"other", 1024).unwrap();
                    e.write_u64(OFFSET);
                    e.write_u64(0);
                }
                let bytes = e.into_bytes();
                stream
                    .write_all(&(0x8000_0000 | bytes.len() as u32).to_be_bytes())
                    .unwrap();
                stream.write_all(&bytes).unwrap();
            }
        });
        (address, task)
    }

    #[cfg(feature = "blocking")]
    #[test]
    fn blocking_nlm_wire_lock_conflict_reclaim_and_unlock() -> Result<()> {
        let (addr, task) = peer(vec![
            (22, NlmStatus::Granted, false),
            (1, NlmStatus::Denied, false),
            (22, NlmStatus::Granted, true),
            (4, NlmStatus::Granted, false),
        ]);
        let mut client = NlmClient::connect(
            addr,
            crate::AuthSys::current(),
            Some(Duration::from_secs(2)),
            super::super::Transport::Tcp,
        )?;
        let token = client.lock(FileHandle::new(b"filehandle".to_vec())?, true, OFFSET, 0)?;
        assert_eq!(client.tracked_locks().len(), 1);
        let holder = client.test(token.lock(), true)?.unwrap();
        assert_eq!(holder.offset, OFFSET);
        assert_eq!(holder.owner, b"other");
        client.reclaim(&token)?;
        client.unlock(&token)?;
        assert!(client.tracked_locks().is_empty());
        task.join().unwrap();
        Ok(())
    }

    #[cfg(feature = "blocking")]
    #[test]
    fn blocking_nlm_grace_denial_is_not_a_granted_lock() -> Result<()> {
        let (addr, task) = peer(vec![(22, NlmStatus::DeniedGracePeriod, false)]);
        let mut client = NlmClient::connect(
            addr,
            crate::AuthSys::current(),
            Some(Duration::from_secs(2)),
            super::super::Transport::Tcp,
        )?;
        let error = client
            .lock(FileHandle::new(b"filehandle".to_vec())?, true, OFFSET, 0)
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Nlm {
                status: NlmStatus::DeniedGracePeriod
            }
        ));
        assert!(error.is_retryable());
        assert!(client.tracked_locks().is_empty());
        task.join().unwrap();
        Ok(())
    }

    #[cfg(feature = "tokio")]
    #[::tokio::test(flavor = "current_thread")]
    async fn tokio_nlm_wire_lock_conflict_reclaim_and_unlock() -> Result<()> {
        let (addr, task) = peer(vec![
            (22, NlmStatus::Granted, false),
            (1, NlmStatus::Denied, false),
            (22, NlmStatus::Granted, true),
            (4, NlmStatus::Granted, false),
        ]);
        let mut client = TokioNlmClient::connect(
            addr,
            crate::AuthSys::current(),
            Some(Duration::from_secs(2)),
            super::super::Transport::Tcp,
        )
        .await?;
        let token = client
            .lock(FileHandle::new(b"filehandle".to_vec())?, true, OFFSET, 0)
            .await?;
        assert_eq!(client.tracked_locks().len(), 1);
        let holder = client.test(token.lock(), true).await?.unwrap();
        assert_eq!(holder.offset, OFFSET);
        assert_eq!(holder.owner, b"other");
        client.reclaim(&token).await?;
        client.unlock(&token).await?;
        assert!(client.tracked_locks().is_empty());
        task.join().unwrap();
        Ok(())
    }

    #[cfg(feature = "tokio")]
    #[::tokio::test(flavor = "current_thread")]
    async fn tokio_nlm_grace_denial_is_not_a_granted_lock() -> Result<()> {
        let (addr, task) = peer(vec![(22, NlmStatus::DeniedGracePeriod, false)]);
        let mut client = TokioNlmClient::connect(
            addr,
            crate::AuthSys::current(),
            Some(Duration::from_secs(2)),
            super::super::Transport::Tcp,
        )
        .await?;
        let error = client
            .lock(FileHandle::new(b"filehandle".to_vec())?, true, OFFSET, 0)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Nlm {
                status: NlmStatus::DeniedGracePeriod
            }
        ));
        assert!(error.is_retryable());
        assert!(client.tracked_locks().is_empty());
        task.join().unwrap();
        Ok(())
    }

    #[test]
    fn rejects_mismatched_cookie_and_overflowing_range() {
        let mut e = Encoder::new();
        e.write_opaque(b"bad", 1024).unwrap();
        e.write_u32(0);
        assert!(decode_status(&e.into_bytes(), b"wanted").is_err());
        assert!(new_lock(1, FileHandle::new(vec![1]).unwrap(), true, u64::MAX, 2).is_err());
    }
    fn loss_peer() -> (SocketAddr, std::thread::JoinHandle<()>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let addr = socket.local_addr().unwrap();
        let task = std::thread::spawn(move || {
            let mut bytes = vec![0; 65507];
            let (len, _) = socket.recv_from(&mut bytes).unwrap();
            let parse = |bytes: &[u8], procedure: u32| {
                let mut d = Decoder::new(bytes);
                let xid = d.read_u32().unwrap();
                for word in [0, 2, NLM_PROGRAM, NLM_VERSION, procedure] {
                    assert_eq!(d.read_u32().unwrap(), word);
                }
                d.read_u32().unwrap();
                d.read_opaque(400).unwrap();
                d.read_u32().unwrap();
                d.read_opaque(400).unwrap();
                let cookie = d.read_opaque_vec(1024).unwrap();
                if procedure == 22 {
                    assert!(!d.read_bool().unwrap());
                    assert!(d.read_bool().unwrap());
                }
                d.read_string(1024).unwrap();
                d.read_opaque(64).unwrap();
                let owner = d.read_opaque_vec(1024).unwrap();
                (xid, cookie, owner)
            };
            let (_, _, original_owner) = parse(&bytes[..len], 22);
            // Drop the LOCK reply, then accept cleanup with exactly the same owner.
            let (len, addr) = socket.recv_from(&mut bytes).unwrap();
            let (xid, cookie, owner) = parse(&bytes[..len], 4);
            assert_eq!(owner, original_owner);
            let mut e = Encoder::new();
            for word in [xid, 1, 0, 0, 0, 0] {
                e.write_u32(word);
            }
            e.write_opaque(&cookie, 1024).unwrap();
            e.write_u32(0);
            socket.send_to(&e.into_bytes(), addr).unwrap();
        });
        (addr, task)
    }

    #[cfg(feature = "blocking")]
    #[test]
    fn blocking_nlm_lost_reply_retains_owner_for_cleanup() -> Result<()> {
        let (addr, task) = loss_peer();
        let mut client = NlmClient::connect(
            addr,
            crate::AuthSys::current(),
            Some(Duration::from_millis(40)),
            super::super::Transport::Udp,
        )?;
        let error = client
            .lock(FileHandle::new(b"filehandle".to_vec())?, true, OFFSET, 0)
            .unwrap_err();
        assert!(error.is_outcome_unknown());
        assert_eq!(client.tracked_locks().len(), 1);
        client.unlock_all()?;
        assert!(client.tracked_locks().is_empty());
        task.join().unwrap();
        Ok(())
    }

    #[cfg(feature = "tokio")]
    #[::tokio::test(flavor = "current_thread")]
    async fn tokio_nlm_lost_reply_retains_owner_for_cleanup() -> Result<()> {
        let (addr, task) = loss_peer();
        let mut client = TokioNlmClient::connect(
            addr,
            crate::AuthSys::current(),
            Some(Duration::from_millis(40)),
            super::super::Transport::Udp,
        )
        .await?;
        let error = client
            .lock(FileHandle::new(b"filehandle".to_vec())?, true, OFFSET, 0)
            .await
            .unwrap_err();
        assert!(error.is_outcome_unknown());
        assert_eq!(client.tracked_locks().len(), 1);
        client.unlock_all().await?;
        assert!(client.tracked_locks().is_empty());
        task.join().unwrap();
        Ok(())
    }
}
