//! Local management APIs. No administrative RPC or HTTP listener is opened.

use super::{Control, Server, ServerBuilder, Shared};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const MAX_MOUNTS: usize = 2048;
const MAX_RATE_BUCKETS: usize = 4096;

/// A live TCP client or discovery connection. IDs are local to this server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionInfo {
    /// Identifier accepted by [`Server::disconnect`] for this connection.
    pub id: u64,
    /// Remote endpoint observed by the accepted socket.
    pub peer: SocketAddr,
    /// Server address and port serving the connection.
    pub local: SocketAddr,
}

/// An advisory MOUNT v3 entry. Clients which crash may leave stale records.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MountInfo {
    /// Source IP recorded at MOUNT time. Clients behind a NAT can share it.
    pub ip: IpAddr,
    /// Absolute export name requested by the client.
    pub path: String,
}

/// An NFSv2/v3 procedure or NFSv4 operation completed by this server. Operation
/// and status are the numeric NFS protocol values. The name, if available,
/// is untrusted input and should be escaped when writing logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditEvent {
    /// Server wall clock when the operation completed.
    pub timestamp: SystemTime,
    /// Client address and source port observed by the server.
    pub peer: SocketAddr,
    /// NFS major version, 2, 3 or 4.
    pub version: u32,
    /// NFSv2/v3 procedure number or operation code within an NFSv4 COMPOUND.
    pub operation: u32,
    /// UID at RPC dispatch. Export-specific squashing can further map this
    /// identity before the filesystem receives it.
    pub uid: u32,
    /// Client-supplied component when available. For NFSv4 RENAME this
    /// identifies the source name.
    pub name: Option<String>,
    /// NFS result code for this operation. Zero indicates success.
    pub status: u32,
}

pub(super) type Audit = Arc<dyn Fn(AuditEvent) + Send + Sync>;

/// Point-in-time gauges and cumulative counters since server start.
/// Byte counters exclude RPC record markers. I/O counters cover successful
/// file READ/WRITE operations. NFS status errors are separate from RPC errors.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Statistics {
    /// Current TCP connections, including rpcbind discovery connections.
    pub connections: usize,
    /// Current MOUNT v3 records, counting each client IP and export once.
    pub mounts: usize,
    /// RPC calls processed over TCP, including replayed calls.
    pub tcp_calls: u64,
    /// RPC calls processed over UDP, including replayed calls.
    pub udp_calls: u64,
    /// RPC requests dispatched through RPC-over-RDMA.
    pub rdma_calls: u64,
    /// Replies with an RPC rejection, unsuccessful accept status or invalid envelope.
    pub rpc_errors: u64,
    /// Duplicate requests answered from the RPC replay cache.
    pub duplicates: u64,
    /// RPC request bytes, including headers and encoded arguments.
    pub received_bytes: u64,
    /// RPC response bytes, including headers and encoded results.
    pub reply_bytes: u64,
    /// Calls that exceeded the source IP limit. Includes delayed TCP calls
    /// and discarded UDP datagrams.
    pub rate_limited: u64,
    /// Completed NFSv2 procedures, including those returning an NFS error.
    pub v2_operations: u64,
    /// Completed NFSv3 procedures, including those returning an NFS error.
    pub v3_operations: u64,
    /// Completed NFSv4 operations. One COMPOUND can contribute several.
    pub v4_operations: u64,
    /// NFSv2/v3 procedures and NFSv4 operations returning a nonzero NFS status.
    pub operation_errors: u64,
    /// Successful READ operations across both NFS versions.
    pub read_operations: u64,
    /// Successful WRITE operations across both NFS versions.
    pub write_operations: u64,
    /// File data bytes returned by successful READ operations.
    pub read_bytes: u64,
    /// File data bytes accepted by successful WRITE operations.
    pub write_bytes: u64,
    /// Panics caught while invoking the configured audit sink.
    pub audit_errors: u64,
}

#[derive(Default)]
pub(super) struct Management {
    audit: Option<Audit>,
    mounts: Mutex<BTreeSet<MountInfo>>,
    buckets: Mutex<Buckets>,
    tcp_calls: AtomicU64,
    udp_calls: AtomicU64,
    rdma_calls: AtomicU64,
    rpc_errors: AtomicU64,
    duplicates: AtomicU64,
    received_bytes: AtomicU64,
    reply_bytes: AtomicU64,
    rate_limited: AtomicU64,
    v2_operations: AtomicU64,
    v3_operations: AtomicU64,
    v4_operations: AtomicU64,
    operation_errors: AtomicU64,
    read_operations: AtomicU64,
    write_operations: AtomicU64,
    read_bytes: AtomicU64,
    write_bytes: AtomicU64,
    audit_errors: AtomicU64,
}

impl Management {
    pub(super) fn has_audit_sink(&self) -> bool {
        self.audit.is_some()
    }

    pub(super) fn new(audit: Option<Audit>) -> Self {
        Self {
            audit,
            ..Self::default()
        }
    }

    pub(super) fn mount(&self, ip: IpAddr, path: &str) -> bool {
        let mut entries = self.mounts.lock().unwrap_or_else(|err| err.into_inner());
        let key = MountInfo {
            ip,
            path: path.to_owned(),
        };
        if entries.len() >= MAX_MOUNTS {
            return entries.contains(&key);
        }
        entries.insert(key);
        true
    }

    pub(super) fn unmount(&self, ip: IpAddr, path: Option<&str>) {
        self.mounts
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .retain(|m| m.ip != ip || path.is_some_and(|p| p != m.path));
    }

    pub(super) fn mounts(&self) -> Vec<MountInfo> {
        self.mounts
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}

#[derive(Default)]
struct Buckets {
    entries: HashMap<IpAddr, Bucket>,
    swept: Option<Instant>,
}
struct Bucket {
    updated: Instant,
    // One token is a billion credits. Each nanosecond adds rate credits.
    credits: u64,
}

impl Buckets {
    fn delay(&mut self, ip: IpAddr, rate: u32, now: Instant) -> Option<Duration> {
        const TOKEN: u64 = 1_000_000_000;
        let rate = u64::from(rate);
        let capacity = rate * TOKEN;
        let ip = ip.to_canonical();
        if self.entries.len() >= MAX_RATE_BUCKETS && !self.entries.contains_key(&ip) {
            if self
                .swept
                .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1))
            {
                self.entries
                    .retain(|_, b| now.duration_since(b.updated) < Duration::from_secs(1));
                self.swept = Some(now);
            }
            if self.entries.len() >= MAX_RATE_BUCKETS {
                return Some(Duration::from_secs(1));
            }
        }
        let bucket = self.entries.entry(ip).or_insert(Bucket {
            updated: now,
            credits: capacity,
        });
        let elapsed = now.duration_since(bucket.updated);
        bucket.updated = now;
        bucket.credits = if elapsed.as_secs() >= 1 {
            capacity
        } else {
            (bucket.credits + u64::from(elapsed.subsec_nanos()) * rate).min(capacity)
        };
        if bucket.credits >= TOKEN {
            bucket.credits -= TOKEN;
            None
        } else {
            Some(Duration::from_nanos(
                (TOKEN - bucket.credits).div_ceil(rate),
            ))
        }
    }
}

impl Shared {
    fn limit(&self, ip: IpAddr, control: &Control, udp: bool) -> bool {
        if self.options.rate == 0 {
            return !control.stopped.load(Ordering::Acquire);
        }
        let start = Instant::now();
        let mut counted = false;
        while !control.stopped.load(Ordering::Acquire) {
            let delay = self
                .management
                .buckets
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .delay(ip, self.options.rate, Instant::now());
            let Some(delay) = delay else { return true };
            if !counted {
                self.management.rate_limited.fetch_add(1, Ordering::Relaxed);
                counted = true;
            }
            if udp || start.elapsed() >= self.options.request_timeout {
                return false;
            }
            std::thread::sleep(delay.min(Duration::from_millis(50)));
        }
        false
    }

    pub(super) fn admit(&self, ip: IpAddr, control: &Control) -> bool {
        self.limit(ip, control, false)
    }

    pub(super) fn admit_udp(&self, ip: IpAddr, control: &Control) -> bool {
        self.limit(ip, control, true)
    }

    pub(super) fn account(
        &self,
        _peer: SocketAddr,
        record: &[u8],
        reply: &[u8],
        duplicate: bool,
        udp: bool,
    ) {
        let m = &self.management;
        let calls = if udp { &m.udp_calls } else { &m.tcp_calls };
        calls.fetch_add(1, Ordering::Relaxed);
        self.account_record(record, reply, duplicate);
    }

    #[cfg(feature = "rdma")]
    pub(super) fn account_rdma(&self, record: &[u8], reply: &[u8], duplicate: bool) {
        self.management.rdma_calls.fetch_add(1, Ordering::Relaxed);
        self.account_record(record, reply, duplicate);
    }

    fn account_record(&self, record: &[u8], reply: &[u8], duplicate: bool) {
        let m = &self.management;
        m.received_bytes
            .fetch_add(record.len() as u64, Ordering::Relaxed);
        m.reply_bytes
            .fetch_add(reply.len() as u64, Ordering::Relaxed);
        if duplicate {
            m.duplicates.fetch_add(1, Ordering::Relaxed);
        }
        // Inspect only the RPC envelope, including a variable-length verifier
        // in accepted replies. The NFS result itself may be encrypted.
        let mut d = crate::xdr::Decoder::new(reply);
        if d.read_fixed_opaque(8).is_err()
            || d.read_u32().ok() != Some(0)
            || d.read_u32().is_err()
            || d.read_opaque(400).is_err()
            || d.read_u32().ok() != Some(0)
        {
            m.rpc_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn io(&self, write: bool, bytes: usize) {
        let m = &self.management;
        let (operations, total) = if write {
            (&m.write_operations, &m.write_bytes)
        } else {
            (&m.read_operations, &m.read_bytes)
        };
        operations.fetch_add(1, Ordering::Relaxed);
        total.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(super) fn audit(
        &self,
        peer: SocketAddr,
        version: u32,
        operation: u32,
        uid: u32,
        name: Option<&str>,
        status: u32,
    ) {
        let m = &self.management;
        let operations = if version == 2 {
            &m.v2_operations
        } else if version == 3 {
            &m.v3_operations
        } else {
            &m.v4_operations
        };
        operations.fetch_add(1, Ordering::Relaxed);
        if status != 0 {
            m.operation_errors.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(sink) = &m.audit {
            let event = AuditEvent {
                timestamp: SystemTime::now(),
                peer,
                version,
                operation,
                uid,
                name: name.map(str::to_owned),
                status,
            };
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(event))).is_err() {
                m.audit_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl ServerBuilder {
    /// Reports NFS operations synchronously. The sink should forward events
    /// promptly, without blocking or re-entering this server. Panics in the
    /// sink are counted in [`Statistics::audit_errors`] when unwinding is enabled.
    ///
    /// # Examples
    ///
    /// ```
    /// use nfs::server::{AuditEvent, ServerBuilder};
    /// use std::sync::mpsc::SyncSender;
    ///
    /// fn report_failures(builder: ServerBuilder, events: SyncSender<AuditEvent>) -> ServerBuilder {
    ///     builder.audit(move |event| {
    ///         if event.status != 0 {
    ///             // Drop events if the consumer cannot keep up.
    ///             let _ = events.try_send(event);
    ///         }
    ///     })
    /// }
    /// ```
    pub fn audit(mut self, sink: impl Fn(AuditEvent) + Send + Sync + 'static) -> Self {
        self.audit = Some(Arc::new(sink));
        self
    }

    /// Limits RPC calls per source IP across connections and transports.
    /// A burst of one second's capacity is allowed. Excess UDP datagrams
    /// are dropped. TCP calls wait up to the configured request timeout.
    /// Zero disables the limit (default).
    pub fn requests_per_second(mut self, rate: u32) -> Self {
        self.options.rate = rate;
        self
    }
}

impl Server {
    /// Current connected TCP clients including rpcbind connections.
    pub fn connections(&self) -> Vec<ConnectionInfo> {
        let sockets = self
            .control
            .sockets
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut result: Vec<_> = sockets
            .iter()
            .filter_map(|(&id, socket)| {
                Some(ConnectionInfo {
                    id,
                    peer: socket.peer_addr().ok()?,
                    local: socket.local_addr().ok()?,
                })
            })
            .collect();
        result.sort_unstable_by_key(|info| info.id);
        result
    }

    /// Closes this TCP connection. The client may reconnect. Existing NFS
    /// state still follows protocol lease, recovery and lock semantics.
    /// Returns `Ok(false)` if the ID is no longer present.
    ///
    /// # Errors
    ///
    /// Propagates an operating system error if socket shutdown fails.
    pub fn disconnect(&self, id: u64) -> io::Result<bool> {
        let sockets = self
            .control
            .sockets
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let Some(socket) = sockets.get(&id) else {
            return Ok(false);
        };
        socket.shutdown(Shutdown::Both)?;
        Ok(true)
    }

    /// Active MOUNT v3 records, deduplicated by address and export.
    pub fn mounts(&self) -> Vec<MountInfo> {
        self.shared.management.mounts()
    }

    /// Current counters and gauges. Each field is sampled independently.
    pub fn statistics(&self) -> Statistics {
        let m = &self.shared.management;
        Statistics {
            connections: self
                .control
                .sockets
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .len(),
            mounts: m.mounts.lock().unwrap_or_else(|err| err.into_inner()).len(),
            tcp_calls: m.tcp_calls.load(Ordering::Relaxed),
            udp_calls: m.udp_calls.load(Ordering::Relaxed),
            rdma_calls: m.rdma_calls.load(Ordering::Relaxed),
            rpc_errors: m.rpc_errors.load(Ordering::Relaxed),
            duplicates: m.duplicates.load(Ordering::Relaxed),
            received_bytes: m.received_bytes.load(Ordering::Relaxed),
            reply_bytes: m.reply_bytes.load(Ordering::Relaxed),
            rate_limited: m.rate_limited.load(Ordering::Relaxed),
            v2_operations: m.v2_operations.load(Ordering::Relaxed),
            v3_operations: m.v3_operations.load(Ordering::Relaxed),
            v4_operations: m.v4_operations.load(Ordering::Relaxed),
            operation_errors: m.operation_errors.load(Ordering::Relaxed),
            read_operations: m.read_operations.load(Ordering::Relaxed),
            write_operations: m.write_operations.load(Ordering::Relaxed),
            read_bytes: m.read_bytes.load(Ordering::Relaxed),
            write_bytes: m.write_bytes.load(Ordering::Relaxed),
            audit_errors: m.audit_errors.load(Ordering::Relaxed),
        }
    }

    /// Prometheus text exposition suitable for an application's metrics
    /// endpoint or a node exporter textfile collector. Use `rate` on the
    /// read/write operation counters for IOPS.
    pub fn prometheus(&self) -> String {
        use std::fmt::Write;
        let s = self.statistics();
        let mut text = String::new();
        for (name, value) in [("connections", s.connections), ("mounts", s.mounts)] {
            let _ = writeln!(
                text,
                "# TYPE nfs_server_{name} gauge\nnfs_server_{name} {value}"
            );
        }
        for (name, value) in [
            ("tcp_calls", s.tcp_calls),
            ("udp_calls", s.udp_calls),
            ("rdma_calls", s.rdma_calls),
            ("rpc_errors", s.rpc_errors),
            ("duplicates", s.duplicates),
            ("received_bytes", s.received_bytes),
            ("reply_bytes", s.reply_bytes),
            ("rate_limited", s.rate_limited),
            ("v2_operations", s.v2_operations),
            ("v3_operations", s.v3_operations),
            ("v4_operations", s.v4_operations),
            ("operation_errors", s.operation_errors),
            ("read_operations", s.read_operations),
            ("write_operations", s.write_operations),
            ("read_bytes", s.read_bytes),
            ("write_bytes", s.write_bytes),
            ("audit_errors", s.audit_errors),
        ] {
            let _ = writeln!(
                text,
                "# TYPE nfs_server_{name}_total counter\nnfs_server_{name}_total {value}"
            );
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_preserve_fractional_credits_and_group_mapped_ips() {
        let mut buckets = Buckets::default();
        let ip = "127.0.0.1".parse().unwrap();
        let now = Instant::now();
        assert_eq!(buckets.delay(ip, 2, now), None);
        assert_eq!(buckets.delay(ip, 2, now), None);
        assert_eq!(
            buckets.delay("::ffff:127.0.0.1".parse().unwrap(), 2, now),
            Some(Duration::from_millis(500))
        );
        assert_eq!(buckets.delay("127.0.0.2".parse().unwrap(), 2, now), None);
        assert_eq!(
            buckets.delay(ip, 2, now + Duration::from_millis(100)),
            Some(Duration::from_millis(400))
        );
        assert_eq!(buckets.delay(ip, 2, now + Duration::from_millis(500)), None);
        assert_eq!(
            buckets.delay(ip, 2, now + Duration::from_millis(500)),
            Some(Duration::from_millis(500))
        );
    }

    #[test]
    fn mount_records_are_bounded_and_unmount_is_scoped_to_the_caller() {
        let management = Management::default();
        let first = "127.0.0.1".parse().unwrap();
        let second = "127.0.0.2".parse().unwrap();
        assert!(management.mount(first, "/vol"));
        assert!(management.mount(first, "/vol"));
        assert!(management.mount(second, "/vol"));
        management.unmount(first, Some("/other"));
        assert_eq!(management.mounts().len(), 2);
        management.unmount(first, Some("/vol"));
        assert_eq!(management.mounts()[0].ip, second);
        for index in 1..MAX_MOUNTS {
            assert!(management.mount(first, &format!("/{index}")));
        }
        assert!(management.mount(second, "/vol"));
        assert!(!management.mount(second, "/extra"));
        management.unmount(first, None);
        assert_eq!(management.mounts().len(), 1);
    }
}
