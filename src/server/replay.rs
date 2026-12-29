//! Bounded duplicate request cache for non-session namespace mutations.
//!
//! An AUTH_SYS retransmission can arrive on a new TCP connection, including
//! while its original request is executing. Match the complete RPC bytes,
//! destination, policy generation and peer address. Preserve the source port
//! privilege class across reconnects. AUTH_SYS is only suitable for trusted
//! clients, and does not distinguish identical requests behind the same NAT.

use super::{MAX_RECORD_SIZE, Shared, rpc, v4};
use crate::xdr::Decoder;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 256;
const MAX_BYTES: usize = 4 * MAX_RECORD_SIZE;
const WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    peer: SocketAddr,
    local: SocketAddr,
    generation: u64,
    udp: bool,
    rdma: bool,
}

#[derive(Default)]
pub(super) struct Cache {
    entries: Mutex<VecDeque<Entry>>,
    changed: Condvar,
}

struct Entry {
    key: Key,
    record: Arc<[u8]>,
    // A missing reply reserves this exact request during backend execution.
    reply: Option<(Instant, Vec<u8>)>,
}

impl Entry {
    fn size(&self) -> usize {
        self.record.len() + self.reply.as_ref().map_or(0, |(_, reply)| reply.len())
    }
}

struct Reservation<'a> {
    cache: &'a Cache,
    record: Arc<[u8]>,
    reply: Option<Vec<u8>>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        // A backend panic or transient RPC failure must release the pending
        // slot too. No RPC, user callback or filesystem work holds the mutex.
        let mut entries = self.cache.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = entries
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.record, &self.record))
        {
            let mut entry = entries.remove(index).expect("pending request");
            if let Some(reply) = self.reply.take() {
                entry.reply = Some((Instant::now(), reply));
                if reserve(&mut entries, entry.size()) {
                    entries.push_back(entry);
                }
            }
        }
        self.cache.changed.notify_all();
    }
}

fn reserve(entries: &mut VecDeque<Entry>, size: usize) -> bool {
    let mut bytes = entries.iter().map(Entry::size).sum::<usize>();
    while entries.len() >= MAX_ENTRIES || bytes + size > MAX_BYTES {
        let Some(index) = entries.iter().position(|entry| entry.reply.is_some()) else {
            return false;
        };
        bytes -= entries.remove(index).expect("completed request").size();
    }
    true
}

impl Cache {
    pub(super) fn call(
        &self,
        shared: &Shared,
        peer: SocketAddr,
        local: SocketAddr,
        discovery_only: bool,
        record: &[u8],
    ) -> (Vec<u8>, bool) {
        self.dispatch(shared, peer, local, discovery_only, false, record)
    }

    pub(super) fn dispatch(
        &self,
        shared: &Shared,
        peer: SocketAddr,
        local: SocketAddr,
        discovery_only: bool,
        udp: bool,
        record: &[u8],
    ) -> (Vec<u8>, bool) {
        // A policy change waits for in-flight calls, including cache hits.
        let _snapshot = shared
            .exports
            .as_ref()
            .map(|r| r.dispatch.read().unwrap_or_else(|e| e.into_inner()));
        let run = || rpc::dispatch_on(shared, peer, local, discovery_only, udp, record);
        if discovery_only || !mutation(record, shared.options.max_io_size as usize) {
            return (run(), false);
        }
        let mut key = Key::new(peer, local, shared.generation(), udp, record);
        key.rdma = shared.options.rdma;
        self.cached(key, record, shared.options.request_timeout, run)
    }

    fn cached(
        &self,
        key: Key,
        record: &[u8],
        timeout: Duration,
        run: impl FnOnce() -> Vec<u8>,
    ) -> (Vec<u8>, bool) {
        let deadline = Instant::now() + timeout;
        let busy = || (rpc::accepted(word(record, 0), 5, &[]), false);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            entries.retain(|entry| {
                entry
                    .reply
                    .as_ref()
                    .is_none_or(|(at, _)| at.elapsed() < WINDOW)
            });
            let Some(entry) = entries
                .iter()
                .find(|entry| entry.key == key && entry.record.as_ref() == record)
            else {
                break;
            };
            if let Some((_, reply)) = &entry.reply {
                return (reply.clone(), true);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return busy();
            }
            (entries, _) = self
                .changed
                .wait_timeout(entries, remaining)
                .unwrap_or_else(|e| e.into_inner());
        }
        // If all capacity is in flight, fail before making a side effect.
        // Never evict another worker's pending reservation.
        if !reserve(&mut entries, record.len()) {
            return busy();
        }
        let mut slot = Reservation {
            cache: self,
            record: record.into(),
            reply: None,
        };
        entries.push_back(Entry {
            key,
            record: slot.record.clone(),
            reply: None,
        });
        drop(entries);
        let reply = run();
        if successful(record, &reply) {
            slot.reply = Some(reply.clone());
        }
        (reply, false)
    }
}

impl Key {
    fn new(
        mut peer: SocketAddr,
        local: SocketAddr,
        generation: u64,
        udp: bool,
        request: &[u8],
    ) -> Self {
        // NLM and NSM have peer-specific callbacks. MOUNT keeps advisory
        // records, and UDP's source port is part of the client identity.
        if !udp && matches!(word(request, 12), 100003 | 100227) && word(request, 24) == 1 {
            peer.set_port(if peer.port() < 1024 { 1 } else { 1024 });
        }
        Self {
            peer,
            local,
            generation,
            udp,
            rdma: false,
        }
    }
}

fn word(record: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(record[offset..offset + 4].try_into().unwrap())
}

fn mutation(record: &[u8], max_io: usize) -> bool {
    // RPCSEC_GSS must perform its own sequence checks. NLM *_MSG requests
    // must be dispatched again so their asynchronous callbacks are resent.
    if record.len() < 40 || !matches!(word(record, 24), 0 | 1) {
        return false;
    }
    match (word(record, 12), word(record, 16), word(record, 20)) {
        (100003, 2, 2 | 8..=15)
        | (100003, 3, 2 | 7..=15 | 21)
        | (100227, 3, 2)
        | (100005, 1 | 3, 1 | 3 | 4)
        | (100021, 4, 2..=4 | 22 | 23)
        | (100024, 1, 2..=4 | 6) => true,
        (100003, 4, 1) => {
            let mut decoder = Decoder::new(&record[28..]);
            decoder.read_opaque(400).is_ok()
                && decoder.read_u32().is_ok()
                && decoder.read_opaque(400).is_ok()
                && v4::replayable(&record[28 + decoder.position()..], max_io)
        }
        _ => false,
    }
}

fn successful(request: &[u8], reply: &[u8]) -> bool {
    // AUTH_NONE and AUTH_SYS have an empty response verifier. Never hold
    // transient errors such as NFS3ERR_JUKEBOX in the retransmission cache.
    if reply.len() < 24 || reply[8..24] != [0; 16] {
        return false;
    }
    match (word(request, 12), word(request, 20)) {
        (100003, _) | (100227, 2) | (100005, 1) | (100024, 2) => {
            reply.len() >= 28 && word(reply, 24) == 0
        }
        (100021, 2..=4 | 22) => {
            // nlm4_res includes the opaque cookie before nlm4_stats.
            let mut decoder = Decoder::new(&reply[24..]);
            decoder.read_opaque(1024).is_ok() && matches!(decoder.read_u32(), Ok(0))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn remove() -> Vec<u8> {
        [33u32, 0, 2, 100003, 3, 12, 1, 20, 0, 0, 45, 78, 0, 0, 0]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect()
    }

    fn key(port: u16, generation: u64, udp: bool) -> Key {
        Key::new(
            SocketAddr::from(([127, 0, 0, 1], port)),
            SocketAddr::from(([127, 0, 0, 1], 2049)),
            generation,
            udp,
            &remove(),
        )
    }

    #[test]
    fn duplicate_waits_for_original_and_privilege_class_is_part_of_key() {
        let cache = Cache::default();
        let request = remove();
        let count = AtomicUsize::new(0);
        let gate = std::sync::Barrier::new(8);
        let reply = rpc::accepted(33, 0, &[0; 4]);
        std::thread::scope(|scope| {
            for port in 12001..12009 {
                let run = || {
                    count.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_millis(20));
                    reply.clone()
                };
                let gate = &gate;
                let cache = &cache;
                let request = &request;
                let reply = &reply;
                scope.spawn(move || {
                    gate.wait();
                    let (result, _) =
                        cache.cached(key(port, 1, false), request, Duration::from_secs(2), run);
                    assert_eq!(result, *reply);
                });
            }
        });
        assert_eq!(count.load(Ordering::Relaxed), 1);
        let cached = |key, bytes: &[u8]| {
            cache
                .cached(key, bytes, Duration::from_secs(1), || reply.clone())
                .1
        };
        assert!(cached(key(15000, 1, false), &request));
        assert!(!cached(key(15000, 2, false), &request));
        assert!(!cached(key(1000, 1, false), &request));
        assert!(!cached(key(15000, 1, true), &request));
        assert!(!cached(key(15001, 1, true), &request));
        let mut other = key(15000, 1, false);
        other.peer.set_ip("127.0.0.2".parse().unwrap());
        assert!(!cached(other, &request));
        let mut other = key(15000, 1, false);
        other.local.set_ip("127.0.0.3".parse().unwrap());
        assert!(!cached(other, &request));
        let mut changed = request.clone();
        changed[43] ^= 1; // uid
        assert!(!cached(key(15000, 1, false), &changed));
    }

    #[test]
    fn transient_errors_panic_and_expiry_do_not_pin_a_slot() {
        let cache = Cache::default();
        let key = key(15000, 1, false);
        let request = remove();
        let call = |run: fn() -> Vec<u8>| cache.cached(key, &request, Duration::from_secs(1), run);
        let transient = || rpc::accepted(33, 0, &10008u32.to_be_bytes());
        assert_eq!(call(transient), (transient(), false));
        assert!(std::panic::catch_unwind(|| call(|| panic!("backend exited"))).is_err());
        let success = || rpc::accepted(33, 0, &[0; 4]);
        assert_eq!(call(success), (success(), false));
        assert_eq!(call(transient), (success(), true));
        cache.entries.lock().unwrap()[0].reply.as_mut().unwrap().0 -= WINDOW;
        assert_eq!(call(transient), (transient(), false));
    }

    #[test]
    fn bounded_cache_expires_completed_entries_and_never_reexecutes_a_pending_call() {
        let cache = Cache::default();
        let key = key(15000, 1, false);
        let mut request = remove();
        let reply = rpc::accepted(33, 0, &[0; 4]);
        for xid in 0..=MAX_ENTRIES as u32 {
            request[..4].copy_from_slice(&xid.to_be_bytes());
            assert!(!cache.cached(key, &request, WINDOW, || reply.clone()).1);
        }
        assert_eq!(cache.entries.lock().unwrap().len(), MAX_ENTRIES);
        request[..4].copy_from_slice(&0u32.to_be_bytes());
        cache.cached(key, &request, WINDOW, || {
            let (response, duplicate) = cache.cached(key, &request, Duration::ZERO, || {
                panic!("a duplicate cannot execute concurrently")
            });
            assert_eq!(response, rpc::accepted(0, 5, &[]));
            assert!(!duplicate);
            reply.clone()
        });
        request.resize(MAX_RECORD_SIZE, 0);
        for xid in 0..6u32 {
            request[..4].copy_from_slice(&xid.to_be_bytes());
            cache.cached(key, &request, WINDOW, || reply.clone());
        }
        let entries = cache.entries.lock().unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().map(Entry::size).sum::<usize>() <= MAX_BYTES);
    }
}
