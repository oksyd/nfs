# nfs

Userspace Rust NFS client library.

Use NFS exports without mounting them into the local filesystem.

## Status

Under active development. Not recommended for production use yet.

## Protocols

- NFSv3 over ONC RPC/TCP or UDP
- NFSv4.0, v4.1 and v4.2 over ONC RPC/TCP (automatic version fallback)
- Blocking clients by default
- Tokio clients with the `tokio` feature

## Install

```toml
[dependencies]
nfs = "0.1"
```

```toml
# Enable async clients
nfs = { version = "0.1", features = ["tokio"] }
```

```toml
# Protocol types only
nfs = { version = "0.1", default-features = false, features = ["protocol"] }
```

## Example

```rust
let mut client = nfs::v3::blocking::Client::connect("127.0.0.1:/export")?;
client.write("/hello.txt", b"hello")?;
let data = client.read("/hello.txt")?;
# Ok::<(), nfs::Error>(())
```

```rust
let mut client = nfs::v4::blocking::Client::connect("127.0.0.1")?;
client.write("/export/hello.txt", b"hello")?;
let data = client.read("/export/hello.txt")?;
client.shutdown()?;
# Ok::<(), nfs::Error>(())
```

## Notes

- `timeout(...)`, `retry_policy(...)`, and `reconnect()` are available on high-level clients.
- `AuthSys::current()` sends uid, primary gid, and up to 16 supplementary groups.
- Common errors expose helpers such as `is_not_found()`, `is_retryable()`, and `is_permission_denied()`.

## Authentication

AUTH_SYS is the default. RPCSEC_GSS supports authentication (`krb5`), integrity
(`krb5i`) and privacy (`krb5p`) for both client APIs. Enable the optional
`kerberos` feature to use a system MIT/Heimdal GSS library and an existing
credential cache (for example, after `kinit`):

```rust,no_run
# #[cfg(all(feature = "kerberos", feature = "blocking"))]
# {
use nfs::rpcsec_gss::{GssConfig, GssService};
let auth = GssConfig::kerberos("nfs@files.example.com", GssService::Privacy)?;
let client = nfs::v4::blocking::Client::builder("files.example.com")
    .gss_auth(auth)
    .connect()?;
client.shutdown()?;
# }
# Ok::<(), nfs::Error>(())
```

The optional backend dynamically loads GSS at runtime; it adds no native link
dependency to the default build. Fully static binaries need an application
implementation of `GssProvider`/`GssContext` for Kerberos. RPCSEC_GSS framing,
sequence checks, integrity verification and privacy wrapping are shared by TCP
and UDP. NFSv3 MOUNT and NLM still use AUTH_SYS.

## NFSv3 UDP and locks

```rust,no_run
# #[cfg(feature = "blocking")]
# {
let mut client = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
    .transport(nfs::v3::Transport::Udp)
    .connect()?;
let lock = client.lock("/file", true, 0, 4096)?;
client.write_at("/file", 0, b"hello")?;
client.unlock(&lock)?;
client.unmount()?;
# }
# Ok::<(), nfs::Error>(())
```

UDP transfers are split into datagrams with bounded sizes. Replies are matched
by transaction ID; timeouts do not automatically resend a mutation. TCP remains
the default.

High-level `lock`, `test_lock` and `unlock` use NLMv4. These
nonblocking locks use `NM_LOCK`; they do not survive a server restart
automatically. `unlock_all` also cleans up acquisitions with uncertain outcomes.
The low-level NLM API exposes monitored LOCK, CANCEL and explicit reclaim.

For automatic reboot recovery, use `v3::nsm::MonitoredNlmClient` or
`v3::nsm::TokioMonitoredNlmClient` with `v3::nsm::NsmConfig`. These register with
local `rpc.statd` and `rpcbind` services over IPv4 loopback, receive NSM
notifications and reclaim known grants. Tokens report held, recovering,
released or lost state. The configured client hostname must resolve to the
client from the server; the local status monitor owns the persistent reboot
state. Failed reclaims are reported as lost locks and are never replaced with
ordinary new grants. Check a token before relying on its protected data, and
call `shutdown()` to unlock and unregister. See
[`examples/nsm_probe.rs`](examples/nsm_probe.rs) for a monitored-lock example.

## Coordinated appends

Both NFSv3 and NFSv4 clients provide `append_locked(path, data)` and
`append_from_reader_locked(path, reader)`. They hold an exclusive whole-file
lock while reading the file size and writing to that same file handle. All
writers must cooperate with this locking convention; advisory locks do not
prevent writes from clients that ignore them. The file must already exist.
Errors or cancellation can leave a partial append, and submitted writes can
complete after the caller stops waiting. These methods do not roll back data.

| API | Lock acquisition and lifetime |
| --- | --- |
| NFSv3 | Uses nonmonitored NLM locks. Contention returns `NlmStatus::Denied` before writing. Server reboot recovery is not automatic. |
| NFSv4 | Retries contention within `RetryPolicy`. Uses an isolated client identity with background lease renewal and releases its lock after the append. |

For Tokio NFSv3, cancelling the append can retain its NLM lock. Keep the client
alive, call `reconnect()` if an RPC was interrupted, then call `unlock_all()` to
release acquired or outcome-unknown locks. Dropping the client does not
perform this cleanup.

For Tokio NFSv4, cancellation signals an independent worker to stop further
chunks and release its lock after the current RPC finishes, including when the
reader is pending. The runtime must remain running for cleanup. Its
`append_from_reader_locked` takes ownership of an `AsyncRead + Unpin + Send +
'static` reader; the NFSv3 and blocking variants borrow their readers. If the
runtime is destroyed, remaining NFSv4 state expires with the worker's lease.

The existing `append` and `append_from_reader` methods read the size before
writing without taking a lock, so concurrent clients can overwrite one
another's appended data.

## Recovery and leases

NFSv4 clients rebuild failed connections/sessions and retry safe, stateless read-only requests
once. Reconnection attempts use `RetryPolicy`. Mutating requests whose replies
were lost return an error with `is_outcome_unknown() == true`; check the server's
state before retrying them. Interrupted or cancelled RPCs invalidate the TCP
stream. NFSv4 recovers it on subsequent use; NFSv3 requires `reconnect()`.

NFSv4 byte-range locks are tracked by the client. Recovery validates surviving
state or reclaims the old OPEN and LOCK. On v4.1/v4.2, RECLAIM_COMPLETE is sent
after reclaiming locks, following
[RFC 8881 section 8.4.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-8.4.2.1).
Lock tokens expose updated stateids after recovery. If the server refuses a
reclaim, `is_lost_state()` and `ByteRangeLock::is_lost()` report the loss; the
client blocks further file operations until the lost tokens are passed to
`unlock()` (which also reports the loss). Revalidate the application's protected
data before acquiring a new lock. Dropping a token does not release its lock.

Applications holding locks while idle can enable background lease renewal:

```rust
let client = nfs::v4::blocking::Client::builder("127.0.0.1")
    .automatic_lease_renewal(true)
    .connect()?;
# client.shutdown()?;
# Ok::<(), nfs::Error>(())
```

The Tokio builder supports the same option. Renewal is opt-in and uses a second
connection for the same client ID, at one-third of the advertised lease time.
NFSv4.0 uses RENEW; v4.1/v4.2 use another session and SEQUENCE. The server must
advertise its lease time and, for session versions, support the extra session.
A failed heartbeat triggers recovery on the next foreground operation;
an outage extending beyond the server's recovery grace period can still lose
locks. `shutdown()` stops renewal and closes its connections and, on v4.1/v4.2,
sessions. Without background renewal, call `renew()` at the interval returned by
`lease_renewal_interval()`
while the client is idle.

## Callbacks and delegations

`.managed_delegations(true)` enables a callback listener/backchannel, an
independent state-return worker and lease renewal. Both client APIs can use
`request_read_delegation(path)` to retain a server-granted read delegation.
The server can decline the request; when it grants a delegation, the token
reports validity, recall, return and loss. Server recalls are handled while the
application is idle; `shutdown()` returns held grants. Managed delegation
support is limited to read delegations. Write grants are returned immediately;
there is no local file-data cache or write-back delegation cache.

NFSv4.0 callbacks require the server to reach the advertised client address;
port-forwarding to `localhost` alone does not provide that reverse route.
NFSv4.1/v4.2 use an outgoing dedicated backchannel connection. Advanced users
can implement `v4::callback::CallbackHandler` and run `CallbackServer` for
attribute, delegation, layout and notification callbacks. Custom callback
handlers must record recalls before acknowledging them and return state on a
separate forechannel.

## pNFS file layouts

`read_pnfs_range(path, offset, count)` and `write_pnfs_at(path, offset, data)`
perform data I/O directly against NFSv4.1 file-layout data servers. The methods
manage OPEN, LAYOUTGET, GETDEVICEINFO, sparse/dense stripe offsets, alternative
connection addresses, data COMMIT, LAYOUTCOMMIT, LAYOUTRETURN and CLOSE.
An independent backchannel records recalls, and metadata leases are renewed
during data I/O. Unknown writes are never automatically replayed.

These explicit methods use a short-lived client identity, require an existing
file and a server supporting file layouts and AUTH_SYS backchannels, and report
unsupported layouts as errors. They do not silently fall back to metadata I/O.
Cancelling a Tokio pNFS operation signals its independent worker to stop at the
next I/O boundary and release its state. Destroying the entire runtime prevents
that cleanup; remaining state then expires with the temporary client's lease.
Only the NFSv4.1 files layout type is implemented, including its sparse and
dense layouts. Block, object and flex-files layout drivers are not implemented.

With RPCSEC_GSS, each data-server connection selects its own service principal.
Custom providers must implement `GssProvider::for_server(host)`; its default
implementation rejects redirection. `host` is the data server's IP address from
the layout, so a custom provider must map it to the intended principal or
explicitly opt into a shared cluster principal. The system Kerberos provider
preserves the service component and selects a host-based name such as
`nfs@host`, using the Kerberos library's hostname canonicalization policy.
Kerberos name resolution and credentials must match the data server.
The metadata-server principal is not silently reused for data servers.

## Validation and limits

Unit and wire tests cover framing, authentication failures, replay handling,
lock recovery, callback sequencing and pNFS metadata/data-server exchanges.
Docker fixtures exercise real kernel NFSv3/v4.0/v4.2, UDP, NLM, coordinated
appends, append cancellation and read delegation recalls. Monitored NLM recovery
has also been exercised with separate client/server status monitors across a
kernel NFS server restart. A separate
[Kerberos fixture](docker/kerberos/README.md) uses MIT Kerberos and NFS-Ganesha
for authenticated NFSv3/v4 interoperability tests.

Run the kernel-server tests with:

```sh
docker compose -f docker/nfs/compose.yml up -d --build --wait
NFS_RS_V3_TARGET=127.0.0.1:/srv/nfs-rs/export NFS_RS_V4_HOST=127.0.0.1 \
  cargo test --all-features --test live --test v40_live --test v3_transport_live \
    --test locked_append_live
```

For delegation tests, use a directly reachable server address and set
`NFS_RS_REQUIRE_DELEGATION=1` so a declined grant fails the test. Live tests skip
when their environment variables are absent. pNFS file I/O has wire-fixture
coverage; it has not yet been validated against a deployed pNFS server.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
