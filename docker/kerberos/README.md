# Kerberos interoperability tests

This disposable fixture runs an MIT Kerberos KDC and an NFS-Ganesha server with
a Docker volume. Its export permits only `krb5`, `krb5i`, and `krb5p`.
It uses freshly generated test keys and requires no host Kerberos configuration.
The VFS server needs the `DAC_READ_SEARCH` container capability for Linux file
handles. Do not use this test realm in production.

```sh
docker compose -f docker/kerberos/compose.yml up -d --build --wait
cargo test --all-features --test gss_live --no-run
```

Find the executable reported by Cargo, then run it in the container, where the
system GSS library and credential cache are available:

```sh
docker exec -e NFS_GSS_LIVE=1 nfs-rs-kerberos \
  /build/debug/deps/gss_live-<hash> --nocapture --test-threads=1
docker compose -f docker/kerberos/compose.yml down -v
```

The test executes real authenticated NFSv3 and NFSv4 file operations over TCP
with all three protection modes using both the blocking and Tokio clients. Without
`NFS_GSS_LIVE`, the test is skipped and does not demonstrate interoperability.

`NFS_GSS_UDP_LIVE=1` additionally runs the NFSv3 cases over UDP. It is optional
because the Debian Ganesha 6.5 / libntirpc fixture currently fails UDP requests
with `svc_dg_rendezvous: Bad message sa_family is 0xffff`. The default suite
does not claim UDP interoperability coverage; separate local RPC peer tests
exercise the client's GSS UDP framing and lifecycle in both runtimes.
