#!/usr/bin/env python3
"""Exercise multi-export access and reload on disposable Linux kernel mounts.

Requires Docker with a Linux NFS client and permission to run a privileged
client container. Only the server binary is bind mounted from the host.
"""
import argparse
import os
import pathlib
import subprocess
import time
import uuid


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--runner-image', default='rust:1.101.0-slim')
parser.add_argument('--client-image', default='nfs-rs-nfs:latest')
parser.add_argument('--no-build', action='store_true')
args = parser.parse_args()
repo = pathlib.Path(__file__).resolve().parents[2]
prefix = 'nfs-exports-' + uuid.uuid4().hex[:10]
server, client = prefix + '-server', prefix + '-client'
created = []
mounted = []


def run(*command, timeout=60, check=True, **kwargs):
    return subprocess.run(command, cwd=repo, env=dict(os.environ, RUSTC_WRAPPER=''),
                          check=check, text=True, timeout=timeout, **kwargs)


def docker(*command, **kwargs):
    return run('docker', *command, **kwargs)


def inspect_ip(name):
    return docker('inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
                  name, capture_output=True).stdout.strip()


def configure(text):
    docker('exec', '-i', server, 'sh', '-ec',
           'cat >/tmp/next && mv /tmp/next /tmp/exports', input=text)


def wait_for(pattern, count=1):
    for _ in range(60):
        output = docker('exec', server, 'grep', '-Fc', pattern, '/tmp/server.log',
                        check=False, capture_output=True).stdout.strip()
        if output and int(output) >= count:
            return
        time.sleep(0.1)
    raise TimeoutError(f'server never logged {pattern!r} ({count} times)')


def mount(name, version, export, allowed=True):
    mountpoint = '/mnt/' + name
    docker('exec', client, 'mkdir', '-p', mountpoint)
    # Deadline-bounded soft mounts are only for the disposable test. noac and
    # lookupcache=none ensure that access checks reach the server on reload.
    options = f'vers={version},proto=tcp,port=12049,soft,timeo=10,retrans=1,retry=0,noac,lookupcache=none'
    if version == '3':
        options += ',mountproto=tcp,mountport=12049,nolock'
    result = docker('exec', client, 'mount', '-t', 'nfs', '-o', options,
                    f'{host}:{export}', mountpoint, check=False, capture_output=True, timeout=20)
    if result.returncode == 0:
        mounted.append(mountpoint)
        if not allowed:
            raise AssertionError(f'inaccessible export was mounted: {version} {export}')
    elif allowed or not any(msg in result.stderr.lower() for msg in (
            'access denied', 'permission denied', 'operation not permitted', 'no such file')):
        raise RuntimeError(f'mount {version} {export} failed: {result.stderr}')


def kernel(code):
    docker('exec', '-i', client, 'python3', '-', timeout=30, input='''
import errno
import os
from pathlib import Path
v3, v4, ro3, ro4, pseudo = [Path('/mnt') / name for name in ('v3', 'v4', 'ro3', 'ro4', 'pseudo')]

def denied(directory, name):
    try:
        (directory / name).write_bytes(b'must never be created')
    except OSError as e:
        assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), (directory, e)
    else:
        raise AssertionError(f'{directory} allowed a write')
''' + code)


def validate_metrics():
    for _ in range(40):
        output = docker('exec', server, 'cat', '/tmp/nfs.prom', capture_output=True).stdout
        samples = dict(line.split() for line in output.splitlines() if not line.startswith('#'))
        if all(int(samples.get('nfs_server_' + name, 0)) > 0 for name in (
                'v3_operations_total', 'v4_operations_total', 'read_bytes_total',
                'write_bytes_total', 'operation_errors_total', 'mounts', 'connections')):
            return
        time.sleep(0.1)
    raise AssertionError(output)


def cleanup(*command):
    try:
        docker(*command, check=False, timeout=30)
    except subprocess.TimeoutExpired as error:
        # Always attempt removal of the other container and the test network.
        print(error, flush=True)


if not args.no_build:
    run('cargo', 'build', '--features', 'server', '--example', 'server', timeout=300)
binary = repo / 'target/debug/examples/server'
if not binary.is_file():
    raise FileNotFoundError(binary)
docker('network', 'create', '--internal', prefix)
try:
    docker('run', '-d', '--name', server, '--network', prefix,
           '--tmpfs', '/data:rw,mode=1777', '-v', f'{binary}:/usr/local/bin/nfs-server:ro',
           args.runner_image, 'sleep', '600')
    created.append(server)
    docker('run', '-d', '--name', client, '--network', prefix, '--privileged',
           '--entrypoint', 'sleep', args.client_image, '600')
    created.append(client)
    host, peer = inspect_ip(server), inspect_ip(client)
    assert host and peer
    docker('exec', server, 'sh', '-ec', '''
mkdir /data/rw /data/ro /data/hidden
chmod 0777 /data/rw /data/ro /data/hidden
printf "read only" >/data/ro/marker
''')
    # The more specific rule must override the wildcard for this client.
    table = f'''/org/team/share=/data/rw *(ro,secure) {peer}/32(rw,secure,no_root_squash)
/org/team/archive=/data/ro {peer}(ro,secure,no_root_squash)
/org/team/private=/data/hidden 192.0.2.1(rw,secure)
'''
    configure(table)
    docker('exec', '-d', server, 'sh', '-ec',
           'exec nfs-server --bind 0.0.0.0:12049 --rpcbind 0.0.0.0:111 '
           '--exports /tmp/exports --watch-exports --metrics-file /tmp/nfs.prom --audit '
           '>/tmp/server.log 2>&1')
    wait_for('Serving ')
    for version, suffix in [('3', '3'), ('4.2', '4')]:
        mount('v' + suffix, version, '/org/team/share')
        mount('ro' + suffix, version, '/org/team/archive')
        mount('hidden' + suffix, version, '/org/team/private', allowed=False)
    mount('pseudo', '4.2', '/org/team')
    kernel('''
assert set(os.listdir(pseudo)) == {'share', 'archive'}, os.listdir(pseudo)
for root in (ro3, ro4):
    assert (root / 'marker').read_bytes() == b'read only'
    denied(root, 'cannot-create')
(v3 / 'written').write_bytes(b'v3')
assert (v4 / 'written').read_bytes() == b'v3'
(v4 / 'written').write_bytes(b'v4')
assert (v3 / 'written').read_bytes() == b'v4'
''')
    print('Linux v3 and v4.2 nested mounts, read-only and hidden exports passed', flush=True)
    configure('invalid line\n')
    wait_for('Keeping active exports')
    kernel("assert (v3 / 'written').read_bytes() == b'v4'\n(v4 / 'still-writable').touch()")
    configure(table.replace('/32(rw,', '/32(ro,'))
    wait_for('Reloaded ')
    kernel('''
for root in (v3, v4):
    assert (root / 'written').read_bytes() == b'v4'
    denied(root, 'disabled')
''')
    configure(table)
    wait_for('Reloaded ', count=2)
    kernel('''
(v4 / 'after').write_bytes(b'back')
assert (v3 / 'after').read_bytes() == b'back'
(v3 / 'after-v3').write_bytes(b'ok')
assert (v4 / 'after-v3').read_bytes() == b'ok'
''')
    validate_metrics()
    wait_for('audit AuditEvent')
    docker('exec', server, 'sh', '-ec',
           'test ! -e /data/ro/cannot-create && test ! -e /data/rw/disabled')
    print('Policy reload and rollback, live mounts, Prometheus and audit passed', flush=True)
except BaseException:
    if server in created:
        docker('exec', server, 'tail', '-n', '25', '/tmp/server.log', check=False)
    raise
finally:
    for path in reversed(mounted):
        cleanup('exec', client, 'umount', '-l', path)
    for name in reversed(created):
        cleanup('rm', '-f', name)
    docker('network', 'rm', prefix, timeout=30)
