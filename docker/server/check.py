#!/usr/bin/env python3
"""Build and test this userspace server with isolated Linux kernel clients.

Requires Docker, a Linux host with NFS client support and permission to start
privileged containers. No host paths are exported and no host services change.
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
env = dict(os.environ, RUSTC_WRAPPER='')
server = 'nfs-rs-check-server-' + uuid.uuid4().hex[:8]
client = 'nfs-rs-check-client-' + uuid.uuid4().hex[:8]
created = []


def run(*command, **kwargs):
    return subprocess.run(command, cwd=repo, env=env, check=True,
                          text=True, timeout=kwargs.pop('timeout', 90), **kwargs)


try:
    if not args.no_build:
        run('cargo', 'build', '--features', 'server', '--example', 'server', timeout=300)
    run('docker', 'run', '-d', '--name', server, '--cap-add', 'DAC_READ_SEARCH',
        '--tmpfs', '/export:rw,mode=1777',
        '-v', f'{repo}/target/debug/examples/server:/usr/local/bin/nfs-server:ro',
        args.runner_image, 'sleep', '3600')
    created.append(server)
    address = run('docker', 'inspect', '-f',
                  '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
                  server, capture_output=True).stdout.strip()
    run('docker', 'exec', '-d', server, 'sh', '-c',
        'exec /usr/local/bin/nfs-server --bind 0.0.0.0:12049 --rpcbind 0.0.0.0:111 '
        '--no-root-squash --state-dir /var/lib/nfs-rs --nsm-name "$1" /export '
        '> /tmp/server.log 2>&1', 'sh', address)
    run('docker', 'run', '-d', '--name', client, '--privileged',
        '--entrypoint', 'sleep', args.client_image, '3600')
    created.append(client)
    time.sleep(0.5)
    run('docker', 'exec', client, 'bash', '-ec', '''
mkdir -p /run/rpcbind /var/lib/nfs /mnt/v3 /mnt/v40 /mnt/v41 /mnt/v42
rpcbind -w
rpc.statd
mount -t nfs -o vers=3,proto=tcp,mountproto=tcp,hard,timeo=20,retrans=1,retry=0 "$1:/export" /mnt/v3
mount -t nfs -o vers=4.0,proto=tcp,port=12049,hard,timeo=20,retrans=1,retry=0 "$1:/export" /mnt/v40
mount -t nfs -o vers=4.1,proto=tcp,port=12049,hard,timeo=20,retrans=1,retry=0 "$1:/export" /mnt/v41
mount -t nfs -o vers=4.2,proto=tcp,port=12049,hard,timeo=20,retrans=1,retry=0 "$1:/export" /mnt/v42
''', 'bash', address)
    run('docker', 'exec', '-i', client, 'python3', '-',
        input=(repo / 'docker/server/kernel_check.py').read_text())
finally:
    if server in created:
        subprocess.run(['docker', 'exec', server, 'cat', '/tmp/server.log'], env=env, timeout=10)
    if client in created:
        try:
            run('docker', 'exec', client, 'umount', '/mnt/v3', '/mnt/v40', '/mnt/v41', '/mnt/v42',
                timeout=30)
        except (subprocess.SubprocessError, OSError) as error:
            raise RuntimeError('Unmount failed; preserving client and live server: '
                               + client + ', ' + server) from error
    for name in reversed(created):
        run('docker', 'rm', '-f', name, timeout=30)
