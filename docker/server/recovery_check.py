#!/usr/bin/env python3
"""Crash the userspace server while real Linux clients hold open files and locks.

Requires Docker, Linux NFS client support and privileged disposable containers.
The server's export and recovery directory survive SIGKILL; its process does not.
Use DOCKER_CONFIG if the host requires a dedicated Docker configuration directory.
"""
import argparse
import os
import pathlib
import selectors
import subprocess
import time
import uuid

WORKER = r'''
import fcntl, os, sys
with open('/tmp/nfs-recovery-worker.pid', 'w') as marker:
    marker.write(str(os.getpid()))
files = []
for version in ['v3', 'v40', 'v41', 'v42']:
    fd = os.open('/mnt/' + version + '/recovery-' + version,
                 os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o666)
    os.pwrite(fd, b'before-crash', 0)
    os.fsync(fd)
    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 32, 8)
    files.append(fd)
print('READY', flush=True)
assert input() == 'recover'
for fd in files:
    assert os.pread(fd, 12, 0) == b'before-crash'
    os.pwrite(fd, b'after-recovery', 0)
    os.fsync(fd)
    assert os.pread(fd, 14, 0) == b'after-recovery'
print('RECOVERED', flush=True)
assert input() == 'release'
for fd in files:
    fcntl.lockf(fd, fcntl.LOCK_UN, 32, 8)
    os.close(fd)
print('RELEASED', flush=True)
'''

PROBE = r'''
import fcntl, os, sys, time
# Different protocol superblocks force the competing request to the server.
# A same-mount lock conflict could be satisfied entirely in the client kernel.
for holder, contender in [('v3', 'v40'), ('v40', 'v3'), ('v41', 'v3'), ('v42', 'v3')]:
    started = time.monotonic()
    print('Probe', holder, 'via', contender, sys.argv[1], 'opening', flush=True)
    fd = os.open('/mnt/' + contender + '/recovery-' + holder, os.O_RDWR)
    print('Probe', holder, 'via', contender, 'locking', flush=True)
    try:
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 32, 8)
            blocked = False
        except BlockingIOError:
            blocked = True
        assert blocked == (sys.argv[1] == 'held'), (holder, contender, blocked)
        print('Probe', holder, 'via', contender, 'done', round(time.monotonic() - started, 3), flush=True)
    finally:
        os.close(fd)
print('Cross-protocol conflict checks passed:', sys.argv[1], flush=True)
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runner-image', default='rust:1.101.0-slim')
    parser.add_argument('--client-image', default='nfs-rs-nfs:latest')
    parser.add_argument('--no-build', action='store_true')
    parser.add_argument('--server-container', help='reuse an already prepared server')
    parser.add_argument('--client-container', help='reuse its mounted client container')
    args = parser.parse_args()
    if bool(args.server_container) != bool(args.client_container):
        parser.error('provide both existing container names, or neither')
    repo = pathlib.Path(__file__).resolve().parents[2]
    env = dict(os.environ, RUSTC_WRAPPER='')
    suffix = uuid.uuid4().hex[:8]
    server = args.server_container or 'nfs-rs-recovery-server-' + suffix
    client = args.client_container or 'nfs-rs-recovery-client-' + suffix
    created = []
    worker = None

    def run(*command, **kwargs):
        return subprocess.run(command, cwd=repo, env=env, check=True, text=True,
                              timeout=kwargs.pop('timeout', 45), **kwargs)

    def start(address):
        run('docker', 'exec', '-d', server, 'sh', '-c',
            'echo $$ > /tmp/nfs-server.pid; '
            'exec /tmp/nfs-server-new --bind 0.0.0.0:12049 --rpcbind 0.0.0.0:111 '
            '--no-root-squash --state-dir /var/lib/nfs-rs --nsm-name "$1" /export '
            '>> /tmp/server.log 2>&1', 'sh', address)

    def receive(expected, timeout=45):
        with selectors.DefaultSelector() as selector:
            selector.register(worker.stdout, selectors.EVENT_READ)
            if not selector.select(timeout):
                raise TimeoutError('client did not reach ' + expected)
            line = worker.stdout.readline().strip()
        if line != expected:
            raise AssertionError(('client worker', expected, line, worker.poll()))
        print(line, flush=True)

    try:
        if not args.server_container:
            if not args.no_build:
                run('cargo', 'build', '--features', 'server', '--example', 'server',
                    timeout=300)
            run('docker', 'run', '-d', '--name', server, '--cap-add', 'DAC_READ_SEARCH',
                '--tmpfs', '/export:rw,mode=1777', args.runner_image, 'sleep', '3600')
            created.append(server)
            run('docker', 'cp', str(repo / 'target/debug/examples/server'),
                server + ':/tmp/nfs-server-new')
        address = run('docker', 'inspect', '-f',
                      '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
                      server, capture_output=True).stdout.strip()
        if not args.server_container:
            start(address)
            run('docker', 'run', '-d', '--name', client, '--privileged',
                '--entrypoint', 'sleep', args.client_image, '3600')
            created.append(client)
            time.sleep(0.5)
            run('docker', 'exec', client, 'bash', '-ec', '''
mkdir -p /run/rpcbind /var/lib/nfs /mnt/v3 /mnt/v40 /mnt/v41 /mnt/v42
rpcbind -w
rpc.statd
mount -t nfs -o vers=3,proto=tcp,mountproto=tcp,hard,timeo=10,retrans=1,retry=0 "$1:/export" /mnt/v3
mount -t nfs -o vers=4.0,proto=tcp,port=12049,hard,timeo=20,retrans=1,retry=0 "$1:/export" /mnt/v40
mount -t nfs -o vers=4.1,proto=tcp,port=12049,hard,timeo=10,retrans=1,retry=0 "$1:/export" /mnt/v41
mount -t nfs -o vers=4.2,proto=tcp,port=12049,hard,timeo=10,retrans=1,retry=0 "$1:/export" /mnt/v42
''', 'bash', address)
        worker = subprocess.Popen(['docker', 'exec', '-i', client, 'python3', '-u',
                                   '-c', WORKER], cwd=repo, env=env, text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        receive('READY')
        run('docker', 'exec', client, 'python3', '-c', PROBE, 'held')
        run('docker', 'exec', server, 'sh', '-ec',
            'kill -KILL "$(cat /tmp/nfs-server.pid)"')
        time.sleep(0.5)
        start(address)
        restarted = time.monotonic()
        worker.stdin.write('recover\n')
        worker.stdin.flush()
        # Ordinary operations may correctly wait for the 90-second grace period.
        receive('RECOVERED', timeout=150)
        remaining = 95 - (time.monotonic() - restarted)
        if remaining > 0:
            time.sleep(remaining)
        run('docker', 'exec', client, 'python3', '-c', PROBE, 'held')
        worker.stdin.write('release\n')
        worker.stdin.flush()
        receive('RELEASED')
        worker.wait(timeout=10)
        assert worker.returncode == 0
        run('docker', 'exec', client, 'python3', '-c', PROBE, 'released')
        print('Linux NFSv3/NLM and NFSv4.0/v4.1/v4.2 recovered open FDs and locks '
              'after SIGKILL; conflicts survived the grace period.', flush=True)
    finally:
        if worker is not None and worker.poll() is None:
            worker.stdin.close()
            subprocess.run(['docker', 'exec', client, 'sh', '-c',
                            'kill -KILL "$(cat /tmp/nfs-recovery-worker.pid)"'],
                           env=env, timeout=10)
            worker.terminate()
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
        subprocess.run(['docker', 'exec', server, 'cat', '/tmp/server.log'],
                       env=env, timeout=10)
        if client in created:
            try:
                subprocess.run(['docker', 'exec', client, 'umount',
                                '/mnt/v3', '/mnt/v40', '/mnt/v41', '/mnt/v42'], env=env,
                               check=True, timeout=30)
            except (subprocess.SubprocessError, OSError) as error:
                raise RuntimeError(
                    'Unmount failed; preserving client and live server for recovery: '
                    + client + ', ' + server) from error
        for name in reversed(created):
            try:
                subprocess.run(['docker', 'rm', '-f', name], env=env,
                               check=True, timeout=30)
            except (subprocess.SubprocessError, OSError) as error:
                raise RuntimeError(
                    'Container cleanup failed; preserving the remaining server: '
                    + server) from error


if __name__ == '__main__':
    main()
