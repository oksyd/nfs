"""Run inside the disposable client created by check.py, after all mounts exist."""
import fcntl
import os
import pathlib
import subprocess
import sys
import time

roots = [pathlib.Path('/mnt/v3'), pathlib.Path('/mnt/v40'), pathlib.Path('/mnt/v41'), pathlib.Path('/mnt/v42')]
payload = bytes(range(251)) * 13000
(roots[0] / 'large').write_bytes(payload)
for root in roots:
    assert (root / 'large').read_bytes() == payload
os.mkdir(roots[-1] / 'sub')
os.rename(roots[0] / 'large', roots[0] / 'sub/renamed')
os.link(roots[1] / 'sub/renamed', roots[1] / 'sub/hard')
os.symlink('renamed', roots[-1] / 'sub/sym')
assert (roots[0] / 'sub/sym').read_bytes() == payload
with open(roots[-1] / 'held', 'w+b') as file:
    file.write(b'held-fd')
    file.flush()
    os.fchmod(file.fileno(), 0)
    os.unlink(roots[-1] / 'held')
    file.seek(0)
    assert file.read() == b'held-fd'
    file.write(b'after-unlink')
    file.flush()

# Each version must see locks held through either other protocol version.
probe = '''import sys, fcntl
with open(sys.argv[1], 'r+b') as file:
    try:
        fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB, 32, 8)
    except BlockingIOError:
        sys.exit(0)
    else:
        sys.exit(3)
'''
for writer in range(len(roots)):
    with open(roots[writer] / 'sub/renamed', 'r+b') as file:
        fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB, 32, 8)
        for reader in range(len(roots)):
            subprocess.run([sys.executable, '-c', probe,
                            str(roots[reader] / 'sub/renamed')], check=True, timeout=15)
        fcntl.lockf(file, fcntl.LOCK_UN, 32, 8)
    print('cross-protocol lock conflicts passed for writer', writer, flush=True)

# Different protocol superblocks ensure this wait reaches the server: Linux
# cannot satisfy it solely from its local POSIX lock table. In particular the
# v3 waiter needs the server's NLM GRANTED callback to complete F_SETLKW.
blocking_probe = '''import sys, fcntl
with open(sys.argv[1], 'r+b') as file:
    print('WAITING', flush=True)
    fcntl.lockf(file, fcntl.LOCK_EX, 32, 8)
    print('ACQUIRED', flush=True)
'''
for holder, waiter in [(1, 0), (0, 1)]:
    with open(roots[holder] / 'sub/renamed', 'r+b') as file:
        fcntl.lockf(file, fcntl.LOCK_EX | fcntl.LOCK_NB, 32, 8)
        child = subprocess.Popen([sys.executable, '-c', blocking_probe,
                                  str(roots[waiter] / 'sub/renamed')],
                                 stdout=subprocess.PIPE, text=True)
        try:
            assert child.stdout.readline().strip() == 'WAITING'
            time.sleep(0.5)
            assert child.poll() is None, 'blocking lock returned before unlock'
            fcntl.lockf(file, fcntl.LOCK_UN, 32, 8)
            output, _ = child.communicate(timeout=15)
            assert child.returncode == 0 and output.strip() == 'ACQUIRED', output
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
    print('blocking lock granted across protocols', holder, '->', waiter, flush=True)

with open(roots[-1] / 'sparse', 'w+b') as file:
    file.truncate(131072)
    file.seek(65536)
    file.write(b'extent')
    file.flush()
    assert os.lseek(file.fileno(), 0, os.SEEK_DATA) == 65536
    assert os.lseek(file.fileno(), 0, os.SEEK_HOLE) == 0
with open(roots[-1] / 'sub/renamed', 'rb') as source, open(roots[-1] / 'copy', 'wb') as target:
    copied = 0
    while copied < len(payload):
        count = os.copy_file_range(source.fileno(), target.fileno(), len(payload) - copied)
        assert count > 0
        copied += count
assert (roots[0] / 'copy').read_bytes() == payload
for name in ['sub/sym', 'sub/hard', 'sub/renamed', 'sparse', 'copy']:
    os.unlink(roots[-1] / name)
os.rmdir(roots[0] / 'sub')
print('Linux NFSv3/v4.0/v4.1/v4.2 mount, I/O, locks, sparse, COPY and unlinked FD passed', flush=True)
