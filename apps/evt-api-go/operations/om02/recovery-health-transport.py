#!/usr/bin/env python3
"""Forward existing operational health only through the approved SSH channel.

No database credential lookup, backup creation, public route or new trust root.
The publisher independently applies the existing native recovery validator.
"""
import datetime
import hashlib
import json
import math
import os
import pathlib
import secrets
import re
import subprocess
import sys

HOST = 'root@137.184.224.228'
BASE = pathlib.Path('/opt/cvera/operations/mcp03-continuity-20261223')
INSTALLED = BASE / 'recovery-health-transport.py'
PROOF = BASE / 'recovery' / 'managed-health.json'
FIELDS = {'healthy', 'observed_at', 'age_seconds', 'ciphertext_integrity', 'id',
          'classification', 'cross_database_atomic', 'Mac_availability_required'}


def unavailable():
    # A fresh unavailable observation cannot become healthy in the native
    # consumer: mandatory production artifact/integrity fields are absent.
    return {'healthy': False, 'observed_at': datetime.datetime.now(datetime.timezone.utc).isoformat()}


def metadata(h):
    if not isinstance(h, dict) or not set(h) <= FIELDS or type(h.get('healthy')) is not bool:
        raise ValueError('operational metadata only')
    stamp = h.get('observed_at')
    if not isinstance(stamp, str) or len(stamp) > 64 or datetime.datetime.fromisoformat(stamp.replace('Z', '+00:00')).tzinfo is None:
        raise ValueError('source timestamp required')
    if 'id' in h and (not isinstance(h['id'],str) or not re.fullmatch(r'\d{8}T\d{6}Z-[0-9a-f]{8}',h['id'])):
        raise ValueError('backup identifier required')
    if 'classification' in h and h['classification'] not in ('production','rehearsal'):
        raise ValueError('source classification required')
    if 'age_seconds' in h and (type(h['age_seconds']) not in (int,float) or not math.isfinite(h['age_seconds']) or h['age_seconds'] < 0):
        raise ValueError('source age required')
    for name in ('ciphertext_integrity','cross_database_atomic','Mac_availability_required'):
        if name in h and type(h[name]) is not bool:
            raise ValueError('source boolean required')
    if h['healthy'] and not {'id','classification','age_seconds','ciphertext_integrity'} <= set(h):
        raise ValueError('complete source observation required')
    return h


def packet(path):
    try:
        st = path.lstat()
        if not path.is_file() or path.is_symlink() or st.st_uid != os.getuid() or st.st_mode & 0o077 or st.st_size > 4096:
            raise ValueError('invalid private source')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            if not os.path.samestat(os.fstat(f.fileno()),st):
                raise ValueError('source replaced')
            raw = f.read(4097)
        h = metadata(json.loads(raw))
        if os.path.lexists(path.parent / 'BACKUP_REVIEW_REQUIRED'):
            h['healthy'] = False
        # Never advance the native source observation or backup timestamp.
        return h
    except (OSError, ValueError):
        return unavailable()


def receive(raw, proof=PROOF):
    if os.geteuid() != 0 or len(raw) > 4096:
        raise ValueError('restricted receiver')
    metadata(json.loads(raw))
    # Deployment, not the receiver, establishes the exact private directory.
    parent = proof.parent
    st = parent.lstat()
    if not parent.is_dir() or parent.is_symlink() or st.st_mode & 0o077 or st.st_uid != 65532:
        raise ValueError('private receiver directory required')
    temp = parent / ('health-' + secrets.token_hex(12) + '.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchown(fd, 65532, 65532)
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, proof)
        directory = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temp.unlink(missing_ok=True)
    return {'forwarded': True, 'sha256': hashlib.sha256(raw).hexdigest()}


def send():
    path = pathlib.Path.home() / 'Cvera-Recovery/ir06/managed-health.json'
    raw = json.dumps(packet(path), sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    if len(raw) > 4096:
        raise ValueError('bounded metadata required')
    sys.path.insert(0, str(pathlib.Path.home() / '.config/cvera/infrastructure/postgresql/production/bin'))
    import ir03_access as access
    result = subprocess.run(access.SSH + [HOST, '/usr/bin/python3 ' + str(INSTALLED) + ' --receive'],
                            input=raw, capture_output=True, timeout=20)
    if result.returncode:
        raise ValueError('forwarding unconfirmed')
    ack = json.loads(result.stdout)
    if ack != {'forwarded': True, 'sha256': hashlib.sha256(raw).hexdigest()}:
        raise ValueError('forwarding acknowledgement mismatched')
    return {'forwarded': True}


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if sys.argv[1:] == ['--send']:
            result = send()
        elif sys.argv[1:] == ['--receive']:
            result = receive(sys.stdin.buffer.read(4097))
        else:
            raise ValueError('exact invocation required')
        print(json.dumps(result))
    except Exception:
        print('RECOVERY_HEALTH_FORWARDING_UNCONFIRMED', file=sys.stderr)
        sys.exit(1)
