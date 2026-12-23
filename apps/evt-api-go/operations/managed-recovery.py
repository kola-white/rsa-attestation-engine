#!/usr/bin/env python3
"""Existing managed logical backup, using native helper programs only.

No credential export, helper replacement, shell escape or plaintext dump file.
This remains Mac-dependent and does not establish coordinated cluster PITR.
"""
import datetime
import errno
import fcntl
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import signal
import stat
import socket
import subprocess
import sys
import time

ROOT = pathlib.Path.home() / 'Cvera-Recovery/ir06'
RECIPIENT = pathlib.Path.home() / 'Cvera-Recovery/ir02/keys/recovery-recipient.pem'
OPENSSL = '/opt/homebrew/bin/openssl'


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda: f.read(1048576), b''):
            h.update(b)
    return h.hexdigest()


def atomic(path, value):
    temp = path.with_name(path.name + '.' + secrets.token_hex(4) + '.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(value, f, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)
    fd = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private(path, directory=False):
    st = path.lstat()
    if (stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid() or
            st.st_mode & 0o077 or
            not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))):
        raise RuntimeError('PRIVATE_PATH_REQUIRED')


def reconcile_tunnel(access, root):
    """Retire only a dead recorded tunnel with a demonstrably unbound port."""
    state = access.ROOT / 'tunnel.json'
    if not state.exists():
        return
    private(state)
    value = json.loads(state.read_text())
    if (value.get('private_host') != access.CONFIG['private_host'] or
            value.get('remote_port') != access.CONFIG['remote_port'] or
            type(value.get('pid')) is not int or value['pid'] <= 1 or
            type(value.get('local_port')) is not int or not 0 < value['local_port'] < 65536):
        raise RuntimeError('TUNNEL_CONTEXT_MISMATCH')
    try:
        os.kill(value['pid'], 0)
        return  # Existing live/uncertain process is never killed or replaced.
    except ProcessLookupError:
        pass
    try:
        with socket.create_connection(('127.0.0.1', value['local_port']), timeout=1):
            raise RuntimeError('TUNNEL_PORT_STILL_BOUND')
    except OSError as e:
        if e.errno != errno.ECONNREFUSED:
            raise RuntimeError('TUNNEL_PORT_UNCERTAIN') from None
    state.rename(root / ('expired-tunnel-' + now().strftime('%Y%m%dT%H%M%SZ') + '-' + secrets.token_hex(4) + '.json'))


def prune(root):
    # Preserve the established last four / seven daily / four weekly retention.
    # Incomplete attempts and unexpected directory entries are never deleted.
    items = []
    for p in (root / 'managed-backups').iterdir():
        if p.is_dir() and not p.is_symlink() and (p / 'receipt.json').is_file():
            private(p, True)
            private(p / 'receipt.json')
            r = json.loads((p / 'receipt.json').read_text())
            if r.get('status') == 'COMPLETE' and r.get('id') == p.name:
                items.append((p, r))
    items.sort(key=lambda item: item[1]['ended_at'])
    keep = {p.name for p, _ in items[-4:]}
    for field, count in [('day', 7), ('week', 4)]:
        groups = {}
        for p, r in items:
            d = datetime.datetime.fromisoformat(r['ended_at'])
            groups[d.date().isoformat() if field == 'day' else d.strftime('%G-%V')] = p.name
        keep.update(v for _, v in sorted(groups.items())[-count:])
    allowed = {'evt.dump.cms', 'evt_kratos.dump.cms', 'service-config.tar.gz.cms',
               'role-metadata.json.cms', 'backup.private.err', 'receipt.json'}
    for p, _ in items:
        if p.name in keep:
            continue
        entries = list(p.iterdir())
        if any(x.name not in allowed or x.is_symlink() or not x.is_file() for x in entries):
            raise RuntimeError('RETENTION_REVIEW_REQUIRED')
        for x in entries:
            x.unlink()
        p.rmdir()


def encryption(recipient):
    return [OPENSSL, 'cms', '-encrypt', '-binary', '-aes-256-gcm', '-stream',
            '-outform', 'DER', '-recip', str(recipient), '-keyopt',
            'rsa_padding_mode:oaep', '-keyopt', 'rsa_oaep_md:sha256']


def stop(proc):
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)


def stop_helper(proc):
    # Give the credential helper a chance to remove its private passfile: stop
    # only its native dump child first, rather than terminating the helper and
    # bypassing its cleanup defer. No arbitrary process or command is invoked.
    if proc is not None and proc.poll() is None:
        try:
            listing = subprocess.run(['/bin/ps', '-axo', 'pid=,ppid=,comm='], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            listing = None
        if listing is not None and listing.returncode == 0:
            for line in listing.stdout.splitlines():
                fields = line.strip().split(None, 2)
                if len(fields) == 3 and fields[1] == str(proc.pid) and pathlib.Path(fields[2]).name == 'pg_dump':
                    pid = int(fields[0])
                    try:
                        if os.getpgid(pid) == proc.pid:
                            os.kill(pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            # Failure still records review-required, never passfile-cleanup
            # success. Existing private helper operation files require review.
            stop(proc)


def finish_stream(partial, final, producer_status, cipher_status):
    # A nonempty CMS header alone is not evidence of a complete native dump.
    if producer_status != 0 or cipher_status != 0 or partial.stat().st_size < 128:
        raise RuntimeError('STREAM_INCOMPLETE')
    with partial.open('rb') as f:
        os.fsync(f.fileno())
    partial.rename(final)
    return {'bytes': final.stat().st_size, 'sha256': sha(final)}


def dump_stream(access, folder, database, role, recipient, deadline):
    """pg_dump's supported --file writes to a private FIFO, never the disk.

    Keep one FIFO writer open until the helper returns, so encryption cannot
    mistake a not-yet-started producer for EOF. Both process exit statuses and
    the helper's structured completion acknowledgement are mandatory.
    """
    name = database + '.dump.cms'
    partial, final = folder / (name + '.partial'), folder / name
    fifo = folder / (database + '.pipe')
    os.mkfifo(fifo, 0o600)
    hold = read_fd = None
    helper = cipher = None
    ident = 'managed-native-' + secrets.token_hex(16)
    result = access.ROOT / 'results' / (ident + '.out')
    error = access.ROOT / 'results' / (ident + '.private.err')
    started = now()
    try:
        hold = os.open(fifo, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW)
        read_fd = os.open(fifo, os.O_RDONLY | os.O_NOFOLLOW)
        with partial.open('xb') as out, (folder / 'backup.private.err').open('ab') as log:
            cipher = subprocess.Popen(encryption(recipient), stdin=read_fd,
                                      stdout=out, stderr=log, start_new_session=True)
            os.close(read_fd)
            read_fd = None
            request = {'account': 'cvera_migration_admin', 'host': access.CONFIG['private_host'],
                       'port': access.ensure_tunnel(), 'database': database, 'program': 'pg_dump',
                       'arguments': ['-w', '-Fc', '--lock-wait-timeout=30s', '--role=' + role,
                                     '--file=' + str(fifo)],
                       'output': str(result), 'errors': str(error)}
            helper = subprocess.Popen([str(access.HELPER), 'run'], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=log, start_new_session=True)
            response, _ = helper.communicate(json.dumps(request).encode(), timeout=max(1, deadline-time.monotonic()))
            os.close(hold)
            hold = None
            cipher_status = cipher.wait(timeout=max(1, deadline-time.monotonic()))
            try:
                receipt = json.loads(response)
            except ValueError:
                receipt = {}
            producer_status = helper.returncode
            if receipt.get('exitCode') != 0 or receipt.get('passfileRemoved') is not True:
                producer_status = 1
            out.flush()
            os.fsync(out.fileno())
        # Private producer diagnostics stay private; only fixed failure category
        # reaches stdout. They are retained with the incomplete attempt.
        if error.exists():
            with (folder / 'backup.private.err').open('ab') as log:
                log.write(error.read_bytes())
        value = finish_stream(partial, final, producer_status, cipher_status)
        value.update({'database': database, 'started_at': started.isoformat(), 'ended_at': now().isoformat()})
        return name, value
    finally:
        stop_helper(helper)
        stop(cipher)
        if helper is not None:
            for stream in (helper.stdin, helper.stdout):
                if stream is not None:
                    stream.close()
        for fd in (read_fd, hold):
            if fd is not None:
                os.close(fd)
        fifo.unlink(missing_ok=True)


def pipe_stream(folder, name, command, recipient, deadline):
    partial, final = folder / (name + '.partial'), folder / name
    producer = cipher = None
    started = now()
    try:
        with partial.open('xb') as out, (folder / 'backup.private.err').open('ab') as log:
            producer = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=log, start_new_session=True)
            cipher = subprocess.Popen(encryption(recipient), stdin=producer.stdout,
                                      stdout=out, stderr=log, start_new_session=True)
            producer.stdout.close()
            a = producer.wait(timeout=max(1, deadline-time.monotonic()))
            b = cipher.wait(timeout=max(1, deadline-time.monotonic()))
            out.flush()
            os.fsync(out.fileno())
        value = finish_stream(partial, final, a, b)
        value.update({'database': None, 'started_at': started.isoformat(), 'ended_at': now().isoformat()})
        return name, value
    finally:
        stop(producer)
        stop(cipher)
        if producer is not None and producer.stdout is not None:
            producer.stdout.close()


def complete(folder, parts, begin, mode):
    expected = {'evt.dump.cms', 'evt_kratos.dump.cms', 'service-config.tar.gz.cms', 'role-metadata.json.cms'}
    if set(parts) != expected or any(folder.glob('*.partial')) or any(folder.glob('*.pipe')):
        raise RuntimeError('ARTIFACT_SET_INCOMPLETE')
    for name, value in parts.items():
        p = folder / name
        private(p)
        if p.stat().st_size != value['bytes'] or sha(p) != value['sha256']:
            raise RuntimeError('ARTIFACT_INTEGRITY_FAILED')
    return {'id': folder.name, 'status': 'COMPLETE', 'classification': mode,
            'started_at': begin.isoformat(), 'ended_at': now().isoformat(),
            'duration_seconds': (now()-begin).total_seconds(), 'artifacts': parts,
            'snapshot_semantics': 'Each database has its own transactional pg_dump snapshot. '
            'Not cross-database atomic; provider cluster PITR is the coordinated primary mechanism.',
            'private_issuer_key_included': False, 'Mac_availability_required': True,
            'credential_recovery': 'Existing Keychain helper; no credential export or shell escape.'}


def backup(access, root=ROOT, recipient=RECIPIENT, mode='production'):
    if mode != 'production':
        raise RuntimeError('PRODUCTION_SOURCE_ONLY')
    private(root, True)
    private(root / 'managed-backups', True)
    private(recipient)
    # Existing review markers are never removed or automatically cleared.
    if os.path.lexists(root / 'BACKUP_REVIEW_REQUIRED'):
        raise RuntimeError('BACKUP_REVIEW_REQUIRED')
    if shutil.disk_usage(root).free <= 1024**3:
        raise RuntimeError('LOCAL_BACKUP_RESERVE_FAILED')
    deadline = time.monotonic() + 240
    q = "SELECT jsonb_build_object('database',datname,'comment',shobj_description(oid,'pg_database')) FROM pg_database WHERE datname IN ('evt','evt_kratos') ORDER BY datname;"
    dbs = [json.loads(s) for s in access.query(q, 'defaultdb', 'cvera_migration_admin', readonly=True, label='managed-native-source').splitlines()]
    if len(dbs) != 2 or any('IR06 AUTHORITATIVE PRODUCTION' not in (d.get('comment') or '') for d in dbs):
        raise RuntimeError('SOURCE_CLASSIFICATION_FAILED')
    begin = now()
    folder = root / 'managed-backups' / (begin.strftime('%Y%m%dT%H%M%SZ') + '-' + secrets.token_hex(4))
    folder.mkdir(mode=0o700)
    parts = {}
    try:
        for database, role in [('evt', 'cvera_data_owner'), ('evt_kratos', 'evt-app')]:
            name, value = dump_stream(access, folder, database, role, recipient, deadline)
            parts[name] = value
        files = ['opt/cvera/rsa-attestation-engine/apps/evt-api-go/.env',
                 'opt/cvera/rsa-attestation-engine/apps/evt-api-go/docker-compose.yml',
                 'opt/cvera/rsa-attestation-engine/infra/kratos/kratos.yml',
                 'opt/cvera/rsa-attestation-engine/infra/kratos/identity.schema.json',
                 'opt/cvera/infrastructure/postgresql/managed.compose.yml',
                 'opt/cvera/infrastructure/postgresql/ca-certificate.crt']
        name, value = pipe_stream(folder, 'service-config.tar.gz.cms',
                                 access.SSH + ['root@137.184.224.228', 'tar -czf - -C / ' + ' '.join(files)], recipient, deadline)
        parts[name] = value
        q = "SELECT jsonb_build_object('roles',(SELECT jsonb_agg(jsonb_build_object('name',rolname,'login',rolcanlogin,'superuser',rolsuper,'bypassrls',rolbypassrls,'createdb',rolcreatedb,'createrole',rolcreaterole,'inherit',rolinherit,'limit',rolconnlimit)) FROM pg_roles),'memberships',(SELECT jsonb_agg(jsonb_build_object('role',pg_get_userbyid(roleid),'member',pg_get_userbyid(member),'admin',admin_option,'inherit',inherit_option,'set',set_option)) FROM pg_auth_members),'databases',(SELECT jsonb_agg(jsonb_build_object('name',datname,'owner',pg_get_userbyid(datdba),'acl',datacl)) FROM pg_database WHERE datname IN ('evt','evt_kratos')));"
        metadata = access.query(q, 'defaultdb', 'cvera_migration_admin', readonly=True, label='managed-native-roles')
        json.loads(metadata)
        p = folder / 'role-metadata.json.cms'
        with p.open('xb') as out, (folder / 'backup.private.err').open('ab') as log:
            result = subprocess.run(encryption(recipient), input=metadata.encode(), stdout=out, stderr=log, timeout=max(1, deadline-time.monotonic()))
            out.flush()
            os.fsync(out.fileno())
        if result.returncode or p.stat().st_size < 128:
            raise RuntimeError('METADATA_ENCRYPTION_FAILED')
        parts[p.name] = {'bytes': p.stat().st_size, 'sha256': sha(p)}
        receipt = complete(folder, parts, begin, mode)
        atomic(folder / 'receipt.json', receipt)
        atomic(root / 'managed-latest.json', receipt)
        prune(root)
        return {'backup_complete': True, 'id': folder.name, 'classification': mode,
                'duration_seconds': receipt['duration_seconds']}
    except BaseException:
        # Every failed attempt remains explicit and blocks further scheduled
        # attempts pending the established operator reconciliation procedure.
        atomic(folder / 'incomplete.json', {'id': folder.name, 'status': 'INCOMPLETE',
                                            'completed_artifacts': parts, 'observed_at': now().isoformat()})
        marker = root / 'BACKUP_REVIEW_REQUIRED'
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write('Incomplete encrypted backup; no successful receipt. Review private diagnostics before retry.\n')
            f.flush()
            os.fsync(f.fileno())
        raise


def main():
    if len(sys.argv) != 2 or sys.argv[1] != 'production':
        raise RuntimeError('PRODUCTION_MODE_REQUIRED')
    os.umask(0o077)
    sys.path.insert(0, str(pathlib.Path.home() / '.config/cvera/infrastructure/postgresql/production/bin'))
    import ir03_access as access
    # Same two locks as the installed supervisor and child, in the same order.
    with (ROOT / 'managed-driver.lock').open('a') as driver, (ROOT / 'managed-backup.lock').open('a') as child:
        fcntl.flock(driver, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(child, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(ROOT / 'BACKUP_REVIEW_REQUIRED'):
            raise RuntimeError('BACKUP_REVIEW_REQUIRED')
        reconcile_tunnel(access, ROOT)
        print(json.dumps(backup(access)))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print(json.dumps({'backup_complete': False, 'category': 'BACKUP_UNCONFIRMED'}))
        sys.exit(1)
