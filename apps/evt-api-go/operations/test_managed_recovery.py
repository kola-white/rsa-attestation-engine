"""Synthetic encrypted-stream integration; never imports production access."""
import importlib.util
import json
import os
import pathlib
import subprocess
import tempfile
import time
import types
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('managed', pathlib.Path(__file__).with_name('managed-recovery.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ManagedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.root.chmod(0o700)
        self.folder = self.root / 'attempt'
        self.folder.mkdir(mode=0o700)
        (self.root / 'results').mkdir(mode=0o700)
        self.key, self.cert = self.root / 'key.pem', self.root / 'cert.pem'
        subprocess.run([m.OPENSSL, 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-x509',
                        '-days', '1', '-subj', '/CN=SYNTHETIC-RECOVERY-TEST', '-keyout', str(self.key),
                        '-out', str(self.cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.cert.chmod(0o600)
        self.helper = self.root / 'helper'
        self.access = types.SimpleNamespace(ROOT=self.root, CONFIG={'private_host': 'private.synthetic.invalid'},
                                            HELPER=self.helper, ensure_tunnel=lambda: 5432)

    def helper_source(self, success=True, malformed=False):
        self.helper.write_text('''#!/usr/bin/env python3
import json,pathlib,sys
r=json.load(sys.stdin)
assert sys.argv[1:]==['run'] and r['program']=='pg_dump'
assert r['account']=='cvera_migration_admin'
assert r['arguments'][:3]==['-w','-Fc','--lock-wait-timeout=30s']
assert r['arguments'][3]=='--role=cvera_data_owner'
p=pathlib.Path(r['arguments'][4].removeprefix('--file='))
with p.open('wb') as f:f.write(b'PGDMP-SYNTHETIC-ONLY'*4096)
pathlib.Path(r['errors']).write_text('synthetic diagnostic')
pathlib.Path(r['output']).write_text('')
''' + ("print('not a completion receipt')\n" if malformed else
       'print(json.dumps({"exitCode": %s, "passfileRemoved": True}))\n' % (0 if success else 1)) +
       ('sys.exit(0)\n' if success else 'sys.exit(1)\n'))
        self.helper.chmod(0o700)

    def test_fifo_encrypts_exact_synthetic_bytes_and_requires_ack(self):
        self.helper_source()
        name, value = m.dump_stream(self.access, self.folder, 'evt', 'cvera_data_owner', self.cert, time.monotonic()+10)
        self.assertEqual(value['sha256'], m.sha(self.folder/name))
        clear = subprocess.run([m.OPENSSL, 'cms', '-decrypt', '-binary', '-inform', 'DER', '-in',
                                str(self.folder/name), '-recip', str(self.cert), '-inkey', str(self.key)],
                               check=True, capture_output=True).stdout
        self.assertEqual(clear, b'PGDMP-SYNTHETIC-ONLY'*4096)
        self.assertFalse(list(self.folder.glob('*.pipe')))
        self.assertFalse((self.folder/'receipt.json').exists())

    def test_nonzero_partial_producer_never_becomes_complete(self):
        self.helper_source(success=False)
        with self.assertRaisesRegex(RuntimeError, 'STREAM_INCOMPLETE'):
            m.dump_stream(self.access, self.folder, 'evt', 'cvera_data_owner', self.cert, time.monotonic()+10)
        self.assertTrue((self.folder/'evt.dump.cms.partial').exists())
        self.assertFalse((self.folder/'evt.dump.cms').exists())
        self.assertFalse(list(self.folder.glob('*.pipe')))

    def test_missing_helper_completion_never_passes(self):
        self.helper_source(malformed=True)
        with self.assertRaisesRegex(RuntimeError, 'STREAM_INCOMPLETE'):
            m.dump_stream(self.access, self.folder, 'evt', 'cvera_data_owner', self.cert, time.monotonic()+10)

    def test_encryption_failure_and_missing_artifact_reject(self):
        with self.assertRaisesRegex(RuntimeError, 'STREAM_INCOMPLETE'):
            m.pipe_stream(self.folder, 'test.cms', ['/usr/bin/printf', 'synthetic'], self.root/'missing.pem', time.monotonic()+10)
        self.assertFalse((self.folder/'test.cms').exists())
        with self.assertRaisesRegex(RuntimeError, 'ARTIFACT_SET_INCOMPLETE'):
            m.complete(self.folder, {}, m.now(), 'production')

    def test_existing_review_marker_blocks_before_access(self):
        (self.root/'managed-backups').mkdir(mode=0o700)
        marker = self.root/'BACKUP_REVIEW_REQUIRED'
        marker.write_text('preserve existing review')
        with self.assertRaisesRegex(RuntimeError, 'BACKUP_REVIEW_REQUIRED'):
            m.backup(None, self.root, self.cert)
        self.assertEqual(marker.read_text(), 'preserve existing review')

    def test_failed_attempt_preserves_latest_and_sets_marker(self):
        (self.root/'managed-backups').mkdir(mode=0o700)
        latest = self.root/'managed-latest.json'
        latest.write_text('{"previous":"unchanged"}')
        self.access.query = lambda *a, **k: '\n'.join(json.dumps({'database': d, 'comment': 'IR06 AUTHORITATIVE PRODUCTION'}) for d in ('evt','evt_kratos'))
        original = m.dump_stream
        def fail(*a, **k):raise RuntimeError('synthetic native failure')
        m.dump_stream = fail
        try:
            with self.assertRaises(RuntimeError):m.backup(self.access, self.root, self.cert)
        finally:m.dump_stream=original
        self.assertEqual(latest.read_text(), '{"previous":"unchanged"}')
        self.assertTrue((self.root/'BACKUP_REVIEW_REQUIRED').exists())
        self.assertEqual(len(list((self.root/'managed-backups').glob('*/incomplete.json'))), 1)

    def test_complete_requires_every_matching_artifact(self):
        parts = {}
        for name in ('evt.dump.cms', 'evt_kratos.dump.cms', 'service-config.tar.gz.cms', 'role-metadata.json.cms'):
            p=self.folder/name
            p.write_bytes(b'synthetic ciphertext')
            p.chmod(0o600)
            parts[name]={'bytes':p.stat().st_size,'sha256':m.sha(p)}
        self.assertEqual(m.complete(self.folder,parts,m.now(),'production')['status'], 'COMPLETE')
        (self.folder/'evt.dump.cms').write_bytes(b'tampered ciphertext')
        with self.assertRaisesRegex(RuntimeError,'ARTIFACT_INTEGRITY_FAILED'):
            m.complete(self.folder,parts,m.now(),'production')

    def test_timeout_does_not_complete_and_removes_fifo(self):
        self.helper.write_text('#!/usr/bin/env python3\nimport time\ntime.sleep(10)\n')
        self.helper.chmod(0o700)
        with self.assertRaises(subprocess.TimeoutExpired):
            m.dump_stream(self.access,self.folder,'evt','cvera_data_owner',self.cert,time.monotonic()+0.1)
        self.assertFalse((self.folder/'evt.dump.cms').exists())
        self.assertFalse(list(self.folder.glob('*.pipe')))

    def test_tunnel_retirement_requires_dead_pid_and_refused_port(self):
        self.access.CONFIG['remote_port']=25060
        state=self.root/'tunnel.json'
        value={'pid':123456,'local_port':54321,'remote_port':25060,'private_host':'private.synthetic.invalid'}
        state.write_text(json.dumps(value));state.chmod(0o600)
        with mock.patch.object(m.os,'kill',side_effect=ProcessLookupError), mock.patch.object(m.socket,'create_connection',side_effect=ConnectionRefusedError(61,'synthetic refusal')):
            # Platform errno value is used, not a fixed macOS/Linux number.
            with mock.patch.object(m.errno,'ECONNREFUSED',61):m.reconcile_tunnel(self.access,self.root)
        self.assertFalse(state.exists())
        self.assertEqual(len(list(self.root.glob('expired-tunnel-*.json'))),1)

    def test_live_or_uncertain_tunnel_is_never_replaced(self):
        self.access.CONFIG['remote_port']=25060
        state=self.root/'tunnel.json'
        value={'pid':123456,'local_port':54321,'remote_port':25060,'private_host':'private.synthetic.invalid'}
        state.write_text(json.dumps(value));state.chmod(0o600)
        with mock.patch.object(m.os,'kill',return_value=None):m.reconcile_tunnel(self.access,self.root)
        self.assertTrue(state.exists())
        with mock.patch.object(m.os,'kill',side_effect=ProcessLookupError), mock.patch.object(m.socket,'create_connection',side_effect=TimeoutError):
            with self.assertRaisesRegex(RuntimeError,'TUNNEL_PORT_UNCERTAIN'):m.reconcile_tunnel(self.access,self.root)
        self.assertTrue(state.exists())


if __name__ == '__main__':
    if not pathlib.Path(m.OPENSSL).is_file():
        # CI uses its installed OpenSSL; production retains its pinned absolute path.
        import shutil
        m.OPENSSL = shutil.which('openssl')
    unittest.main()
