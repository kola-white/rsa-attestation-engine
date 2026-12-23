import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('transport',Path(__file__).with_name('recovery-health-transport.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


class TransportTests(unittest.TestCase):
    def test_native_time_and_negative_review_status_are_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'managed-health.json'
            source={'healthy':True,'observed_at':'2026-12-23T02:00:00Z','age_seconds':123,'ciphertext_integrity':True,'id':'20261223T020000Z-00000000','classification':'production'}
            p.write_text(json.dumps(source));p.chmod(0o600)
            self.assertEqual(m.packet(p),source)
            os.symlink(str(Path(d)/'missing'),Path(d)/'BACKUP_REVIEW_REQUIRED')
            actual=m.packet(p)
            self.assertFalse(actual['healthy'])
            self.assertEqual(actual['observed_at'],source['observed_at'])
            self.assertEqual(actual['age_seconds'],123)

    def test_missing_unprotected_and_private_payload_fail_negative(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'health.json'
            self.assertFalse(m.packet(p)['healthy'])
            for raw in ['{}','{"healthy":true,"customer":"not allowed"}','{"healthy":"true"}','{"healthy":false,"observed_at":"2026-12-23T02:00:00Z","id":"private@example.invalid"}']:
                p.write_text(raw);p.chmod(0o600)
                self.assertFalse(m.packet(p)['healthy'])
            p.write_text('{"healthy":true}');p.chmod(0o644)
            self.assertFalse(m.packet(p)['healthy'])


if __name__=='__main__':unittest.main()
