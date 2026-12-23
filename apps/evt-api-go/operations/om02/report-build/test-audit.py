"""Security gate regressions: named fixed-input disposition is never general."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class AuditTests(unittest.TestCase):
    def check(self, advisory='GHSA-42h4-gpjh-8xhf', severity='high', critical=0):
        data={'metadata':{'vulnerabilities':{'high':1,'critical':critical}},'vulnerabilities':{
            'domutils':{'via':[{'url':'https://github.com/advisories/'+advisory,'severity':severity}]}}}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'audit.json';p.write_text(json.dumps(data))
            return subprocess.run([sys.executable,str(Path(__file__).with_name('check-audit.py')),str(p)],capture_output=True).returncode

    def test_exact_reviewed_input_complexity_advisory(self):self.assertEqual(self.check(),0)
    def test_unknown_advisory_still_fails(self):self.assertNotEqual(self.check('GHSA-unknown-unknown'),0)
    def test_existing_moderate_cannot_be_promoted_to_high(self):self.assertNotEqual(self.check('GHSA-4x64-245j-54h4'),0)
    def test_critical_always_fails(self):self.assertNotEqual(self.check(critical=1),0)


if __name__=='__main__':unittest.main()
