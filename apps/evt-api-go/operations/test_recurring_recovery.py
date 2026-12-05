import importlib.util,pathlib,tempfile,unittest,datetime,json,os
spec=importlib.util.spec_from_file_location('recovery',pathlib.Path(__file__).with_name('recurring-recovery.py'));r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
class RecoveryTests(unittest.TestCase):
 def test_retention(self):
  items=[(pathlib.Path(str(i)),{'ended_at':(r.now()-datetime.timedelta(days=40-i)).isoformat()}) for i in range(40)]
  keep=r.retained(items)
  self.assertTrue({'36','37','38','39'}<=keep);self.assertLessEqual(len(keep),15)
 def test_integrity_staleness_and_future(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);(root/'backups').mkdir(mode=0o700);p=root/'backups/20261205T000000Z-abcdef01';p.mkdir(mode=0o700)
   artifacts={}
   for n in ['cluster.tar.gz.cms','service-config.tar.gz.cms']:
    (p/n).write_bytes(b'ciphertext');artifacts[n]={'bytes':10,'sha256':r.digest(p/n)}
   receipt={'id':p.name,'status':'CREATED_NOT_YET_RESTORE_VERIFIED','artifacts':artifacts}
   for age,healthy in [(899,True),(901,False),(-60,False)]:
    receipt['ended_at']=(r.now()-datetime.timedelta(seconds=age)).isoformat();r.atomic(p/'receipt.json',receipt);self.assertEqual(r.health(root)['healthy'],healthy)
   receipt['ended_at']=r.now().isoformat();r.atomic(p/'receipt.json',receipt);(p/'cluster.tar.gz.cms').write_bytes(b'corruption');self.assertFalse(r.health(root)['healthy'])
 def test_symlink_and_public_permissions(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'bad';p.write_text('public');p.chmod(0o644)
   with self.assertRaises(RuntimeError):r.private(p,'file')
   p.chmod(0o600);s=p.with_name('link');s.symlink_to(p)
   with self.assertRaises(RuntimeError):r.private(s,'file')
if __name__=='__main__':os.umask(0o077);unittest.main()
