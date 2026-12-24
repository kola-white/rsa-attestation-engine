import datetime,hashlib,importlib.util,json,pathlib,tempfile,types,unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('validated_api_image',pathlib.Path(__file__).with_name('validated-api-image.py'))
image=importlib.util.module_from_spec(spec);spec.loader.exec_module(image)

class ValidatedDelivery(unittest.TestCase):
 def fixture(self,folder):
  p=folder/'api-image.tar.gz';p.write_bytes(b'SYNTHETIC_NOT_A_REAL_IMAGE');p.chmod(0o600)
  m={'source_commit':'1'*40,'image_id':'sha256:'+'2'*64,'archive_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'image_size_bytes':1024,'target':'linux/amd64'}
  f=folder/'manifest.json';f.write_text(json.dumps(m));f.chmod(0o600);return m
 def test_source_and_archive_are_both_bound(self):
  with tempfile.TemporaryDirectory() as td:
   folder=pathlib.Path(td).resolve();m=self.fixture(folder)
   self.assertEqual(image.validate(str(folder),'1'*40)[0],m)
   with self.assertRaises(ValueError):image.validate(str(folder),'3'*40)
   (folder/'api-image.tar.gz').write_bytes(b'TAMPERED')
   with self.assertRaises(ValueError):image.validate(str(folder),'1'*40)
 def test_world_readable_artifact_and_symlink_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   folder=pathlib.Path(td).resolve();self.fixture(folder)
   (folder/'manifest.json').chmod(0o644)
   with self.assertRaises(ValueError):image.validate(str(folder),'1'*40)
   (folder/'manifest.json').chmod(0o600)
   link=folder/'linked';link.symlink_to(folder,target_is_directory=True)
   with self.assertRaises(ValueError):image.validate(str(link),'1'*40)
 def admission(self,value=0,missing=False,age=10,backup_age=10):
  with tempfile.TemporaryDirectory() as td:
   proof=pathlib.Path(td).resolve()/'health.json'
   proof.write_text(json.dumps({'observed_at':(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(seconds=age)).isoformat(),'age_seconds':backup_age}));proof.chmod(0o600)
   def run(args,**kwargs):
    recovery='--recovery-health' in args
    data=[{'MetricName':'SignalState','Value':value,'Dimensions':[{'Name':'Signal','Value':s}]} for s in (['Recovery'] if recovery else ['MemoryReserve','DiskReserve'])]
    if missing:data=[]
    return types.SimpleNamespace(stdout=json.dumps({'Namespace':'NorStar/CveraRecovery' if recovery else 'NorStar/CveraHost','MetricData':data}))
   with patch.object(image,'PROOF',proof),patch.object(image.subprocess,'run',run):image.admit()
 def test_native_healthy_admitted(self):self.admission()
 def test_nonhealthy_missing_or_boolean_never_admitted(self):
  for state in [1,2,3,4,False]:
   with self.assertRaises(ValueError):self.admission(value=state)
  with self.assertRaises(ValueError):self.admission(missing=True)
 def test_unchanged_full_operation_budget_enforced(self):
  for args in [{'age':181},{'age':-1},{'backup_age':800}]:
   with self.assertRaises(ValueError):self.admission(**args)
if __name__=='__main__':unittest.main()
