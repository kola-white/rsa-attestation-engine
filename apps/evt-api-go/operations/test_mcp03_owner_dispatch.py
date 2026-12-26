import contextlib,hashlib,importlib.util,io,json,pathlib,tempfile,time,types,unittest,os
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('mcp03_owner_dispatch',pathlib.Path(__file__).with_name('mcp03-owner-dispatch.py'))
dispatch=importlib.util.module_from_spec(spec);spec.loader.exec_module(dispatch)

class OwnerDispatchBoundary(unittest.TestCase):
 def exercise(self,mutate=lambda d:None,mode='execute'):
  with tempfile.TemporaryDirectory(prefix='cvera-owner-boundary-') as td:
   base=pathlib.Path(td);binary=base/'release/mcp03-control';binary.parent.mkdir();binary.write_bytes(b'SYNTHETIC_NOT_EXECUTABLE')
   operation='4ba1c2ad-cd51-4197-9b80-2e44f63acc9f'
   m={'contract':'cvera.mcp03.owner-dispatch.v1','operation':operation,'validFrom':time.time()-1,'validUntil':time.time()+1799,'binarySHA256':hashlib.sha256(binary.read_bytes()).hexdigest(),'beforeConfig':'before.json','afterConfig':'after.json'};mutate(m)
   calls=[]
   def reader(p,limit):
    if p.name=='operation.json':return json.dumps(m).encode()
    if p.name in ['before.json','after.json']:return b'{}'
    raise AssertionError('Unexpected configuration surface')
   def runner(args,**kwargs):
    calls.append((args,kwargs));return types.SimpleNamespace(returncode=0,stdout=json.dumps({'outcome':'ANCHOR_TRANSITION_APPLIED_DISABLED','genuineActivation':'NOT_REQUESTED'}).encode())
   stdin=io.TextIOWrapper(io.BytesIO(b'{"password":"SYNTHETIC_ONLY_SECRET"}'))
   output=io.StringIO()
   with patch.object(dispatch,'BASE',base),patch.object(dispatch,'read',reader),patch.object(dispatch,'check',lambda *a:None),patch.object(dispatch,'stage_recovery',lambda folder:base/'recovery'/folder.name),patch.object(dispatch.os,'geteuid',lambda:0),patch.object(dispatch.sys,'argv',['dispatch',mode,operation]),patch.object(dispatch.sys,'stdin',stdin),patch.object(dispatch.subprocess,'run',runner),contextlib.redirect_stdout(output):
    dispatch.main()
   self.assertEqual(len(calls),1)
   args,kwargs=calls[0]
   self.assertIn('execute-anchor-transition' if mode=='execute' else 'reconcile-anchor-transition',args)
   self.assertIs(kwargs['stdin'],stdin.buffer)
   self.assertNotIn('SYNTHETIC_ONLY_SECRET',' '.join(args)+output.getvalue())
   self.assertNotIn('env',kwargs)
   self.assertEqual(any('target=/run/cvera/recovery' in a for a in args),mode=='execute')
   if mode=='execute':self.assertIn('type=bind,source='+str(base/'recovery'/operation)+',target=/run/cvera/recovery,readonly',args)
   self.assertNotIn(str(base/'operations'/operation/'recovery'),' '.join(args))
   self.assertIn('ALL',args)
   self.assertEqual(json.loads(output.getvalue())['operation'],operation)
 def test_exact_operation_uses_stdin_only(self):self.exercise()
 def test_readonly_reconciliation(self):self.exercise(mode='reconcile')
 def test_expired_operation_is_not_extended(self):
  with self.assertRaises(ValueError):self.exercise(lambda m:m.update(validFrom=time.time()-1801,validUntil=time.time()-1))
 def test_arbitrary_command_or_path_rejected(self):
  for mutation in [lambda m:m.update(command='arbitrary'),lambda m:m.update(beforeConfig='../other.json'),lambda m:m.update(operation='another'),lambda m:m.update(binarySHA256='0'*64),lambda m:m.update(validUntil=time.time()+7200)]:
   with self.assertRaises(ValueError):self.exercise(mutation)
 def test_unsupported_mode_rejected(self):
  with self.assertRaises(ValueError):self.exercise(mode='activate')
class RecoveryMetadataBoundary(unittest.TestCase):
 @contextlib.contextmanager
 def receiver_owner(self,source):
  realstat=os.stat;realfstat=os.fstat
  def owner(st):
   values=list(st);values[4]=65532;return os.stat_result(values)
  def stat_call(path,*args,**kwargs):
   result=realstat(path,*args,**kwargs)
   return owner(result) if pathlib.Path(path)==source.parent else result
  with patch.object(dispatch.os,'stat',stat_call),patch.object(dispatch.os,'fstat',lambda fd:owner(realfstat(fd))):yield
 def source(self,base,raw=b'{"healthy":true,"observed_at":"2020-01-01T00:00:00Z","age_seconds":999}'):
  parent=base/'receiver';parent.mkdir(mode=0o700);path=parent/'managed-health.json';path.write_bytes(raw);path.chmod(0o600);return path,raw
 def test_exact_metadata_timestamp_and_private_copy(self):
  with tempfile.TemporaryDirectory() as td:
   base=pathlib.Path(td).resolve();source,raw=self.source(base);folder=base/'operation';folder.mkdir(mode=0o700)
   with self.receiver_owner(source),patch.object(dispatch,'BASE',base),patch.object(dispatch,'RECOVERY',source):target=dispatch.stage_recovery(folder)/'managed-health.json'
   self.assertEqual(target.read_bytes(),raw)
   self.assertEqual(target.stat().st_mode&0o777,0o600)
   self.assertEqual(target.parent.stat().st_mode&0o777,0o700)
   self.assertEqual(json.loads(target.read_bytes())['observed_at'],'2020-01-01T00:00:00Z')
 def test_source_wrong_owner_or_permissions_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   source,_=self.source(pathlib.Path(td).resolve())
   with self.assertRaises(ValueError):dispatch.read_recovery(source)
   source.chmod(0o644)
   with self.receiver_owner(source),self.assertRaises(ValueError):dispatch.read_recovery(source)
 def test_review_marker_including_broken_symlink_rejected(self):
  for broken in [False,True]:
   with tempfile.TemporaryDirectory() as td:
    source,_=self.source(pathlib.Path(td).resolve());marker=source.parent/'BACKUP_REVIEW_REQUIRED'
    if broken:marker.symlink_to(source.parent/'absent')
    else:marker.write_text('REVIEW_REQUIRED')
    with self.receiver_owner(source),self.assertRaises(ValueError):dispatch.read_recovery(source)
 def test_malformed_duplicate_and_oversized_metadata_rejected(self):
  for raw in [b'not JSON',b'{"healthy":true,"healthy":false}',b'[]',b'x'*4097]:
   with tempfile.TemporaryDirectory() as td:
    source,_=self.source(pathlib.Path(td).resolve(),raw)
    with self.receiver_owner(source),self.assertRaises((ValueError,json.JSONDecodeError)):dispatch.read_recovery(source)
 def test_symlink_source_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   source,_=self.source(pathlib.Path(td).resolve());real=source.with_name('real.json');source.rename(real);source.symlink_to(real)
   with self.receiver_owner(source),self.assertRaises(OSError):dispatch.read_recovery(source)
 def test_marker_appearing_during_read_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   source,_=self.source(pathlib.Path(td).resolve())
   with self.receiver_owner(source):
    previous=dispatch.os.fstat
    def marked(fd):
     result=previous(fd);(source.parent/'BACKUP_REVIEW_REQUIRED').write_text('NEW_REVIEW');return result
    with patch.object(dispatch.os,'fstat',marked),self.assertRaises(ValueError):dispatch.read_recovery(source)
 def test_symlink_copy_directory_rejected(self):
  with tempfile.TemporaryDirectory() as td:
   folder=pathlib.Path(td).resolve();source,_=self.source(folder);outside=folder/'outside';outside.mkdir(mode=0o700);(folder/'recovery').symlink_to(outside,target_is_directory=True)
   with self.receiver_owner(source),patch.object(dispatch,'BASE',folder),patch.object(dispatch,'RECOVERY',source),self.assertRaises(ValueError):dispatch.stage_recovery(folder)
   self.assertEqual(list(outside.iterdir()),[])
 def test_missing_source_never_reuses_earlier_copy(self):
  with tempfile.TemporaryDirectory() as td:
   folder=pathlib.Path(td).resolve();target=folder/'recovery';target.mkdir(mode=0o700);old=target/'managed-health.json';old.write_bytes(b'EARLIER_HEALTHY');old.chmod(0o600)
   with patch.object(dispatch,'BASE',folder),patch.object(dispatch,'read_recovery',side_effect=ValueError()),self.assertRaises(ValueError):dispatch.stage_recovery(folder)
   self.assertEqual(old.read_bytes(),b'EARLIER_HEALTHY')
if __name__=='__main__':unittest.main()
