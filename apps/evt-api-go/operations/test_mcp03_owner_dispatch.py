import contextlib,hashlib,importlib.util,io,json,pathlib,tempfile,time,types,unittest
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
   with patch.object(dispatch,'BASE',base),patch.object(dispatch,'read',reader),patch.object(dispatch,'check',lambda *a:None),patch.object(dispatch.os,'geteuid',lambda:0),patch.object(dispatch.sys,'argv',['dispatch',mode,operation]),patch.object(dispatch.sys,'stdin',stdin),patch.object(dispatch.subprocess,'run',runner),contextlib.redirect_stdout(output):
    dispatch.main()
   self.assertEqual(len(calls),1)
   args,kwargs=calls[0]
   self.assertIn('execute-anchor-transition' if mode=='execute' else 'reconcile-anchor-transition',args)
   self.assertIs(kwargs['stdin'],stdin.buffer)
   self.assertNotIn('SYNTHETIC_ONLY_SECRET',' '.join(args)+output.getvalue())
   self.assertNotIn('env',kwargs)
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
if __name__=='__main__':unittest.main()
