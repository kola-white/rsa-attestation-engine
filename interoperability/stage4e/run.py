#!/usr/bin/env python3
"""Local synthetic lifecycle, retained holder sessions, then independent keyless verification."""
import argparse,json,os,pathlib,shutil,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--isolated',action='store_true');p.add_argument('--output',type=pathlib.Path);a=p.parse_args()
def capture(cmd,**kw):return subprocess.check_output(cmd,text=True,**kw)
def run(cmd,**kw):subprocess.run(cmd,check=True,**kw)
with tempfile.TemporaryDirectory(prefix='cvera-stage4e-')as d:
 stage=pathlib.Path(d);stage.chmod(0o755);runtime=stage/'runtime';runtime.mkdir(mode=0o755)
 for n,files in {'stage4b':['verify.mjs'],'stage4c':['verify.mjs'],'stage4d':['verify.mjs'],'stage4e':['vault.mjs','client.mjs','holder-run.mjs','verify-run.mjs']}.items():
  (runtime/n).mkdir()
  for f in files:shutil.copy2(ROOT/'interoperability'/n/f,runtime/n/f)
 (runtime/'node_modules').mkdir();shutil.copytree(ROOT/'node_modules/jose',runtime/'node_modules/jose')
 env={**os.environ,'GOTOOLCHAIN':'go1.26.11','CGO_ENABLED':'0'}
 run(['go','build','-trimpath','-o',str(stage/'native-go'),'./cmd/trust-verify'],cwd=ROOT/'apps/evt-api-go',env=env)
 result=json.loads(capture(['node',str(ROOT/'interoperability/stage4e/test.mjs'),str(stage/'private'),str(stage/'native-go')]+(['--isolated']if a.isolated else []),env={**os.environ,'CVERA_STAGE4E_RUNTIME':str(runtime)}))
 if a.isolated:
  image=json.loads(capture(['docker','image','inspect','node:20']))[0]
  run(['go','build','-trimpath','-o',str(runtime/'go-verifier'),'./cmd/trust-verify'],cwd=ROOT/'apps/evt-api-go',env={**env,'GOOS':'linux','GOARCH':image['Architecture']})
  fixture=json.loads((stage/'private/public-verification.json').read_text())
  # Public input surface has no JWK private components, PEM private key or capability.
  def scan(x):
   if isinstance(x,dict):
    if x.get('kty')and any(k in x for k in ['d','p','q','dp','dq','qi','k']):raise RuntimeError('private JWK')
    for v in x.values():scan(v)
   elif isinstance(x,list):
    for v in x:scan(v)
   elif isinstance(x,str)and 'PRIVATE KEY'in x:raise RuntimeError('private PEM')
  scan(fixture);(runtime/'public.json').write_text(json.dumps(fixture))
  verification=json.loads(capture(['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user','65534:65534','--mount',f'type=bind,source={runtime},target=/work,readonly','node:20','node','/work/stage4e/verify-run.mjs','/work/go-verifier','/work/public.json']))
  if not verification['node'].startswith('v20.'):raise RuntimeError('Node20 required')
  result['isolatedVerifier']=verification;result['verifierIsolation']={'network':'none','readOnlyRoot':True,'user':'65534:65534','mounts':'Only public inputs, runners and binaries; no holder vault/private issuer keys/database/account/session tokens','nodeImageId':image['Id'],'architecture':image['Architecture']}
 print(json.dumps(result,indent=2))
 if a.output:a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n')
