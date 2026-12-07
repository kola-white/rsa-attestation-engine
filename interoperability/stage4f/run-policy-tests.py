#!/usr/bin/env python3
"""Network-isolated Go/Node20 policy regression; never genuine acceptance."""
import argparse,base64,json,os,pathlib,shutil,subprocess,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path);a=p.parse_args()
def capture(cmd,**kwargs):return subprocess.check_output(cmd,text=True,**kwargs)
def public_only(value):
 if isinstance(value,dict):
  if value.get('kty') and any(k in value for k in ('d','p','q','dp','dq','qi','oth','k')):raise RuntimeError('private JWK in public inputs')
  for v in value.values():public_only(v)
 elif isinstance(value,list):
  for v in value:public_only(v)
 elif isinstance(value,str):
  if 'PRIVATE KEY' in value:raise RuntimeError('private PEM in public inputs')
  for token in value.split('~'):
   parts=token.split('.')
   if len(parts)==3:
    for part in parts[:2]:
     try:v=json.loads(base64.urlsafe_b64decode(part+'='*((-len(part))%4)))
     except (ValueError,UnicodeError):continue
     public_only(v)
image=json.loads(capture(['docker','image','inspect','node:20']))[0]
with tempfile.TemporaryDirectory(prefix='cvera-stage4f-policy-') as directory:
 stage=pathlib.Path(directory);stage.chmod(0o755)
 env={**os.environ,'GOTOOLCHAIN':'go1.26.11','CGO_ENABLED':'0','GOOS':'linux','GOARCH':image['Architecture']}
 subprocess.run(['go','build','-trimpath','-o',str(stage/'go-verifier'),'./cmd/trust-verify'],cwd=ROOT/'apps/evt-api-go',env=env,check=True)
 # Issuer and holder test keys exist only in this child, which exits before the
 # independently executing verifier container is started.
 fixtures=json.loads(capture(['node',str(ROOT/'interoperability/stage4f/generate-policy-fixtures.mjs'),'--live-clock']))
 # The production projection/signer code generates a second synthetic public
 # corpus in an exiting Go child. No private key or private journal is mounted.
 projection=stage/'projection.json'
 subprocess.run(['go','test','./internal/portablepublication','-run','^TestPublicationProjectionAndIndependentConsumption$','-count=1'],cwd=ROOT/'apps/evt-api-go',env={**os.environ,'GOTOOLCHAIN':'go1.26.11','CVERA_PUBLICATION_TEST_OUTPUT':str(projection)},check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 produced=json.loads(projection.read_text());assert produced['syntheticTestMaterial'] and not produced['genuineAuthorityDemonstrated']
 assert len({case['inputs'][0]['credential'] for case in produced['cases']})==1
 fixtures['cases']+=produced['cases'];fixtures['publicationProjectionScenarios']=len(produced['cases'])
 public_only(fixtures);(stage/'fixtures.json').write_text(json.dumps(fixtures));projection.unlink()
 for relative in ['stage4b/verify.mjs','stage4c/verify.mjs','stage4d/verify.mjs','stage4e/report.mjs','stage4e/client.mjs','stage4e/session.mjs','stage4e/vault.mjs','stage4f/test-policy-fixtures.mjs','stage4f/holder-cli.mjs','stage4f/holder-consent.mjs']:
  dest=stage/relative;dest.parent.mkdir(exist_ok=True);shutil.copy2(ROOT/'interoperability'/relative,dest)
 (stage/'node_modules').mkdir();shutil.copytree(ROOT/'node_modules/jose',stage/'node_modules/jose')
 result=json.loads(capture(['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user','65534:65534','--memory','256m','--cpus','1','--tmpfs','/tmp:rw,noexec,nosuid,size=16m','--mount',f'type=bind,source={stage},target=/work,readonly','node:20','node','/work/stage4f/test-policy-fixtures.mjs','/work/go-verifier','/work/fixtures.json']))
 assert result['allPass'] and result['node'].startswith('v20.')
 result['isolation']={'network':'none','readOnlyRoot':True,'unprivileged':True,'mounts':'public inputs and verifier runtime only; no private keys, accounts, database or application sockets','image':image['Id']}
 print(json.dumps(result,indent=2))
 if a.output:a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n')
