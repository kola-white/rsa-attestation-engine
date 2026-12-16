#!/usr/bin/env python3
"""Run holder adapter/transport tests with synthetic inputs and no network/keychain."""
import argparse, datetime, hashlib, json, pathlib, re, shutil, subprocess, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path);p.add_argument('--image',default='node:24-bookworm-slim');a=p.parse_args()
image=json.loads(subprocess.check_output(['docker','image','inspect',a.image],text=True))[0]
version=next((v.split('=',1)[1] for v in image['Config']['Env'] if v.startswith('NODE_VERSION=')),None)
if version is None:raise SystemExit('Runtime version metadata required')
files=[
 'interoperability/stage4b/verify.mjs','interoperability/stage4b/fixtures/vectors.json',
 'interoperability/stage4c/verify.mjs','interoperability/stage4d/verify.mjs',
 'interoperability/stage4e/client.mjs','interoperability/stage4e/session.mjs','interoperability/stage4e/vault.mjs',
 'interoperability/stage4f/holder-consent.mjs','interoperability/stage4f/generate-policy-fixtures.mjs',
 'interoperability/mcp03/handoff.mjs','interoperability/mcp03/holder-transfer.mjs',
 'interoperability/mcp03/holder-install.mjs',
 'tests/holder-consent.test.mjs','tests/mcp03-handoff.test.mjs','tests/mcp03-holder-transfer.test.mjs',
 'tests/fixtures/holder-preview-contract.mjs',
]
with tempfile.TemporaryDirectory(prefix='cvera-mcp03-holder-tests-') as temporary:
 stage=pathlib.Path(temporary);stage.chmod(0o755)
 for relative in files:
  destination=stage/relative;destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/relative,destination)
 shutil.copytree(ROOT/'node_modules/jose',stage/'node_modules/jose')
 command=['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
  '--user','65534:65534','--memory','256m','--cpus','1','--tmpfs','/tmp:rw,noexec,nosuid,size=32m',
  '--mount',f'type=bind,source={stage},target=/work,readonly',image['Id'],'node','--test','--test-reporter=tap',
  '/work/tests/holder-consent.test.mjs','/work/tests/mcp03-handoff.test.mjs','/work/tests/mcp03-holder-transfer.test.mjs']
 completed=subprocess.run(command,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=120)
 if completed.returncode or not re.search(r'^# fail 0$',completed.stdout,re.M):
  print(completed.stdout);raise SystemExit('Isolated synthetic holder tests failed')
 count=re.search(r'^# tests (\d+)$',completed.stdout,re.M)
 if count is None:raise SystemExit('Missing test evidence')
 result={'contract':'cvera.mcp03.holder-test-evidence.v1','capturedUTC':datetime.datetime.now(datetime.timezone.utc).isoformat(),
  'sourceCommit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
  'sourceWorkingTreeClean':not bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip()),
  'tests':int(count[1]),'allPass':True,'syntheticTestMaterial':True,'genuineAuthorityDemonstrated':False,
  'humanAuthorizationObtained':False,'externalActivation':False,'productionChanges':False,
  'nodeVersion':version,'runtimeQualification':'MCP03_TARGET_LTS' if version.split('.')[0] in ['24','26'] else 'LEGACY_COMPATIBILITY_ONLY',
  'isolation':{'network':'none','root':'read-only','user':'65534:65534','imageID':image['Id'],
   'mounts':'explicit source modules and synthetic fixtures only; no database, browser session, application socket, vault, keychain or service secret'},
  'testLogSHA256':hashlib.sha256(completed.stdout.encode()).hexdigest()}
 if a.output:
  a.output.parent.mkdir(parents=True,exist_ok=True)
  for destination,raw in [(a.output,json.dumps(result,indent=2)+'\n'),(a.output.with_suffix('.tap'),completed.stdout)]:
   with destination.open('x') as f:f.write(raw)
   destination.chmod(0o600)
 print(json.dumps(result,indent=2))
