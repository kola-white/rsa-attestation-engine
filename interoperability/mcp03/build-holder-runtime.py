#!/usr/bin/env python3
"""Stage the existing macOS holder helper/runtime; never install or activate it."""
import argparse, hashlib, json, os, pathlib, shutil, subprocess

ROOT=pathlib.Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser()
p.add_argument('--output',type=pathlib.Path,required=True)
p.add_argument('--image',required=True,help='already-installed reviewed Node runtime image; no pull occurs')
p.add_argument('--docker-socket',type=pathlib.Path,required=True)
a=p.parse_args()
out=a.output
if not out.is_absolute() or out.exists() or out.parent.resolve()!=out.parent:
 raise SystemExit('A new absolute output directory is required; existing holder records are never overwritten')
socket=a.docker_socket
if not socket.is_absolute() or not str(socket).startswith(str(pathlib.Path.home()/'.docker')+'/'):
 raise SystemExit('Existing user-owned Docker socket path required')
image=json.loads(subprocess.check_output(['docker','image','inspect',a.image],text=True))[0]
if not image['Id'].startswith('sha256:'):
 raise SystemExit('Pinned local image required')
version=next((v.split('=',1)[1] for v in image['Config']['Env'] if v.startswith('NODE_VERSION=')),None)
if version is None or version.split('.')[0] not in ['24','26']:
 raise SystemExit('A reviewed supported Node 24/26 LTS image is required for the new MCP-03 package; old compatibility images cannot be distributed')
modules=[
 'stage4b/verify.mjs','stage4c/verify.mjs','stage4d/verify.mjs',
 'stage4e/client.mjs','stage4e/session.mjs','stage4e/vault.mjs','stage4e/report.mjs','stage4e/cli.mjs',
 'stage4f/holder-cli.mjs','stage4f/holder-consent.mjs','stage4f/holder-secret-selftest.mjs',
 'mcp03/handoff.mjs','mcp03/holder-workflow.mjs','mcp03/holder-transfer.mjs',
 'mcp03/holder-install.mjs','mcp03/holder-transfer-cli.mjs',
]
out.mkdir(mode=0o700)
for name in ['data','runtime','bin','licenses']:(out/name).mkdir(mode=0o700)
for name in modules:
 destination=out/'runtime'/name;destination.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 shutil.copyfile(ROOT/'interoperability'/name,destination);destination.chmod(0o600)
jose=ROOT/'node_modules/jose'
if not (jose/'package.json').is_file() or not (jose/'LICENSE.md').is_file():
 raise SystemExit('Locked existing jose dependency required; no installation or network lookup performed')
shutil.copytree(jose,out/'runtime/node_modules/jose',symlinks=False)
for source,target in [('mac-holder.swift','mac-holder'),('holder-consent.swift','holder-consent')]:
 subprocess.run(['swiftc','-O',str(ROOT/'interoperability/stage4f'/source),'-o',str(out/'bin'/target)],check=True)
 (out/'bin'/target).chmod(0o700)
shutil.copyfile(ROOT/'LICENSE',out/'licenses/Apache-2.0.txt')
shutil.copyfile(jose/'LICENSE.md',out/'licenses/jose-MIT.txt')
digest=lambda file:hashlib.sha256(file.read_bytes()).hexdigest()
files={str(f.relative_to(out/'runtime')):digest(f) for f in sorted((out/'runtime').rglob('*')) if f.is_file()}
mechanism={'imageID':image['Id'],'dockerSocket':str(socket),'runtimeSHA256':files,
 'helperSHA256':digest(out/'bin/mac-holder'),'consentHelperSHA256':digest(out/'bin/holder-consent')}
manifest={'contract':'cvera.mcp03.holder-runtime.v1',
 'sourceCommit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
 'sourceWorkingTreeClean':not bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip()),
 'platform':'macOS; existing Stage 4F holder helper; native build architecture',
 'imageID':image['Id'],'imageRepoDigests':image.get('RepoDigests',[]),
 'nodeVersion':version,'runtimeQualification':'MCP03_TARGET_LTS',
 'joseVersion':json.loads((jose/'package.json').read_text())['version'],
 'distributionLicense':'Apache-2.0; bundled jose retains MIT',
 'productionInstalled':False,'keychainChanged':False,'genuineAuthorityDemonstrated':False,
 'filesSHA256':{str(f.relative_to(out)):digest(f) for f in sorted(out.rglob('*')) if f.is_file()},
 'instructions':'Review and retain this artifact. No installer, keychain operation, credential creation, publication, submission or external activation was run. Never replace an existing holder-control directory or initialize an existing vault.'}
for name,value in [('mechanism.json',mechanism),('release-manifest.json',manifest)]:
 fd=os.open(out/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
 with os.fdopen(fd,'w') as f:json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
fd=os.open(out,os.O_RDONLY);os.fsync(fd);os.close(fd)
print(json.dumps({'staged':str(out),'sourceCommit':manifest['sourceCommit'],'sourceWorkingTreeClean':manifest['sourceWorkingTreeClean'],'files':len(manifest['filesSHA256']),'installed':False,'keychainChanged':False}))
