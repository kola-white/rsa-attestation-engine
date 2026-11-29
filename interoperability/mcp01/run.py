#!/usr/bin/env python3
"""Reproducible independent MCP acceptance; no production inputs or access."""
import argparse, json, os, pathlib, shutil, subprocess, tempfile, hashlib
ROOT=pathlib.Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path);a=p.parse_args()
def run(args,**kw):return subprocess.run(args,check=True,**kw)
def capture(args,**kw):return subprocess.check_output(args,text=True,**kw)
with tempfile.TemporaryDirectory(prefix='cvera-mcp01-') as directory:
    stage=pathlib.Path(directory);stage.chmod(0o755)
    client=stage/'client';client.mkdir()
    # Clean client: only its own documented source and pinned dependencies. No
    # node_modules, Cvera verification source or local environment is inherited.
    for n in ['client.ts','package.json','package-lock.json','tsconfig.json']:
        shutil.copyfile(ROOT/'interoperability/mcp01/client'/n,client/n)
    run(['npm','ci','--ignore-scripts'],cwd=client,stdout=subprocess.DEVNULL)
    run(['npm','run','build'],cwd=client,stdout=subprocess.DEVNULL)
    image=json.loads(capture(['docker','image','inspect','node:20']))[0]
    env={**os.environ,'GOTOOLCHAIN':'go1.26.11','CGO_ENABLED':'0'}
    go=ROOT/'apps/evt-api-go';runtime=stage/'runtime';runtime.mkdir()
    for name,command,extra in [('direct','trust-verify',{}),('server','mcp-verify',{'GOOS':'linux','GOARCH':image['Architecture']})]:
        run(['go','build','-trimpath','-o',str(runtime/name),'./cmd/'+command],cwd=go,env={**env,**extra})
    generated=stage/'generated'
    preparation=json.loads(capture(['node',str(ROOT/'interoperability/mcp01/prepare.mjs'),str(generated),str(runtime/'direct')]))
    public=stage/'inputs';public.mkdir(mode=0o700)
    for n in preparation['publicFiles']:shutil.copyfile(generated/n,public/n);(public/n).chmod(0o600)
    # Exclude the holder vault/proof/password, issuer setup tree and all source.
    states=stage/'states';states.mkdir(mode=0o700)
    for n in ['state-a','state-b','state-wrong']:(states/n).mkdir(mode=0o700)
    shutil.copyfile(ROOT/'docs/api/credential-access.openapi.json',runtime/'http.json')
    scan=json.loads((public/'client.json').read_text())
    def public_only(x):
        if isinstance(x,dict):
            if 'kty'in x and any(n in x for n in ['d','p','q','dp','dq','qi','k']):raise RuntimeError('private JWK')
            for v in x.values():public_only(v)
        elif isinstance(x,list):
            for v in x:public_only(v)
        elif isinstance(x,str) and 'PRIVATE KEY'in x:raise RuntimeError('private key')
    for n in preparation['publicFiles']:public_only(json.loads((public/n).read_text()))
    args=['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','96','--memory','512m','--cpus','2','--user',f'{os.getuid()}:{os.getgid()}',
          '--mount',f'type=bind,source={client},target=/client,readonly',
          '--mount',f'type=bind,source={runtime},target=/runtime,readonly',
          '--mount',f'type=bind,source={public},target=/inputs,readonly']
    args+=['--mount',f'type=bind,source={states},target=/state','--env','CVERA_MCP01_STATE_ROOT=/state']
    args+=['node:20','node','/client/dist/client.js','/runtime/server','/inputs','/runtime/http.json']
    result=json.loads(capture(args));assert result['node'].startswith('v20.')
    result['isolation']={'network':'none','readOnlyRoot':True,'configAndPublicInputs':'read-only','writableMounts':['principal-scoped synthetic state directories only'],'privateKeys':False,'CveraSourceImports':False,'imageID':image['Id'],'memoryMiB':512,'cpus':2,'pids':96}
    sources=['apps/evt-api-go/cmd/mcp-verify/main.go','apps/evt-api-go/internal/mcpverify/adapter.go','apps/evt-api-go/internal/portabletrust/retained.go','apps/evt-api-go/internal/holderpresentation/retained.go','interoperability/mcp01/client/client.ts','docs/api/credential-access.openapi.json']
    result['sourceSHA256']={n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in sources}
    print(json.dumps(result,indent=2))
    if a.output:a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n')
