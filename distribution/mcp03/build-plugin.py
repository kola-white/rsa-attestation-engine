#!/usr/bin/env python3
"""Build an offline engineering-review ZIP; no registration, upload or activation."""
import argparse, hashlib, json, pathlib, subprocess, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
if not a.output.is_absolute() or a.output.exists():raise SystemExit('New absolute ZIP path required')
package=ROOT/'distribution/mcp03/plugin'
plugin=json.loads((package/'plugin.json').read_text());mcp=json.loads((package/'mcp.json').read_text())
if plugin['license']!='Apache-2.0' or plugin['author']['name']!='NorStar Systems LLC':raise SystemExit('Unexpected publisher/license')
server=mcp['mcpServers']['cvera'];auth=server['extensions']['com.openai']['auth']
if server['type']!='streamable-http' or server['url']!='https://api.cvera.app/mcp' or auth['type']!='oauth' or auth['client']!={'mode':'dcr'} or server.get('headers') or 'hooks' in plugin['extensions']['com.openai']:raise SystemExit('Unsupported distribution authority')
files={'plugin.json':package/'plugin.json','mcp.json':package/'mcp.json','LICENSE':ROOT/'LICENSE',
 'assets/icon.png':ROOT/'apps/evt-ui-expo/assets/adaptive-icon.png','assets/logo.png':ROOT/'apps/evt-ui-expo/assets/icon.png'}
raw={}
for name,source in files.items():
 if source.is_symlink() or not source.is_file():raise SystemExit('Explicit regular public source required')
 data=source.read_bytes()
 if b'PRIVATE KEY' in data or b'client_secret' in data:raise SystemExit('Private data forbidden')
 raw[name]=data
with zipfile.ZipFile(a.output,'x',compression=zipfile.ZIP_DEFLATED) as archive:
 for name,data in sorted(raw.items()):
  info=zipfile.ZipInfo(name,date_time=(2026,12,13,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
  archive.writestr(info,data)
a.output.chmod(0o600)
manifest={'contract':'cvera.mcp03.offline-package.v1','sourceCommit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
 'sourceWorkingTreeClean':not bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True).strip()),
 'archiveSHA256':hashlib.sha256(a.output.read_bytes()).hexdigest(),'filesSHA256':{name:hashlib.sha256(data).hexdigest() for name,data in raw.items()},
 'status':'ENGINEERING_DRAFT_NOT_SUBMISSION_READY','registered':False,'submitted':False,'published':False,'externalActivation':False,
 'remaining':'Genuine/self-service acceptance, production/security/operations gates, actual publisher/domain verification, live approved policy/support URLs, controlled reviewer account/data, executed cases, walkthrough and platform approval.'}
destination=a.output.with_suffix('.manifest.json')
with destination.open('x') as f:json.dump(manifest,f,indent=2);f.write('\n')
destination.chmod(0o600)
print(json.dumps({'zip':str(a.output),'manifest':str(destination),'archiveSHA256':manifest['archiveSHA256'],'status':manifest['status']}))
