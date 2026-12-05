#!/usr/bin/env python3
"""Root-only, source-host pool rollout. Never changes the authoritative DB host."""
import argparse,json,os,pathlib,shutil,subprocess,time,urllib.parse
ROOT=pathlib.Path('/opt/cvera/recovery/ir04/pool-rollback')
REPO=pathlib.Path('/opt/cvera/rsa-attestation-engine');APP=REPO/'apps/evt-api-go';ENV=APP/'.env'
NAMES=['evt-api-go-api-1','evt-api-go-kratos-1','evt-api-go-kratos-courier-1']
def run(args,timeout=30):
 p=subprocess.run(args,capture_output=True,timeout=timeout)
 if p.returncode:raise RuntimeError('operation failed; raw diagnostics withheld')
 return p.stdout

def dsns():
 d=json.loads(run(['docker','inspect',NAMES[1]]))[0]
 old=next(x[4:] for x in d['Config']['Env'] if x.startswith('DSN='));u=urllib.parse.urlsplit(old)
 if u.hostname not in ['db','evt-api-go-db-1'] or u.path!='/evt_kratos' or u.username!='cvera_kratos_runtime':raise RuntimeError('unexpected authoritative source; stop')
 out=[]
 for cap,name in [(6,'cvera-kratos'),(4,'cvera-courier')]:
  q=urllib.parse.parse_qsl(u.query,keep_blank_values=True);q=[(k,v) for k,v in q if k not in ['max_conns','max_idle_conns','application_name']]+[('max_conns',str(cap)),('max_idle_conns','2'),('application_name',name)]
  value=urllib.parse.urlunsplit(u._replace(query=urllib.parse.urlencode(q)))
  if "'" in value or '\n' in value:raise RuntimeError('unsupported dotenv quoting')
  out.append(value)
 return out

def stage():
 if ROOT.exists():raise RuntimeError('rollback checkpoint already exists; reconcile before staging')
 values=dsns();ROOT.mkdir(parents=True,mode=0o700);shutil.copyfile(ENV,ROOT/'original.env');os.chmod(ROOT/'original.env',0o600)
 old=json.loads(run(['docker','inspect',NAMES[1]]))[0];original=next(x[4:] for x in old['Config']['Env'] if x.startswith('DSN='));(ROOT/'original-courier-dsn').write_text(original)
 images={n:json.loads(run(['docker','inspect',n]))[0]['Image'] for n in NAMES};(ROOT/'images.json').write_text(json.dumps(images))
 rows=ENV.read_text().splitlines();keys={'KRATOS_DB_DSN':values[0],'KRATOS_COURIER_DB_DSN':values[1]}
 rows=[line for line in rows if line.split('=',1)[0].strip() not in keys];rows.extend(k+"='"+v+"'" for k,v in keys.items())
 tmp=ENV.with_name('.env.ir04-new');fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'w') as f:f.write('\n'.join(rows)+'\n');f.flush();os.fsync(f.fileno())
 os.replace(tmp,ENV);run(['docker','compose','--project-directory',str(APP),'config','--quiet']);print(json.dumps({'staged':True,'source_database_unchanged':True,'services_restarted':False,'kratos_limit':6,'courier_limit':4}))

def status():
 out={}
 for name in NAMES:
  d=json.loads(run(['docker','inspect',name]))[0];r={'running':d['State']['Running'],'restarts':d['RestartCount'],'image':d['Image']}
  if name!=NAMES[0]:
   value=next(x[4:] for x in d['Config']['Env'] if x.startswith('DSN='));u=urllib.parse.urlsplit(value);q=dict(urllib.parse.parse_qsl(u.query));r.update({'max_conns':q.get('max_conns'),'max_idle_conns':q.get('max_idle_conns'),'application_name':q.get('application_name'),'selfhosted':u.hostname in ['db','evt-api-go-db-1']})
  out[name]=r
 print(json.dumps(out))

def activate():
 if not (ROOT/'original.env').is_file():raise RuntimeError('missing rollback checkpoint')
 run(['docker','compose','--project-directory',str(APP),'up','-d','--no-deps','--no-build','kratos','kratos-courier'],timeout=120)
 for _ in range(20):
  p=subprocess.run(['curl','-fsS','--max-time','3','http://127.0.0.1:4435/health/ready'],capture_output=True)
  if p.returncode==0:status();return
  time.sleep(2)
 rollback();raise RuntimeError('identity readiness failed; rollback executed')

def rollback():
 if not (ROOT/'original.env').is_file():raise RuntimeError('missing rollback checkpoint')
 original=(ROOT/'original-courier-dsn').read_text()
 if "'" in original or '\n' in original:raise RuntimeError('unsupported rollback DSN')
 text=(ROOT/'original.env').read_text();text+='\nKRATOS_COURIER_DB_DSN='+"'"+original+"'\n";ENV.write_text(text);os.chmod(ENV,0o600)
 images=json.loads((ROOT/'images.json').read_text());override=ROOT/'rollback.json';override.write_text(json.dumps({'services':{s:{'image':images[n]} for s,n in zip(['api','kratos','kratos-courier'],NAMES)}}))
 run(['docker','compose','--project-directory',str(APP),'-f',str(APP/'docker-compose.yml'),'-f',str(override),'up','-d','--no-deps','--no-build','api','kratos','kratos-courier'],timeout=120);print(json.dumps({'rollback_executed':True,'authoritative_database_unchanged':True}))
if __name__=='__main__':
 os.umask(0o077);p=argparse.ArgumentParser();p.add_argument('mode',choices=['stage','activate','status','rollback']);a=p.parse_args()
 try:
  if os.getuid()!=0:raise RuntimeError('root required')
  globals()[a.mode]()
 except Exception as e:print(json.dumps({'failed':type(e).__name__,'detail':'No credentials emitted; inspect protected checkpoint before retry'}));raise SystemExit(1)
