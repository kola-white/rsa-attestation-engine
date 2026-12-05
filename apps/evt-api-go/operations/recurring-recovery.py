#!/usr/bin/env python3
"""Encrypted self-hosted cluster checkpoints; no private recipient key on server.

Operator configuration only. Does not support or silently switch to managed PG.
Successful creation is distinct from off-host receipt and demonstrated recovery.
"""
import argparse,datetime,fcntl,hashlib,json,os,pathlib,re,secrets,shutil,subprocess,sys,tarfile,time

def now(): return datetime.datetime.now(datetime.timezone.utc)
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def private(p,kind):
 s=p.lstat()
 if p.is_symlink() or s.st_uid!=os.getuid() or s.st_mode&0o077 or (kind=='dir' and not p.is_dir()) or (kind=='file' and not p.is_file()):raise RuntimeError('unsafe private path')
def atomic(p,value):
 t=p.with_name(p.name+'.'+secrets.token_hex(4)+'.tmp')
 fd=os.open(t,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'w') as f:json.dump(value,f);f.write('\n');f.flush();os.fsync(f.fileno())
 os.replace(t,p)
 fd=os.open(p.parent,os.O_RDONLY);os.fsync(fd);os.close(fd)
def completed(root):
 out=[]
 for p in (root/'backups').iterdir():
  if not re.fullmatch(r'\d{8}T\d{6}Z-[0-9a-f]{8}',p.name) or p.is_symlink() or not p.is_dir():continue
  private(p,'dir')
  try:
   private(p/'receipt.json','file');r=json.loads((p/'receipt.json').read_text())
   if r.get('status')!='CREATED_NOT_YET_RESTORE_VERIFIED' or r.get('id')!=p.name:continue
   if set(r['artifacts'])!={'cluster.tar.gz.cms','service-config.tar.gz.cms'}:continue
   if not all((p/n).is_file() and not(p/n).is_symlink() and (p/n).stat().st_size==v['bytes'] for n,v in r['artifacts'].items()):continue
   stamp=datetime.datetime.fromisoformat(r['ended_at'])
   if stamp.tzinfo is None or stamp>now():continue
   out.append((p,r))
  except (ValueError,KeyError,FileNotFoundError):continue
 return sorted(out,key=lambda item:item[1]['ended_at'])
def retained(items):
 keep={p.name for p,_ in items[-4:]}
 for field,count in [('day',7),('week',4)]:
  groups={}
  for p,r in items:
   d=datetime.datetime.fromisoformat(r['ended_at']);key=d.date().isoformat() if field=='day' else d.strftime('%G-%V');groups[key]=p.name
  keep.update(v for _,v in sorted(groups.items())[-count:])
 return keep

def prune(root):
 items=completed(root);keep=retained(items)
 allowed={'cluster.tar.gz.cms','service-config.tar.gz.cms','receipt.json','backup.private.err'}
 for p,r in items:
  if p.name in keep:continue
  entries=list(p.iterdir())
  if any(x.name not in allowed or x.is_symlink() or not x.is_file() for x in entries):raise RuntimeError('unexpected retention entry; no cleanup')
  for x in entries:x.unlink()
  p.rmdir()

def load(path):
 private(path,'file');c=json.loads(path.read_text())
 if set(c)!={'root','container','repository','recipient','recipient_sha256','source'} or c['source']!='SELFHOSTED_AUTHORITATIVE':raise RuntimeError('invalid source configuration; migration requires explicit handoff')
 for k in ['root','repository','recipient']:
  if not pathlib.Path(c[k]).is_absolute():raise RuntimeError('absolute operator paths required')
 if not re.fullmatch(r'[a-zA-Z0-9_-]+',c['container']):raise RuntimeError('invalid container')
 root=pathlib.Path(c['root']);private(root,'dir');private(root/'backups','dir');private(pathlib.Path(c['recipient']),'file')
 if digest(pathlib.Path(c['recipient']))!=c['recipient_sha256']:raise RuntimeError('recipient integrity mismatch')
 return c,root

def command(args,input=None,timeout=30):
 p=subprocess.run(args,input=input,capture_output=True,timeout=timeout)
 if p.returncode:raise RuntimeError('command failure; private diagnostics withheld')
 return p.stdout

def encrypt_args(c):return ['openssl','cms','-encrypt','-binary','-aes-256-gcm','-stream','-outform','DER','-recip',c['recipient'],'-keyopt','rsa_padding_mode:oaep','-keyopt','rsa_oaep_md:sha256']

def backup(c,root):
 if shutil.disk_usage(root).free<1024**3:raise RuntimeError('insufficient disk headroom')
 mem=next(int(s.split()[1]) for s in pathlib.Path('/proc/meminfo').read_text().splitlines() if s.startswith('MemAvailable:'))
 if mem<192*1024:raise RuntimeError('insufficient memory headroom')
 q="BEGIN READ ONLY;SET LOCAL statement_timeout='15s';SELECT jsonb_build_object('version',current_setting('server_version'),'extra_tablespaces',(SELECT count(*) FROM pg_tablespace WHERE spcname NOT IN ('pg_default','pg_global')),'active_backups',(SELECT count(*) FROM pg_stat_progress_basebackup),'full_page_writes',current_setting('full_page_writes'),'databases',(SELECT jsonb_agg(datname ORDER BY datname) FROM pg_database WHERE NOT datistemplate));ROLLBACK;"
 pf=json.loads(command(['docker','exec','-i',c['container'],'psql','-X','-w','-qAt','-U','postgres','-d','evt','-v','ON_ERROR_STOP=1'],q.encode()))
 if pf['version'].split('.')[0]!='16' or pf['extra_tablespaces'] or pf['active_backups'] or pf['full_page_writes']!='on' or pf['databases']!=['evt','evt_kratos','postgres']:raise RuntimeError('cluster backup scope/precondition mismatch')
 begin=now();ident=begin.strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(4);p=root/'backups'/ident;p.mkdir(mode=0o700)
 log=(p/'backup.private.err').open('xb');a=b=None
 try:
  f=p/'cluster.tar.gz.cms.partial'
  with f.open('xb') as out:
   a=subprocess.Popen(['docker','exec','-u','postgres',c['container'],'pg_basebackup','-U','postgres','-w','-D','-','-Ft','-X','fetch','--checkpoint=spread','--max-rate=2M','--compress=gzip:level=1','--manifest-checksums=SHA256','--label=cvera-ir04-recurring'],stdout=subprocess.PIPE,stderr=log)
   b=subprocess.Popen(encrypt_args(c),stdin=a.stdout,stdout=out,stderr=log);a.stdout.close()
   ra=a.wait(timeout=420);rb=b.wait(timeout=30)
   if ra or rb:raise RuntimeError('incomplete backup/encryption')
   out.flush();os.fsync(out.fileno())
  if f.stat().st_size<1024:raise RuntimeError('backup unexpectedly small')
  f.rename(p/'cluster.tar.gz.cms')
  cfg=p/'service-config.tar.gz.cms.partial'
  with cfg.open('xb') as out:
   b=subprocess.Popen(encrypt_args(c),stdin=subprocess.PIPE,stdout=out,stderr=log)
   repo=pathlib.Path(c['repository'])
   try:
    with tarfile.open(fileobj=b.stdin,mode='w|gz',compresslevel=1) as archive:
     for source,name in [(repo/'apps/evt-api-go/.env','api.env'),(repo/'apps/evt-api-go/docker-compose.yml','docker-compose.yml'),(repo/'infra/kratos/kratos.yml','kratos.yml'),(repo/'infra/kratos/identity.schema.json','identity.schema.json')]:
      if source.is_symlink() or not source.is_file():raise RuntimeError('configuration backup source invalid')
      archive.add(source,arcname=name,recursive=False)
   finally:b.stdin.close()
   if b.wait(timeout=30):raise RuntimeError('configuration encryption incomplete')
   out.flush();os.fsync(out.fileno())
  cfg.rename(p/'service-config.tar.gz.cms')
  end=now();artifacts={n:{'bytes':(p/n).stat().st_size,'sha256':digest(p/n)} for n in ['cluster.tar.gz.cms','service-config.tar.gz.cms']}
  r={'id':ident,'status':'CREATED_NOT_YET_RESTORE_VERIFIED','started_at':begin.isoformat(),'ended_at':end.isoformat(),'duration_seconds':(end-begin).total_seconds(),'source':c['source'],'postgres':pf['version'],'repository_sha':command(['git','-C',c['repository'],'rev-parse','HEAD']).decode().strip(),'artifacts':artifacts,'recipient_sha256':c['recipient_sha256'],'issuer_private_key_included':False,'off_host_receipt':'not established by local creation'}
  atomic(p/'receipt.json',r);atomic(root/'latest.json',r);prune(root);return r
 finally:
  for proc in [b,a]:
   if proc and proc.poll() is None:
    proc.terminate()
    try:proc.wait(timeout=5)
    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
  log.close()

def health(root):
 items=completed(root)
 if not items:return {'healthy':False,'reason':'no complete checkpoint','RPO_achieved':False}
 p,r=items[-1];age=(now()-datetime.datetime.fromisoformat(r['ended_at'])).total_seconds()
 valid=all(digest(p/n)==v['sha256'] for n,v in r['artifacts'].items())
 return {'healthy':valid and 0<=age<=900,'age_seconds':round(age,1),'ciphertext_integrity':valid,'id':r['id'],'off_host_availability':'NOT_ESTABLISHED_BY_SOURCE_MONITOR','RPO_achieved':'not asserted; objective requires independent recovery coverage'}

def main():
 os.umask(0o077);p=argparse.ArgumentParser();p.add_argument('--config',type=pathlib.Path,required=True);p.add_argument('mode',choices=['backup','health','inventory']);args=p.parse_args();c,root=load(args.config)
 if args.mode=='inventory':print(json.dumps([r for _,r in completed(root)]));return
 if args.mode=='health':
  h=health(root);atomic(root/'health.json',h);print(json.dumps(h));sys.exit(0 if h['healthy'] else 1)
 fd=os.open(root/'operation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:raise RuntimeError('another operation owns recovery lock; no duplicate backup')
  print(json.dumps(backup(c,root)))
if __name__=='__main__':
 try:main()
 except Exception as e:print(json.dumps({'recovery_failed':type(e).__name__,'detail':'private diagnostics retained; no successful receipt published'}));sys.exit(1)
