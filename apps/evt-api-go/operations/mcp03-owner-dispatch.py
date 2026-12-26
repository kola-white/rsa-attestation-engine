#!/usr/bin/env python3
"""Fixed, root-private pin-transition dispatch; no credential export or SQL console."""
import hashlib,json,os,re,subprocess,sys,time,uuid,resource,stat,secrets,tempfile,shutil
from pathlib import Path
BASE=Path('/opt/cvera/operations/mcp03-owner-control')
IMAGE='sha256:d8b8c91eb752ae49cef00c33f7eb274ef2710c3c546d1159794d2d38c877dd0b'
CONFIG=Path('/opt/cvera/secrets/mcp03')
RECOVERY=Path('/opt/cvera/operations/mcp03-continuity-20261223/recovery/managed-health.json')
def check(p,limit):
 if not p.is_absolute() or p.resolve()!=p:raise ValueError()
 for parent in [p.parent,*p.parents]:
  st=parent.stat()
  if st.st_uid!=0 or st.st_mode&0o022:raise ValueError()
 st=p.stat()
 if not p.is_file() or st.st_uid!=0 or st.st_mode&0o077 or st.st_size>limit:raise ValueError()
def read(p,limit):
 check(p,limit)
 return p.read_bytes()
def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError()
  d[k]=v
 return d
def marker_present(parent):
 try:os.lstat(parent/'BACKUP_REVIEW_REQUIRED');return True
 except FileNotFoundError:return False
def read_recovery(source):
 parent=source.parent
 st=parent.stat()
 if parent.resolve()!=parent or not parent.is_dir() or st.st_uid!=65532 or stat.S_IMODE(st.st_mode)!=0o700 or marker_present(parent):raise ValueError()
 fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as stream:
  st=os.fstat(stream.fileno())
  if not stat.S_ISREG(st.st_mode) or st.st_uid!=65532 or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size>4096:raise ValueError()
  raw=stream.read(4097)
 if not raw or len(raw)>4096 or marker_present(parent):raise ValueError()
 if not isinstance(json.loads(raw,object_pairs_hook=unique),dict):raise ValueError()
 return raw
def stage_recovery(folder):
 # UID 0 with all capabilities dropped cannot read the UID 65532 receiver.
 # Copy only exact operational metadata on the host; the native tool still
 # decides freshness, full job budget, integrity and healthy/unavailable state.
 # Never refresh a source timestamp or fall back to an earlier healthy copy.
 raw=read_recovery(RECOVERY)
 # Keep this outside the operation's writable bind, so neither mount alias
 # permits the native process to alter its own admission evidence.
 parent=BASE/'recovery';parent.mkdir(mode=0o700,exist_ok=True)
 st=parent.lstat()
 if parent.resolve()!=parent or not parent.is_dir() or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError()
 target=parent/folder.name;target.mkdir(mode=0o700,exist_ok=True)
 st=target.lstat()
 if target.resolve()!=target or not target.is_dir() or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError()
 path=target/'managed-health.json'
 if path.exists() or path.is_symlink():
  st=path.lstat()
  if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600:raise ValueError()
 temporary=target/('managed-health.'+secrets.token_hex(8)+'.partial')
 fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
 if marker_present(RECOVERY.parent):raise ValueError()
 os.replace(temporary,path)
 directory=os.open(target,os.O_RDONLY)
 try:os.fsync(directory)
 finally:os.close(directory)
 return target
def read_runtime(name,limit):
 # Fixed private configuration directory. Only its leaf may belong to the
 # non-root API; ancestors remain root controlled. Never export these bytes.
 if not re.fullmatch('[A-Za-z0-9_-]+[.](json|pem)|epoch[.]fence',name):raise ValueError()
 for parent in [CONFIG,*CONFIG.parents]:
  st=parent.lstat()
  owners=(0,65532) if parent==CONFIG else (0,)
  if parent.resolve()!=parent or not stat.S_ISDIR(st.st_mode) or st.st_uid not in owners or st.st_mode&0o022:raise ValueError()
  if parent==CONFIG and stat.S_IMODE(st.st_mode)!=0o700:raise ValueError()
 fd=os.open(CONFIG/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as stream:
  st=os.fstat(stream.fileno())
  if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0,65532) or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size>limit:raise ValueError()
  raw=stream.read(limit+1)
 if not raw or len(raw)>limit:raise ValueError()
 return raw
def stage_runtime(m):
 # UID 0 with no capabilities cannot read API-owned 0600 files. Give the
 # controller an exact, invocation-private snapshot; the API keeps a directory
 # bind of the original LIVE epoch fence, including atomic replacements.
 contents={}
 for field in ('beforeConfig','afterConfig'):
  name=m[field];raw=read_runtime(name,65536)
  config=json.loads(raw,object_pairs_hook=unique)
  key=config.get('requestKeyFile','')
  if not isinstance(key,str) or not re.fullmatch('/run/cvera/mcp03/(request-key|mcp03-request-[A-Za-z0-9_-]+)[.]pem',key) or config.get('fenceFile')!='/run/cvera/mcp03/epoch.fence':raise ValueError()
  contents[name]=raw
  keyname=Path(key).name
  contents[keyname]=read_runtime(keyname,16384)
 contents['epoch.fence']=read_runtime('epoch.fence',256)
 parent=BASE/'runtime-inputs';parent.mkdir(mode=0o700,exist_ok=True)
 st=parent.lstat()
 if parent.resolve()!=parent or not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError()
 target=Path(tempfile.mkdtemp(prefix='invocation-',dir=parent))
 try:
  for name,raw in contents.items():
   fd=os.open(target/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
   with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
  # Reject changes during collection; do not silently use mismatched inputs.
  for name,raw in contents.items():
   if read_runtime(name,65536)!=raw:raise ValueError()
  return target
 except BaseException:
  shutil.rmtree(target);raise
def main():
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1] not in ('execute','reconcile'):raise ValueError()
 mode,operation=sys.argv[1:]
 if str(uuid.UUID(operation))!=operation:raise ValueError()
 folder=BASE/'operations'/operation
 m=json.loads(read(folder/'operation.json',16384),object_pairs_hook=unique)
 if set(m)!={'contract','operation','validFrom','validUntil','binarySHA256','beforeConfig','afterConfig'} or m['contract']!='cvera.mcp03.owner-dispatch.v1' or m['operation']!=operation:raise ValueError()
 if not all(isinstance(m[k],(int,float)) for k in ('validFrom','validUntil')) or not 0<m['validUntil']-m['validFrom']<=3600 or not m['validFrom']<=time.time()<m['validUntil']:raise ValueError()
 if not re.fullmatch('[a-f0-9]{64}',m['binarySHA256']):raise ValueError()
 binary=BASE/'release/mcp03-control'
 check(binary,64<<20)
 with binary.open('rb') as f:
  if hashlib.file_digest(f,'sha256').hexdigest()!=m['binarySHA256']:raise ValueError()
 for k in ('beforeConfig','afterConfig'):
  if not isinstance(m[k],str) or not re.fullmatch('[A-Za-z0-9_-]+[.]json',m[k]):raise ValueError()

 target=str(folder)
 command='execute-anchor-transition' if mode=='execute' else 'reconcile-anchor-transition'
 recovery=[]
 if mode=='execute':
  recovery=['--mount','type=bind,source='+str(stage_recovery(folder))+',target=/run/cvera/recovery,readonly']
 runtime=stage_runtime(m)
 args=['docker','run','--rm','-i','--pull','never','--name','cvera-mcp03-owner-'+operation,'--network','evt-api-go_default','--memory','64m','--memory-swap','64m','--cpus','0.25','--pids-limit','64','--ulimit','core=0:0','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--log-driver','none','--user','0:0','--env','GOMEMLIMIT=32MiB','--env','GOMAXPROCS=1',
 '--mount','type=bind,source='+str(BASE)+',target='+str(BASE)+',readonly',
 '--mount','type=bind,source='+target+',target='+target,
 '--mount','type=bind,source='+str(runtime)+',target=/run/cvera/mcp03,readonly',
 '--mount','type=bind,source=/opt/cvera/infrastructure/postgresql/ca-certificate.crt,target=/opt/cvera/infrastructure/postgresql/ca-certificate.crt,readonly',
 *recovery,
 '--mount','type=bind,source='+str(binary)+',target=/mcp03-control,readonly','--entrypoint','/mcp03-control',IMAGE,command,
 '--config','/run/cvera/mcp03/'+m['beforeConfig'],'--next-config','/run/cvera/mcp03/'+m['afterConfig'],
 '--operation',operation,'--archive',target+'/archive.json','--intent',target+'/intent.json',
 '--previous-trust',target+'/previous-trust.jwt','--previous-status',target+'/previous-status.jwt','--trust',target+'/trust.jwt','--status',target+'/status.jwt']
 # stdin is inherited directly: no password argv, environment or retained file.
 try:
  p=subprocess.run(args,stdin=sys.stdin.buffer,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=140)
 finally:
  # Delete only this process-created snapshot, never original runtime files.
  shutil.rmtree(runtime)
 if p.returncode or len(p.stdout)>16384:raise ValueError()
 result=json.loads(p.stdout)
 if result.get('outcome') not in ('ANCHOR_TRANSITION_APPLIED_DISABLED','ANCHOR_TRANSITION_RECONCILED_DISABLED') or result.get('genuineActivation')!='NOT_REQUESTED':raise ValueError()
 print(json.dumps({'operation':operation,'outcome':'ANCHOR_TRANSITION_CONFIRMED_DISABLED','secretExported':False}))
if __name__=='__main__':
 try:main()
 except Exception:
  print(json.dumps({'outcome':'DENIED_OR_UNCERTAIN_RECONCILE_ORIGINAL_OPERATION','secretExported':False}));sys.exit(1)
