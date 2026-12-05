#!/usr/bin/env python3
"""Approved Mac encrypted-checkpoint receiver; no private decryption key used."""
import datetime,fcntl,hashlib,json,os,pathlib,re,subprocess,sys,importlib.util,shutil
ROOT=pathlib.Path.home()/'Cvera-Recovery/ir04'
REMOTE='/opt/cvera/recovery/ir04'
KNOWN=pathlib.Path.home()/'.config/cvera/infrastructure/postgresql/production/ssh-known-hosts'
SSH=['ssh','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(KNOWN),'-o','ConnectTimeout=10','-i',str(pathlib.Path.home()/'.ssh/id_ed25519'),'root@137.184.224.228']
def sha(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''):h.update(b)
 return h.hexdigest()
def main():
 os.umask(0o077);ROOT.mkdir(mode=0o700,exist_ok=True)
 if ROOT.is_symlink() or ROOT.stat().st_mode&0o077:raise RuntimeError('unsafe receiver directory')
 if shutil.disk_usage(ROOT).free<1024**3:raise RuntimeError('insufficient receiver disk headroom')
 with (ROOT/'pull.lock').open('a') as lock:
  try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:return
  inv=subprocess.run(SSH+['python3 '+REMOTE+'/recurring-recovery.py --config '+REMOTE+'/config.json inventory'],capture_output=True,timeout=40,check=True)
  records=json.loads(inv.stdout)
  if not records:raise RuntimeError('no remote checkpoint')
  # Download all still-retained complete checkpoints; local retention is deliberate.
  for r in records:
   ident=r['id']
   if not re.fullmatch(r'\d{8}T\d{6}Z-[0-9a-f]{8}',ident) or set(r['artifacts'])!={'cluster.tar.gz.cms','service-config.tar.gz.cms'}:raise RuntimeError('invalid manifest')
   folder=ROOT/'backups'/ident;folder.mkdir(parents=True,exist_ok=True,mode=0o700)
   if folder.is_symlink():raise RuntimeError('unsafe artifact directory')
   for name,v in r['artifacts'].items():
    dest=folder/name
    if dest.is_symlink():raise RuntimeError('unsafe artifact path')
    if not dest.exists() or sha(dest)!=v['sha256']:
     if not 0<v['bytes']<512*1024**2:raise RuntimeError('artifact size outside bound')
     partial=dest.with_suffix('.partial')
     fd=os.open(partial,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
     with os.fdopen(fd,'wb') as f:
      subprocess.run(SSH+['cat '+REMOTE+'/backups/'+ident+'/'+name],stdout=f,stderr=subprocess.DEVNULL,timeout=180,check=True);f.flush();os.fsync(f.fileno())
     if partial.stat().st_size!=v['bytes'] or sha(partial)!=v['sha256']:raise RuntimeError('transfer integrity failure')
     os.replace(partial,dest)
   temp=folder/'receipt.tmp';temp.write_text(json.dumps(r));os.replace(temp,folder/'receipt.json')
  spec=importlib.util.spec_from_file_location('retention',pathlib.Path(__file__).with_name('recurring-recovery.py'));retention=importlib.util.module_from_spec(spec);spec.loader.exec_module(retention);retention.prune(ROOT)
  newest=records[-1];age=(datetime.datetime.now(datetime.timezone.utc)-datetime.datetime.fromisoformat(newest['ended_at'])).total_seconds()
  status={'received_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'id':newest['id'],'source_checkpoint_age_seconds':round(age,1),'healthy':0<=age<=900,'ciphertext_integrity':True,'RPO_demonstrated':False,'limitation':'Receiver requires Mac awake, network and SSH; recovery point requires restore verification.'}
  (ROOT/'receiver-health.json').write_text(json.dumps(status,indent=2)+'\n');print(json.dumps(status))
  if not status['healthy']:raise RuntimeError('checkpoint exceeds recovery objective')
if __name__=='__main__':
 try:main()
 except Exception as e:print(json.dumps({'receiver_failed':type(e).__name__,'details':'private artifacts retained; no success asserted'}));sys.exit(1)
