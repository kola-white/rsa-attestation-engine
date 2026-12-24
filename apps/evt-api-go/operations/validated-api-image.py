#!/usr/bin/env python3
"""Reuse the exact scanned CI image; no production compilation or new service."""
import datetime,hashlib,json,os,pathlib,re,subprocess,sys
SIGNAL='/etc/cvera-om02-host-writer/ops-signal'
PROOF=pathlib.Path('/opt/cvera/operations/mcp03-continuity-20261223/recovery/managed-health.json')
def private(p,limit):
 st=p.lstat()
 if p.resolve()!=p or not p.is_file() or st.st_uid!=os.geteuid() or st.st_mode&0o077 or st.st_size>limit:raise ValueError('protected artifact required')
 return p
def validate(directory,sha):
 if not re.fullmatch('[a-f0-9]{40}',sha):raise ValueError('exact integrated source required')
 folder=pathlib.Path(directory)
 if not folder.is_absolute() or folder.resolve()!=folder or not folder.is_dir() or folder.stat().st_uid!=os.geteuid() or folder.stat().st_mode&0o077:raise ValueError('private artifact directory required')
 m=json.loads(private(folder/'manifest.json',16384).read_text())
 if set(m)!={'source_commit','image_id','archive_sha256','image_size_bytes','target'} or m['source_commit']!=sha or not re.fullmatch('sha256:[a-f0-9]{64}',m['image_id']) or not re.fullmatch('[a-f0-9]{64}',m['archive_sha256']) or m['target']!='linux/amd64' or type(m['image_size_bytes']) is not int or not 0<m['image_size_bytes']<=1<<30:raise ValueError('validated artifact metadata mismatch')
 archive=private(folder/'api-image.tar.gz',256<<20)
 digest=hashlib.sha256()
 with archive.open('rb') as f:
  for chunk in iter(lambda:f.read(1<<20),b''):digest.update(chunk)
 if digest.hexdigest()!=m['archive_sha256']:raise ValueError('archive integrity mismatch')
 return m,archive
def admit(extra_disk=0):
 # Reuse the already-installed native monitoring validator, without publication
 # or credential access. No duplicated interpretation of healthy/unavailable.
 st=PROOF.lstat()
 if PROOF.is_symlink() or not PROOF.is_file() or st.st_mode&0o077 or st.st_size>4096:raise ValueError('private native recovery observation required')
 before=PROOF.read_bytes()
 if len(before)>4096:raise ValueError('bounded native recovery observation required')
 for arguments,namespace,expected in [(['--recovery-health',str(PROOF)],'NorStar/CveraRecovery',{'Recovery'}),(['--host-reserves'],'NorStar/CveraHost',{'MemoryReserve','DiskReserve'})]:
  p=subprocess.run([SIGNAL,*arguments],capture_output=True,text=True,timeout=10,check=True)
  d=json.loads(p.stdout);data=d['MetricData']
  signals={x['Dimensions'][0]['Value'] for x in data}
  if d.get('Namespace')!=namespace or signals!=expected or len(data)!=len(expected) or any(x['MetricName']!='SignalState' or type(x['Value']) is not int or x['Value']!=0 for x in data):raise ValueError('production safeguards unavailable')
 # Reserve the existing 120-second operation budget inside the UNCHANGED
 # observation/backup thresholds; never refresh a source observation timestamp.
 if PROOF.read_bytes()!=before:raise ValueError('recovery observation changed during native validation')
 health=json.loads(before);now=datetime.datetime.now(datetime.timezone.utc)
 age=(now-datetime.datetime.fromisoformat(health['observed_at'].replace('Z','+00:00'))).total_seconds()
 if not 0<=age<=180 or health['age_seconds']+age+120>900:raise ValueError('full deployment budget not admitted')
 disk=os.statvfs('/')
 if disk.f_bavail*disk.f_frsize<(3<<30)+extra_disk:raise ValueError('image headroom unavailable')
def main():
 if sys.argv[1:]==['--admit']:
  admit();print('PRODUCTION_RECOVERY_AND_RESERVES_ADMITTED');return
 if len(sys.argv)!=4 or sys.argv[1]!='--load':raise ValueError('exact invocation required')
 m,archive=validate(sys.argv[2],sys.argv[3]);admit(m['image_size_bytes']+(64<<20))
 subprocess.run(['docker','load','--input',str(archive)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120)
 image=json.loads(subprocess.check_output(['docker','image','inspect',m['image_id']],text=True))[0]
 if image['Id']!=m['image_id'] or image['Architecture']!='amd64' or image['Os']!='linux':raise ValueError('loaded image mismatch')
 target=subprocess.check_output(['docker','inspect','--format','{{.Config.Image}}','evt-api-go-api-1'],text=True).strip()
 if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}',target):raise ValueError('existing API image target unavailable')
 subprocess.run(['docker','tag',m['image_id'],target],check=True)
 print(json.dumps({'validated_source':m['source_commit'],'loaded_image':m['image_id'],'existing_target':target,'production_compilation':False}))
if __name__=='__main__':
 try:main()
 except Exception:
  print('VALIDATED_API_IMAGE_OR_PRODUCTION_SAFEGUARDS_UNAVAILABLE',file=sys.stderr);sys.exit(1)
