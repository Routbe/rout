#!/usr/bin/env python3
"""Fail (systemd OnFailure) on OOM/sealed/disk/RAM thresholds from sampler JSONL.

Disk thresholds match rout-pull's preflight: warn below 15GiB free
(prune territory), crit below 8GiB (applies abort). The old single
5GiB threshold warned only after gen27-style disk-full was already
unrecoverable by self-update. --min-disk-free-gib is the legacy
spelling and sets both thresholds (CI passes a small value).

Only the sampler's last row is read, via a bounded tail-read (64KiB,
expanding x4, capped at 1MiB): the JSONL grows to 50MB before rotation,
and reading it whole OOM-killed this check inside its 64M cgroup every
minute. A missing file, empty file, invalid or non-object last row, a
trailing blank line, or a last row larger than the cap all fail closed
as sampler_missing, exactly like the old whole-file read did for the
first four; earlier rows are never read.
"""
import argparse,json,os,shutil,sys

def last_sampler_row(path):
 size=os.path.getsize(path)
 if size==0: raise ValueError('empty sampler')
 window=65536
 while True:
  start=max(0,size-window)
  with open(path,'rb') as f:
   f.seek(start); data=f.read(size-start)
  body=data
  if body.endswith(b'\n'): body=body[:-1]
  if body.endswith(b'\r'): body=body[:-1]
  cut=max(body.rfind(b'\n'),body.rfind(b'\r'))
  if cut>=0 or start==0:
   row=json.loads(body[cut+1:])
   if not isinstance(row,dict): raise ValueError('sampler row not an object')
   return row
  if window>=1048576: raise ValueError('sampler last row over 1MiB cap')
  window=min(window*4,1048576)
p=argparse.ArgumentParser(); p.add_argument('--sampler',default='/var/log/rout/ram-sampler.jsonl'); p.add_argument('--min-available-mib',type=int,default=700); p.add_argument('--warn-disk-free-gib',type=float,default=15); p.add_argument('--crit-disk-free-gib',type=float,default=8); p.add_argument('--min-disk-free-gib',type=float,default=None); a=p.parse_args()
if a.min_disk_free_gib is not None: a.warn_disk_free_gib=a.crit_disk_free_gib=a.min_disk_free_gib
issues=[]
try: row=last_sampler_row(a.sampler)
except Exception: issues.append('sampler_missing'); row={}
avail=row.get('meminfo_kib',{}).get('MemAvailable',0)/1024
if avail and avail<a.min_available_mib: issues.append(f'mem_available_{avail:.0f}mib')
for name,cg in row.get('cgroups',{}).items():
 ev=cg.get('memory.events') or {}
 if int(ev.get('oom_kill',0) or 0)>0: issues.append(f'{name}_oom_kill')
free_gib=shutil.disk_usage('/').free/1024**3
if free_gib<a.crit_disk_free_gib: issues.append(f'disk_crit_{free_gib:.1f}gib')
elif free_gib<a.warn_disk_free_gib: issues.append(f'disk_warn_{free_gib:.1f}gib')
print(' '.join(issues) if issues else 'alerts_ok')
sys.exit(1 if issues else 0)
