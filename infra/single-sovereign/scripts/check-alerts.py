#!/usr/bin/env python3
"""Fail (systemd OnFailure) on OOM/sealed/disk/RAM thresholds from sampler JSONL.

Disk thresholds match rout-pull's preflight: warn below 15GiB free
(prune territory), crit below 8GiB (applies abort). The old single
5GiB threshold warned only after gen27-style disk-full was already
unrecoverable by self-update. --min-disk-free-gib is the legacy
spelling and sets both thresholds (CI passes a small value).
"""
import argparse,json,pathlib,shutil,sys
p=argparse.ArgumentParser(); p.add_argument('--sampler',default='/var/log/rout/ram-sampler.jsonl'); p.add_argument('--min-available-mib',type=int,default=700); p.add_argument('--warn-disk-free-gib',type=float,default=15); p.add_argument('--crit-disk-free-gib',type=float,default=8); p.add_argument('--min-disk-free-gib',type=float,default=None); a=p.parse_args()
if a.min_disk_free_gib is not None: a.warn_disk_free_gib=a.crit_disk_free_gib=a.min_disk_free_gib
issues=[]
try: row=json.loads(pathlib.Path(a.sampler).read_text().splitlines()[-1])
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
