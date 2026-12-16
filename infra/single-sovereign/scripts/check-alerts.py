#!/usr/bin/env python3
"""Fail (systemd OnFailure) on OOM/sealed/disk/RAM thresholds from sampler JSONL."""
import argparse,json,pathlib,shutil,sys
p=argparse.ArgumentParser(); p.add_argument('--sampler',default='/var/log/rout/ram-sampler.jsonl'); p.add_argument('--min-available-mib',type=int,default=700); p.add_argument('--min-disk-free-gib',type=float,default=5); a=p.parse_args()
issues=[]
try: row=json.loads(pathlib.Path(a.sampler).read_text().splitlines()[-1])
except Exception: issues.append('sampler_missing'); row={}
avail=row.get('meminfo_kib',{}).get('MemAvailable',0)/1024
if avail and avail<a.min_available_mib: issues.append(f'mem_available_{avail:.0f}mib')
for name,cg in row.get('cgroups',{}).items():
 ev=cg.get('memory.events') or {}
 if int(ev.get('oom_kill',0) or 0)>0: issues.append(f'{name}_oom_kill')
if shutil.disk_usage('/').free < a.min_disk_free_gib*1024**3: issues.append('disk_low')
print(' '.join(issues) if issues else 'alerts_ok')
sys.exit(1 if issues else 0)
