#!/usr/bin/env python3
"""10s RAM/PSI/cgroup sampler for the 24-48h soak. JSONL, no IPs/secrets."""
import argparse, json, os, pathlib, time
def kv(path):
 d={}
 try:
  for line in pathlib.Path(path).read_text().splitlines():
   p=line.split(); 
   if len(p)>=2: d[p[0].rstrip(':')]=p[1]
 except OSError: pass
 return d
def sample(cgroups):
 mem=kv('/proc/meminfo'); psi={}
 for n in ('cpu','memory','io'):
  try: psi[n]=pathlib.Path(f'/proc/pressure/{n}').read_text().strip().splitlines()
  except OSError: psi[n]=[]
 cg={}
 for name,path in cgroups.items():
  cg[name]={k:kv(f'{path}/{k}') if k=='memory.events' else (pathlib.Path(f'{path}/{k}').read_text().strip() if pathlib.Path(f'{path}/{k}').exists() else None) for k in ('memory.current','memory.peak','memory.max','memory.swap.current','memory.swap.max','memory.events')}
 pss={}
 for proc in pathlib.Path('/proc').glob('[0-9]*'):
  try:
   comm=(proc/'comm').read_text().strip(); roll=(proc/'smaps_rollup').read_text()
   val=next((int(x.split()[1])*1024 for x in roll.splitlines() if x.startswith('Pss:')),0)
   pss[comm]=pss.get(comm,0)+val
  except (OSError,ValueError,StopIteration): pass
 return {'ts':time.time(),'meminfo_kib':{k:int(mem[k]) for k in ('MemTotal','MemAvailable','SwapTotal','SwapFree','Committed_AS') if k in mem},'psi':psi,'cgroups':cg,'pss_bytes_by_comm':dict(sorted(pss.items(),key=lambda x:-x[1])[:20])}
def rotate(out,max_bytes,keep):
 # Self-rotation: 10s JSONL append-only forever is ~8640 rows/day
 # with no cap. At max_bytes, shift .1..keep and start fresh;
 # check-alerts reads the last line of the current file, unaffected.
 try:
  if out.stat().st_size<max_bytes: return
 except OSError: return
 for i in range(keep,0,-1):
  src=pathlib.Path(f'{out}.{i-1}') if i>1 else out
  dst=pathlib.Path(f'{out}.{i}')
  try: src.replace(dst)
  except OSError: pass
def main():
 a=argparse.ArgumentParser(); a.add_argument('--output',default='/var/log/rout/ram-sampler.jsonl'); a.add_argument('--interval',type=float,default=10); a.add_argument('--once',action='store_true'); a.add_argument('--marker',default=''); a.add_argument('--max-bytes',type=int,default=50_000_000); a.add_argument('--keep',type=int,default=7); args=a.parse_args()
 cgroups={}
 for item in os.environ.get('ROUT_CGROUPS','rout=/sys/fs/cgroup/system.slice/rout-single.service').split(','):
  if '=' in item: k,v=item.split('=',1); cgroups[k]=v
 out=pathlib.Path(args.output); out.parent.mkdir(parents=True,exist_ok=True)
 while True:
  rotate(out,args.max_bytes,args.keep)
  row=sample(cgroups); row['marker']=args.marker
  with out.open('a') as f: f.write(json.dumps(row,separators=(',',':'))+'\n')
  if args.once: break
  time.sleep(args.interval)
if __name__=='__main__': main()
