#!/usr/bin/env python3
import hashlib,json,pathlib
root=pathlib.Path(__file__).resolve().parent.parent
files={}
for p in sorted(root.rglob('*')):
 if p.is_file() and p.name not in ('bundle-manifest.json','bundle-manifest.sigstore.json') and '__pycache__' not in p.parts and p.suffix != '.pyc':
  files[str(p.relative_to(root))]='sha256:'+hashlib.sha256(p.read_bytes()).hexdigest()
(root/'bundle-manifest.json').write_text(json.dumps({'schema':1,'files':files},indent=2)+'\n')
print(len(files))
