#!/usr/bin/env python3
import hashlib,json,pathlib,sys
root=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else '.')
m=json.loads((root/'bundle-manifest.json').read_text())
for rel,digest in m['files'].items():
 data=(root/rel).read_bytes(); got='sha256:'+hashlib.sha256(data).hexdigest()
 if got!=digest: raise SystemExit(f'digest mismatch {rel}')
print('bundle_verified',len(m['files']))
