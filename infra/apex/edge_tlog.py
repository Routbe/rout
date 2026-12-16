"""Edge rehearsal primitives: padding buckets, SRI, CAA/DANE desired-state
validation (offline; live DNS = GAP), RFC6962-style Merkle tlog + witness
equivocation detection with real Ed25519 checkpoint signatures (openssl)."""
import base64,hashlib,subprocess,os
BUCKETS=[512,1024,2048,4096,8192,16384,65536]
def pad(body:bytes)->bytes:
    for b in BUCKETS:
        if len(body)+4<=b: return len(body).to_bytes(4,"big")+body+b"\0"*(b-4-len(body))
    raise ValueError("oversize: split, never leak exact length above max bucket")
def unpad(p:bytes)->bytes:
    assert len(p) in BUCKETS; n=int.from_bytes(p[:4],"big"); assert p[4+n:]==b"\0"*(len(p)-4-n); return p[4:4+n]
def sri(data:bytes)->str: return "sha384-"+base64.b64encode(hashlib.sha384(data).digest()).decode()
def sri_ok(data:bytes,integrity:str)->bool: return integrity==sri(data)
def caa_ok(records)->list:
    errs=[]; joined=" ".join(records)
    if 'issue "' not in joined: errs.append("no issue")
    if 'issue ";"' in joined or "issuewild \";\"" in joined: pass
    if 'issuewild ";"' not in joined: errs.append("issuewild not denied")
    if "iodef" not in joined: errs.append("no iodef")
    if "accounturi=" not in joined: errs.append("no accounturi binding")
    if "validationmethods=" not in joined: errs.append("no validationmethods")
    return errs
def dane_tlsa(cert_pem:str)->str:  # 3 1 1: DANE-EE, SPKI, SHA-256
    der=subprocess.check_output(["openssl","x509","-in",cert_pem,"-pubkey","-noout"])
    spki=subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=der)
    return "3 1 1 "+hashlib.sha256(spki).hexdigest()
# --- Merkle log (RFC6962 leaf/node domain separation) ---
def leaf(d): return hashlib.sha256(b"\x00"+d).digest()
def node(l,r): return hashlib.sha256(b"\x01"+l+r).digest()
def root(hashes):
    if not hashes: return hashlib.sha256(b"").digest()
    if len(hashes)==1: return hashes[0]
    k=1<<(len(hashes)-1).bit_length()-1
    if k==len(hashes): k//=2
    return node(root(hashes[:k]),root(hashes[k:]))
class Log:
    def __init__(self): self.h=[]
    def append(self,d): self.h.append(leaf(d)); return len(self.h)-1
    def checkpoint(self): return (len(self.h),root(self.h).hex())
def sign(key_pem,msg:bytes)->bytes:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        open(f"{d}/msg","wb").write(msg)
        subprocess.check_call(["openssl","pkeyutl","-sign","-inkey",key_pem,"-rawin",
            "-in",f"{d}/msg","-out",f"{d}/sig"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return open(f"{d}/sig","rb").read()
def verify(pub_pem,msg:bytes,sig:bytes)->bool:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        open(f"{d}/msg","wb").write(msg); open(f"{d}/sig","wb").write(sig)
        p=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-inkey",pub_pem,
                          "-rawin","-in",f"{d}/msg","-sigfile",f"{d}/sig"],
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return p.returncode==0
def checkpoint_msg(size,root_hex): return f"rout.be/tlog\n{size}\n{root_hex}\n".encode()
def equivocation(cp1,cp2)->bool:
    """Same size, different root, both validly signed => split-view proof."""
    return cp1[0]==cp2[0] and cp1[1]!=cp2[1]

# --- Constant-length auth responses + SRI manifest ---
AUTH_BUCKET=4096
def pad_auth(body:bytes)->bytes:
    """Auth endpoints always emit exactly AUTH_BUCKET bytes regardless of
    success/failure body length, so response size cannot oracle account
    existence / credential validity. Oversize refuses (never truncates)."""
    if len(body)+4>AUTH_BUCKET: raise ValueError("auth body oversize")
    return len(body).to_bytes(4,"big")+body+b"\0"*(AUTH_BUCKET-4-len(body))
def sri_manifest(assets:dict)->dict:
    return {name:sri(data) for name,data in sorted(assets.items())}
def sri_manifest_errs(assets:dict,manifest:dict)->list:
    e=[]
    for name in sorted(set(assets)|set(manifest)):
        if name not in manifest: e.append(f"missing {name}")
        elif name not in assets: e.append(f"extra {name}")
        elif not sri_ok(assets[name],manifest[name]): e.append(f"tamper {name}")
    return e
