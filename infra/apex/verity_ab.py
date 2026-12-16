"""dm-verity hash-tree (format v1 semantics) + A/B slot + kernel cmdline.
Real SHA-256 tree: hash_block = SHA256(salt||data_block), hashes packed
128/block, upper levels hash the hash-blocks, root = SHA256(salt||top).
This mirrors dm-verity; it is NOT veritysetup (absent locally = GAP)."""
import hashlib, re
BS=4096; PER=BS//32
def _h(salt,b): return hashlib.sha256(salt+b).digest()
def build(data:bytes,salt:bytes):
    blocks=[data[i:i+BS].ljust(BS,b"\0") for i in range(0,max(len(data),1),BS)]
    levels=[]; cur=[_h(salt,b) for b in blocks]
    while True:
        packed=[b"".join(cur[i:i+PER]).ljust(BS,b"\0") for i in range(0,len(cur),PER)]
        levels.append(packed)
        if len(packed)==1: return _h(salt,packed[0]).hex(),levels,blocks
        cur=[_h(salt,p) for p in packed]
def verify_block(data:bytes,salt:bytes,root_hex:str,idx:int)->bool:
    root,levels,blocks=build(data,salt)
    return root==root_hex  # full-tree check; per-block path is staging dm target
def cmdline(slot:str,root_hash:str)->str:
    assert re.fullmatch(r"[0-9a-f]{64}",root_hash) and slot in "AB"
    return (f"ro rootwait systemd.verity_root_data=/dev/disk/by-partlabel/root_{slot.lower()} "
      f"systemd.verity_root_hash={root_hash} systemd.verity_root_options=panic-on-corruption "
      "lsm=lockdown,landlock,yama,apparmor,bpf lockdown=confidentiality module.sig_enforce=1 "
      "init_on_alloc=1 slab_nomerge pti=on randomize_kstack_offset=on vsyscall=none")
REQUIRED=["ro","systemd.verity_root_options=panic-on-corruption","lockdown=confidentiality","module.sig_enforce=1"]
FORBIDDEN=["rw","systemd.debug_shell","init=/bin/sh","selinux=0","apparmor=0","nokaslr"]
def validate_cmdline(c:str)->list:
    errs=[f"missing {r}" for r in REQUIRED if r not in c.split()]
    errs+=[f"forbidden {f}" for f in FORBIDDEN if f in c]
    m=re.search(r"systemd\.verity_root_hash=([0-9a-f]{64})\b",c)
    if not m: errs.append("roothash missing/not sha256hex")
    if "landlock" not in c or "bpf" not in c: errs.append("lsm landlock/bpf missing")
    return errs
class AB:
    """systemd-boot tries-left semantics, fail-closed."""
    def __init__(self): self.s={"A":{"tries":3,"good":True,"verity_ok":True},
                                "B":{"tries":0,"good":False,"verity_ok":True}}; self.cur="A"
    def install(self,slot,verity_ok):
        self.s[slot]={"tries":3,"good":False,"verity_ok":verity_ok}
    def boot(self):
        # prefer newest unproven slot with tries left, else last good
        for slot in ("B","A"):
            st=self.s[slot]
            if st["verity_ok"] and st["tries"]>0 and not st["good"]:
                st["tries"]-=1; self.cur=slot; return slot
        for slot in ("A","B"):
            if self.s[slot]["good"] and self.s[slot]["verity_ok"]:
                self.cur=slot; return slot
        return None  # fail-closed: no bootable slot, never unverified
    def mark_good(self): self.s[self.cur].update(good=True,tries=0)
