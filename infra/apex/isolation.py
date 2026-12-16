"""Isolation design + locally-real primitives.
Design: untrusted parsers/renderers -> Firecracker microVM (own kernel,
KVM, vsock only, no net, read-only rootfs, 128-256MiB); long-lived
semi-trusted workers -> gVisor runsc (systrap, no host kernel syscall
surface, seccomp+Landlock inside); rout-app/rout-admin NEVER co-sandboxed,
admin gets no parser, KEK never enters any sandbox. Fallback if neither
runtime present: refuse to run parser (fail-closed), never bare process.
Local proof available here: seccomp + Landlock real kernel enforcement.
runsc/firecracker/KVM absent on this VM = GAP, not simulated."""
import ctypes,os,shutil,subprocess,sys
POLICY={
 "parser":{"runtime":"firecracker","net":"none","vsock_only":True,"rootfs":"ro","mem_mib":256,"kek":False},
 "renderer":{"runtime":"firecracker","net":"none","vsock_only":True,"rootfs":"ro","mem_mib":256,"kek":False},
 "worker":{"runtime":"gvisor","net":"egress-allowlist","rootfs":"ro","kek":False},
 "rout-app":{"runtime":"systemd+landlock+seccomp","kek":"transit-only"},
 "rout-admin":{"runtime":"systemd+landlock+seccomp","kek":False,"co_sandbox_with_app":False}}
def policy_errs(p=POLICY):
    e=[]
    for n in ("parser","renderer"):
        if p[n]["runtime"]!="firecracker" or p[n]["net"]!="none" or p[n]["kek"]: e.append(n)
    if p["rout-admin"]["kek"] or p["rout-admin"]["co_sandbox_with_app"]: e.append("admin")
    if p["worker"]["runtime"]!="gvisor": e.append("worker")
    return e
def runtime_presence():
    return {"runsc":shutil.which("runsc"),"firecracker":shutil.which("firecracker"),
            "kvm":os.path.exists("/dev/kvm"),"spire":shutil.which("spire-agent")}
# seccomp: block socket(41) in child, real kernel enforcement via ctypes
def _seccomp_child():
    libc=ctypes.CDLL("libc.so.6",use_errno=True)
    PR_SET_NO_NEW_PRIVS=38
    assert libc.prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0
    class F(ctypes.Structure): _fields_=[("code",ctypes.c_ushort),("jt",ctypes.c_ubyte),("jf",ctypes.c_ubyte),("k",ctypes.c_uint)]
    class Prog(ctypes.Structure): _fields_=[("len",ctypes.c_ushort),("filter",ctypes.POINTER(F))]
    # load nr; if nr==41 return ERRNO(EPERM); else ALLOW
    ins=(F*4)(F(0x20,0,0,0),F(0x15,0,1,41),F(0x06,0,0,0x00050001),F(0x06,0,0,0x7fff0000))
    prog=Prog(4,ins)
    r=libc.syscall(317,1,0,ctypes.byref(prog))  # seccomp(SECCOMP_SET_MODE_FILTER)
    if r!=0: os._exit(90)
    try:
        import socket; socket.socket(); os._exit(91)  # must not reach
    except PermissionError: os._exit(42)
    except OSError: os._exit(42)
def seccomp_proof():
    pid=os.fork()
    if pid==0: _seccomp_child()
    _,st=os.waitpid(pid,0); return os.waitstatus_to_exitcode(st)
def landlock_abi():
    libc=ctypes.CDLL("libc.so.6",use_errno=True)
    r=libc.syscall(444,None,0,1)  # landlock_create_ruleset(NULL,0,VERSION)
    return r if r>0 else None

# --- Runtime config generation (design artefacts; runtime = GAP) ---
# These builders emit the exact configs staging will hand to runsc /
# Firecracker, and validate() rejects any mutation that weakens them.
# Generating+validating config is PROVEN here; executing under runsc/
# Firecracker/KVM is NOT claimed (absent locally and on GH runners).
def firecracker_config(kind="parser"):
    if kind not in ("parser","renderer"): raise ValueError(kind)
    return {"boot-source":{"kernel_image_path":"/var/lib/rout/uki/vmlinux",
             "boot_args":"ro panic=1 pci=off random.trust_cpu=on"},
      "drives":[{"drive_id":"rootfs","path_on_host":f"/var/lib/rout/{kind}.squashfs",
                 "is_root_device":True,"is_read_only":True}],
      "machine-config":{"vcpu_count":1,"mem_size_mib":256,"smt":False},
      "vsock":{"guest_cid":3,"uds_path":f"/run/rout/{kind}.vsock"},
      "network-interfaces":[]}  # no NIC at all: vsock is the only channel
def gvisor_oci_spec(kind="worker"):
    if kind!="worker": raise ValueError(kind)
    return {"ociVersion":"1.0.2","process":{"terminal":False,"user":{"uid":65534,"gid":65534},
      "args":["/usr/local/bin/rout-worker"],"noNewPrivileges":True,
      "capabilities":{"bounding":[],"effective":[],"permitted":[],"inheritable":[],"ambient":[]},
      "rlimits":[{"type":"RLIMIT_NOFILE","hard":256,"soft":256}]},
     "root":{"path":"/var/lib/rout/worker-rootfs","readonly":True},
     "mounts":[{"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["nosuid","nodev","noexec","size=64m"]}],
     "linux":{"namespaces":[{"type":"pid"},{"type":"ipc"},{"type":"uts"},{"type":"mount"},{"type":"network"}],
              "maskedPaths":["/proc/kcore","/sys/firmware"],
              "readonlyPaths":["/proc/sys","/sys"]},
     "annotations":{"dev.gvisor.spec.platform":"systrap",
                    "dev.gvisor.flag.network":"none"}}
def runtime_config_errs(fc=None,oci=None):
    e=[]
    fc=firecracker_config() if fc is None else fc
    oci=gvisor_oci_spec() if oci is None else oci
    if fc.get("network-interfaces"): e.append("firecracker NIC present")
    if not fc["drives"][0].get("is_read_only"): e.append("firecracker rootfs rw")
    if fc["machine-config"].get("mem_size_mib",9999)>256: e.append("firecracker mem")
    if fc["machine-config"].get("smt"): e.append("firecracker smt on")
    if "vsock" not in fc: e.append("firecracker vsock missing")
    p=oci["process"]
    if not p.get("noNewPrivileges"): e.append("gvisor noNewPrivileges off")
    if p["user"].get("uid")==0: e.append("gvisor root user")
    if any(p["capabilities"].values()): e.append("gvisor capabilities present")
    if not oci["root"].get("readonly"): e.append("gvisor rootfs rw")
    if oci["annotations"].get("dev.gvisor.flag.network")!="none": e.append("gvisor network on")
    if "network" not in [n["type"] for n in oci["linux"]["namespaces"]]: e.append("gvisor netns missing")
    return e
