/*
 * ROUT eBPF LSM policy: the kernel layer under systemd seccomp,
 * Landlock and nftables.
 *
 * Model: the loader (load-rout-lsm.sh) writes one entry per service
 * cgroup into cgroup_policy with the flag set from ../policy.json.
 * Hooks then deny, for those cgroups only:
 *
 *   DENY_CONNECT  socket_connect        (parser, valkey: no egress)
 *   DENY_BIND     socket_bind           (parser: no listening)
 *   DENY_MOUNT    sb_mount              (every service)
 *   DENY_MODULE   kernel_load_data / kernel_module_request
 *   DENY_BPF      bpf syscall hook      (only the root loader loads)
 *   DENY_PTRACE   ptrace_access_check   (no cross-service tracing)
 *
 * Protected targets (Exit F): services marked "protected" in
 * policy.json (openbao, rout-app, rout-admin) are additionally
 * defended from the target side. Their cgroups go into
 * protected_cgroups and their thread-group ids into
 * protected_tgids; then:
 *
 *   ptrace_access_check denies ANY tracer whose thread group is not
 *   the target itself, in both PTRACE_MODE_ATTACH and
 *   PTRACE_MODE_READ. That includes uid 0 and CAP_SYS_PTRACE
 *   holders: __ptrace_may_access() calls the LSM hook on the
 *   capability path too, so root on the node still cannot attach to
 *   OpenBao or read its memory through /proc/<pid>/mem, maps,
 *   smaps or environ (all of which gate on ptrace_may_access).
 *   Yama ptrace_scope=2 and ProtectProc=invisible stay as the
 *   layers underneath; this hook is the one that binds root.
 *
 *   file_open denies opening procfs mem/maps/smaps/environ of a
 *   protected tgid by any other thread group, as a second wall if a
 *   future kernel path reaches those files without the ptrace
 *   check. The tgid map is populated by the loader from
 *   cgroup.procs and refreshed on service start; the cgroup-based
 *   ptrace hook above is the primary, race-free defence and does
 *   not depend on tgid freshness.
 *
 * Break-glass consequence, deliberate: debugging a protected
 * service with strace/gdb//proc from a root shell is impossible
 * while this LSM is loaded. Diagnosis uses the service's own logs,
 * metrics and health endpoints, or a reviewed LSM unload in a
 * maintenance window with the service stopped and its secrets
 * sealed. There is no per-operator exemption flag to social-engineer.
 *
 * Everything not listed stays allowed by this LSM: it is a deny
 * layer on top of default-deny nftables/seccomp/Landlock, not a
 * replacement. A cgroup without an entry is unrestricted here,
 * which is why the loader fails closed when a service cgroup from
 * policy.json cannot be found: an unmapped service must not start.
 * A protected service whose cgroup or tgids cannot be registered
 * likewise refuses to start.
 *
 * Build (CI and image pipeline, never on a production node):
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. \
 *         -c rout_lsm.bpf.c -o rout_lsm.bpf.o
 * Loading needs CONFIG_BPF_LSM=y and "bpf" in the lsm= kernel
 * command line; the loader checks both and refuses otherwise.
 * CI compiles and statically verifies this object; actually loading
 * an LSM needs a staging node with the production kernel command
 * line, which is the documented staging gate. The staging proof
 * must include, as root: ptrace attach to openbao/rout-app refused,
 * /proc/<pid>/mem and environ refused, same-thread-group access
 * still working, and an unprotected service still traceable by its
 * owner (the deny is scoped, not a global ptrace ban).
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define DENY_CONNECT (1U << 0)
#define DENY_BIND (1U << 1)
#define DENY_MOUNT (1U << 2)
#define DENY_MODULE (1U << 3)
#define DENY_BPF (1U << 4)
#define DENY_PTRACE (1U << 5)

#define PROC_SUPER_MAGIC 0x9fa0

/* LSM verdicts must be provably in [-4095, 0] for the verifier.
 * A plain `if (cond) return -1; return 0;` is optimised by clang
 * into arithmetic on the condition (e.g. -(flags & 1)), whose
 * range the verifier cannot prove, and the program is rejected
 * at load time (found by the QEMU verifier gate, verify_bpf.c).
 * The barrier keeps the branch a branch. */
#define DENY_IF(cond)                                                          \
  do {                                                                         \
    if (cond) {                                                                \
      int __ret = -1; /* -EPERM */                                             \
      asm volatile("" : "+r"(__ret));                                          \
      return __ret;                                                            \
    }                                                                          \
  } while (0)

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 64);
  __type(key, __u64);   /* cgroup id */
  __type(value, __u32); /* deny flags */
} cgroup_policy SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 64);
  __type(key, __u64);   /* protected service cgroup id */
  __type(value, __u32); /* 1 = protected target */
} protected_cgroups SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u32);   /* protected thread-group id */
  __type(value, __u32); /* 1 = protected target */
} protected_tgids SEC(".maps");

static __always_inline __u32 policy_flags(void) {
  __u64 cgid = bpf_get_current_cgroup_id();
  __u32 *flags = bpf_map_lookup_elem(&cgroup_policy, &cgid);
  return flags ? *flags : 0;
}

/* Cgroup id of an arbitrary task, CO-RE: task -> css_set ->
 * default cgroup -> kernfs node id. This is the same id
 * bpf_get_current_cgroup_id() returns for the current task and the
 * same inode number the loader reads from /sys/fs/cgroup. */
static __always_inline __u64 task_cgroup_id(struct task_struct *task) {
  return BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
}

static __always_inline int task_is_protected(struct task_struct *task) {
  __u64 cgid = task_cgroup_id(task);
  if (!cgid)
    return 0;
  return bpf_map_lookup_elem(&protected_cgroups, &cgid) != NULL;
}

SEC("lsm/socket_connect")
int BPF_PROG(rout_socket_connect, struct socket *sock,
             struct sockaddr *address, int addrlen) {
  DENY_IF(policy_flags() & DENY_CONNECT);
  return 0;
}

SEC("lsm/socket_bind")
int BPF_PROG(rout_socket_bind, struct socket *sock,
             struct sockaddr *address, int addrlen) {
  DENY_IF(policy_flags() & DENY_BIND);
  return 0;
}

SEC("lsm/sb_mount")
int BPF_PROG(rout_sb_mount, const char *dev_name, const struct path *path,
             const char *type, unsigned long flags, void *data) {
  DENY_IF(policy_flags() & DENY_MOUNT);
  return 0;
}

SEC("lsm/kernel_load_data")
int BPF_PROG(rout_kernel_load_data, enum kernel_load_data_id id, bool contents) {
  DENY_IF(policy_flags() & DENY_MODULE);
  return 0;
}

SEC("lsm/kernel_module_request")
int BPF_PROG(rout_kernel_module_request, char *kmod_name) {
  DENY_IF(policy_flags() & DENY_MODULE);
  return 0;
}

SEC("lsm/bpf")
int BPF_PROG(rout_bpf, int cmd, union bpf_attr *attr, unsigned int size) {
  DENY_IF(policy_flags() & DENY_BPF);
  return 0;
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(rout_ptrace_access_check, struct task_struct *child,
             unsigned int mode) {
  /* Target-side protection first: a protected service (OpenBao,
   * app, admin) cannot be traced or /proc-read by any other thread
   * group, root and CAP_SYS_PTRACE included. Same thread group
   * (the service inspecting itself) stays allowed. */
  __u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  __u32 target_tgid = (__u32)BPF_CORE_READ(child, tgid);
  DENY_IF(self_tgid != target_tgid && task_is_protected(child));
  /* Tracer-side policy: confined services trace nobody. */
  DENY_IF(policy_flags() & DENY_PTRACE);
  return 0;
}

static __always_inline int name_is_sensitive_proc_file(const char *name,
                                                       __u32 len) {
  /* mem, maps, smaps, environ: the files that disclose process
   * memory layout, contents or environment secrets. */
  char buf[8] = {};
  if (len == 0 || len > 7)
    return 0;
  if (bpf_probe_read_kernel_str(buf, sizeof(buf), name) < 0)
    return 0;
  if (len == 3 && buf[0] == 'm' && buf[1] == 'e' && buf[2] == 'm')
    return 1;
  if (len == 4 && buf[0] == 'm' && buf[1] == 'a' && buf[2] == 'p' &&
      buf[3] == 's')
    return 1;
  if (len == 5 && buf[0] == 's' && buf[1] == 'm' && buf[2] == 'a' &&
      buf[3] == 'p' && buf[4] == 's')
    return 1;
  if (len == 7 && buf[0] == 'e' && buf[1] == 'n' && buf[2] == 'v' &&
      buf[3] == 'i' && buf[4] == 'r' && buf[5] == 'o' && buf[6] == 'n')
    return 1;
  return 0;
}

/* Parse a procfs parent directory name ("<pid>") to a tgid.
 * Returns 0 when the name is not a plain decimal pid. */
static __always_inline __u32 parse_pid_name(const char *name, __u32 len) {
  char buf[12] = {};
  if (len == 0 || len > 10)
    return 0;
  if (bpf_probe_read_kernel_str(buf, sizeof(buf), name) < 0)
    return 0;
  __u32 pid = 0;
#pragma unroll
  for (int i = 0; i < 10; i++) {
    if ((__u32)i >= len)
      break;
    char c = buf[i];
    if (c < '0' || c > '9')
      return 0;
    pid = pid * 10 + (__u32)(c - '0');
  }
  return pid;
}

SEC("lsm/file_open")
int BPF_PROG(rout_file_open, struct file *file) {
  struct inode *inode = BPF_CORE_READ(file, f_inode);
  if (!inode)
    return 0;
  __u64 magic = BPF_CORE_READ(inode, i_sb, s_magic);
  if (magic != PROC_SUPER_MAGIC)
    return 0;
  struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
  if (!dentry)
    return 0;
  const char *name = BPF_CORE_READ(dentry, d_name.name);
  __u32 name_len = BPF_CORE_READ(dentry, d_name.len);
  if (!name_is_sensitive_proc_file(name, name_len))
    return 0;
  struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
  if (!parent)
    return 0;
  const char *parent_name = BPF_CORE_READ(parent, d_name.name);
  __u32 parent_len = BPF_CORE_READ(parent, d_name.len);
  __u32 target_tgid = parse_pid_name(parent_name, parent_len);
  if (!target_tgid)
    return 0;
  __u32 self_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  if (self_tgid == target_tgid)
    return 0;
  DENY_IF(bpf_map_lookup_elem(&protected_tgids, &target_tgid));
  return 0;
}
