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
 * Everything not listed stays allowed by this LSM: it is a deny
 * layer on top of default-deny nftables/seccomp/Landlock, not a
 * replacement. A cgroup without an entry is unrestricted here,
 * which is why the loader fails closed when a service cgroup from
 * policy.json cannot be found: an unmapped service must not start.
 *
 * Build (CI and image pipeline, never on a production node):
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. \
 *         -c rout_lsm.bpf.c -o rout_lsm.bpf.o
 * Loading needs CONFIG_BPF_LSM=y and "bpf" in the lsm= kernel
 * command line; the loader checks both and refuses otherwise.
 * CI compiles and statically verifies this object; actually loading
 * an LSM needs a staging node with the production kernel command
 * line, which is the documented staging gate.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define DENY_CONNECT (1U << 0)
#define DENY_BIND (1U << 1)
#define DENY_MOUNT (1U << 2)
#define DENY_MODULE (1U << 3)
#define DENY_BPF (1U << 4)
#define DENY_PTRACE (1U << 5)

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 64);
  __type(key, __u64);   /* cgroup id */
  __type(value, __u32); /* deny flags */
} cgroup_policy SEC(".maps");

static __always_inline __u32 policy_flags(void) {
  __u64 cgid = bpf_get_current_cgroup_id();
  __u32 *flags = bpf_map_lookup_elem(&cgroup_policy, &cgid);
  return flags ? *flags : 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(rout_socket_connect, struct socket *sock,
             struct sockaddr *address, int addrlen) {
  if (policy_flags() & DENY_CONNECT)
    return -1; /* -EPERM */
  return 0;
}

SEC("lsm/socket_bind")
int BPF_PROG(rout_socket_bind, struct socket *sock,
             struct sockaddr *address, int addrlen) {
  if (policy_flags() & DENY_BIND)
    return -1;
  return 0;
}

SEC("lsm/sb_mount")
int BPF_PROG(rout_sb_mount, const char *dev_name, const struct path *path,
             const char *type, unsigned long flags, void *data) {
  if (policy_flags() & DENY_MOUNT)
    return -1;
  return 0;
}

SEC("lsm/kernel_load_data")
int BPF_PROG(rout_kernel_load_data, enum kernel_load_data_id id, bool contents) {
  if (policy_flags() & DENY_MODULE)
    return -1;
  return 0;
}

SEC("lsm/kernel_module_request")
int BPF_PROG(rout_kernel_module_request, char *kmod_name) {
  if (policy_flags() & DENY_MODULE)
    return -1;
  return 0;
}

SEC("lsm/bpf")
int BPF_PROG(rout_bpf, int cmd, union bpf_attr *attr, unsigned int size) {
  if (policy_flags() & DENY_BPF)
    return -1;
  return 0;
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(rout_ptrace_access_check, struct task_struct *child,
             unsigned int mode) {
  if (policy_flags() & DENY_PTRACE)
    return -1;
  return 0;
}
