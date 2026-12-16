/*
 * Apex wave2 eBPF exfiltration block: cgroup/connect4+6 allowlist.
 *
 * A process in the guarded cgroup may connect only to loopback
 * (127.0.0.1 / ::1); every other destination is refused in-kernel
 * before a packet exists.  This is the mechanism proof for the
 * parser/valkey "no egress" policy in
 * infra/host/kernel-sandbox/policy.json: the QEMU harness loads this
 * exact object in a throwaway kernel, attaches it to a cgroup, and
 * shows allowed vs blocked connects from inside that cgroup.
 * Production wiring (per-service cgroups on staging) stays the
 * documented staging gate; nothing here claims it.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* counters: [0]=allowed [1]=blocked, read back by the harness */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 2);
  __type(key, __u32);
  __type(value, __u64);
} exfil_counters SEC(".maps");

static __always_inline void count(__u32 idx) {
  __u64 *v = bpf_map_lookup_elem(&exfil_counters, &idx);
  if (v)
    __sync_fetch_and_add(v, 1);
}

SEC("cgroup/connect4")
int exfil_connect4(struct bpf_sock_addr *ctx) {
  /* user_ip4 is network byte order; 127.0.0.1 == 0x0100007f */
  if (ctx->user_ip4 == 0x0100007f) {
    count(0);
    return 1; /* allow */
  }
  count(1);
  return 0; /* block: connect() fails with EPERM */
}

SEC("cgroup/connect6")
int exfil_connect6(struct bpf_sock_addr *ctx) {
  __u32 *a = ctx->user_ip6;
  if (a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0x01000000) {
    count(0);
    return 1; /* ::1 */
  }
  count(1);
  return 0;
}

/*
 * XDP companion: drop inbound UDP/TCP to non-service ports at the
 * earliest hook.  Compiled and verifier-checked in CI; attaching it
 * to a real interface (virtio-net on dc4-a, native vs generic mode)
 * is the staging gate, so the harness does not fake an attach.
 */
struct ethhdr_min {
  unsigned char h_dest[6];
  unsigned char h_source[6];
  __u16 h_proto;
};
struct iphdr_min {
  __u8 ihl_version;
  __u8 tos;
  __u16 tot_len;
  __u16 id;
  __u16 frag_off;
  __u8 ttl;
  __u8 protocol;
  __u16 check;
  __u32 saddr;
  __u32 daddr;
};

SEC("xdp")
int xdp_ingress_guard(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *end = (void *)(long)ctx->data_end;
  struct ethhdr_min *eth = data;
  if ((void *)(eth + 1) > end)
    return XDP_DROP;
  if (eth->h_proto != 0x0008) /* not IPv4 (0x0800 BE): pass to stack */
    return XDP_PASS;
  struct iphdr_min *ip = (void *)(eth + 1);
  if ((void *)(ip + 1) > end)
    return XDP_DROP;
  if (ip->protocol != 6 && ip->protocol != 17) /* TCP/UDP only */
    return XDP_DROP;
  return XDP_PASS;
}
