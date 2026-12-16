/*
 * Apex wave3 XDP ingress guard (staging-prep): earliest-hook
 * port allowlist in front of Envoy. TCP only to 443/8443,
 * UDP only to 443 (QUIC), ICMP pass (PMTU), everything else
 * IPv4 dropped with counters. IPv6 passes to the stack in
 * this prep version (named GAP: dual-stack parsing is a
 * staging decision, fail-closed IPv6 is the production
 * direction in infra/edge).
 *
 * The QEMU harness attaches this exact object as generic XDP
 * on loopback and proves allowed vs dropped connects plus
 * counter movement. Native-mode attach on virtio-net (dc4-a)
 * remains the staging gate; nothing here claims it.
 * Loopback generic XDP sees the IP header directly (no
 * Ethernet), a real NIC sees Ethernet first: both framings
 * are parsed, anything unparseable IPv4-shaped is dropped.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* counters: [0]=pass [1]=drop */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 2);
  __type(key, __u32);
  __type(value, __u64);
} xdp_counters SEC(".maps");

static __always_inline void count(__u32 idx) {
  __u64 *v = bpf_map_lookup_elem(&xdp_counters, &idx);
  if (v)
    __sync_fetch_and_add(v, 1);
}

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
struct l4hdr_min {
  __u16 sport;
  __u16 dport;
};

static __always_inline int guard_ipv4(void *ip_start, void *end) {
  struct iphdr_min *ip = ip_start;
  if ((void *)(ip + 1) > end)
    return XDP_DROP;
  if ((ip->ihl_version >> 4) != 4)
    return XDP_DROP;
  __u32 ihl = (ip->ihl_version & 0x0f) * 4;
  if (ihl < 20)
    return XDP_DROP;
  if (ip->protocol == 1) /* ICMP: PMTU/diagnostics */
    return XDP_PASS;
  if (ip->protocol != 6 && ip->protocol != 17)
    return XDP_DROP;
  struct l4hdr_min *l4 = (void *)((char *)ip_start + ihl);
  if ((void *)(l4 + 1) > end)
    return XDP_DROP;
  __u16 dport = __builtin_bswap16(l4->dport);
  if (ip->protocol == 6 && (dport == 443 || dport == 8443))
    return XDP_PASS;
  if (ip->protocol == 17 && dport == 443)
    return XDP_PASS;
  /* Replies to outbound connections (ephemeral destination,
   * service source) must pass or the guard breaks return
   * traffic on a real NIC; on loopback both directions are
   * seen, which is exactly what the harness exercises. */
  __u16 sport = __builtin_bswap16(l4->sport);
  if (sport == 443 || sport == 8443)
    return XDP_PASS;
  return XDP_DROP;
}

SEC("xdp")
int xdp_ingress_guard(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *end = (void *)(long)ctx->data_end;
  int verdict;
  struct ethhdr_min *eth = data;
  if ((void *)(eth + 1) <= end && eth->h_proto == 0x0008) {
    verdict = guard_ipv4((void *)(eth + 1), end); /* IPv4 ethertype BE */
  } else if ((void *)(eth + 1) <= end && eth->h_proto == 0xdd86) {
    verdict = XDP_PASS; /* IPv6: staging GAP, see header */
  } else {
    /* Loopback generic XDP: IP header at data. */
    __u8 *first = data;
    if ((void *)(first + 1) > end) {
      verdict = XDP_DROP;
    } else if ((*first >> 4) == 4) {
      verdict = guard_ipv4(data, end);
    } else if ((*first >> 4) == 6) {
      verdict = XDP_PASS;
    } else {
      verdict = XDP_DROP;
    }
  }
  count(verdict == XDP_PASS ? 0 : 1);
  return verdict;
}
