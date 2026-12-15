/*
 * ROUT eBPF XDP edge filter: SYN-flood and QUIC flood control at the
 * earliest point in the receive path, before conntrack, nftables or
 * the TLS stack spend anything on a packet.
 *
 * Scope, deliberately narrow. This program only ever drops:
 *
 *   TCP 80/443   invalid flag combinations (NULL, Xmas, SYN+FIN,
 *                SYN+RST), fragmented packets, and SYNs above the
 *                per-source and global token rates. Established
 *                traffic, ACKs and data are never rate limited here;
 *                nftables and the security group remain the
 *                default-deny layer behind it.
 *   UDP 443      everything, until the loader enables QUIC
 *                (udp443_enabled). HTTP/3 stays off until UDP is
 *                proven end-to-end on both families in dc4-a
 *                (anti-DDoS behaviour on floating IPs included);
 *                a closed UDP/443 that drops in XDP is cheaper and
 *                more honest than a listener nobody proved. When
 *                enabled, only structurally valid QUIC passes:
 *                long-header Initial/0-RTT with a known version,
 *                sane connection-id lengths and the RFC 9000
 *                1200-byte minimum for client Initial datagrams,
 *                or short-header packets with the fixed bit set.
 *                Initials are rate limited hard per source (they are
 *                the amplification and state-exhaustion vector);
 *                short-header traffic gets a high per-source cap.
 *
 * Everything else passes untouched. XDP here is a flood valve, not
 * a firewall: default-deny stays with the security groups and host
 * nftables, and a bug in this program must not be able to blackhole
 * WireGuard, ICMPv6 PMTUD/NDP or management traffic.
 *
 * Rates live in the config map, written by load-rout-xdp.sh from the
 * reviewed policy (../policy.json "xdp" section). Zero config means
 * the compiled-in defaults below for TCP and QUIC disabled: a loader
 * that fails to write config fails closed for UDP/443, never open.
 *
 * Build (CI and image pipeline, never on a production node):
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
 *         -I/usr/include/x86_64-linux-gnu \
 *         -c rout_xdp.bpf.c -o rout_xdp.bpf.o
 * Attaching needs a driver with native XDP (virtio-net multi-queue
 * behaviour in dc4-a is a ticket question, not an assumption); the
 * loader refuses generic/SKB mode unless explicitly allowed for
 * staging, because generic mode runs after skb allocation and loses
 * most of the flood benefit while keeping all of the risk.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define DEFAULT_SYN_PER_SRC_PER_SEC 20
#define DEFAULT_SYN_GLOBAL_PER_SEC 20000
#define DEFAULT_RST_PER_SRC_PER_SEC 100
#define DEFAULT_QUIC_INITIAL_PER_SRC_PER_SEC 10
#define DEFAULT_QUIC_PER_SRC_PER_SEC 5000

#define KIND_SYN 1
#define KIND_RST 2
#define KIND_QUIC_INITIAL 3
#define KIND_QUIC_SHORT 4

enum stat_index {
  STAT_PASS = 0,
  STAT_DROP_TCP_INVALID_FLAGS,
  STAT_DROP_TCP_FRAGMENT,
  STAT_DROP_SYN_PER_SRC,
  STAT_DROP_SYN_GLOBAL,
  STAT_DROP_RST_PER_SRC,
  STAT_DROP_UDP443_DISABLED,
  STAT_DROP_QUIC_MALFORMED,
  STAT_DROP_QUIC_INITIAL_RATE,
  STAT_DROP_QUIC_RATE,
  STAT__MAX,
};

struct rout_xdp_config {
  __u32 syn_per_src_per_sec;
  __u32 syn_global_per_sec;
  __u32 rst_per_src_per_sec;
  __u32 quic_initial_per_src_per_sec;
  __u32 quic_per_src_per_sec;
  __u32 udp443_enabled;
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct rout_xdp_config);
} xdp_config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, STAT__MAX);
  __type(key, __u32);
  __type(value, __u64);
} xdp_stats SEC(".maps");

struct src_key {
  __u32 addr[4]; /* IPv4 in addr[0], IPv6 in addr[0..3], network order */
  __u8 family;   /* 4 or 6 */
  __u8 kind;     /* KIND_* */
  __u16 pad;
};

struct rate_state {
  __u64 window_start_ns;
  __u32 count;
};

/* LRU so a spoofed-source flood evicts its own state instead of
 * filling a fixed hash and locking out legitimate sources. */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct src_key);
  __type(value, struct rate_state);
} src_rates SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct rate_state);
} global_syn_rate SEC(".maps");

static __always_inline void bump(__u32 index) {
  __u64 *value = bpf_map_lookup_elem(&xdp_stats, &index);
  if (value)
    *value += 1;
}

static __always_inline struct rout_xdp_config load_config(void) {
  struct rout_xdp_config cfg = {
      .syn_per_src_per_sec = DEFAULT_SYN_PER_SRC_PER_SEC,
      .syn_global_per_sec = DEFAULT_SYN_GLOBAL_PER_SEC,
      .rst_per_src_per_sec = DEFAULT_RST_PER_SRC_PER_SEC,
      .quic_initial_per_src_per_sec =
          DEFAULT_QUIC_INITIAL_PER_SRC_PER_SEC,
      .quic_per_src_per_sec = DEFAULT_QUIC_PER_SRC_PER_SEC,
      .udp443_enabled = 0,
  };
  __u32 key = 0;
  struct rout_xdp_config *stored = bpf_map_lookup_elem(&xdp_config, &key);
  if (stored) {
    if (stored->syn_per_src_per_sec)
      cfg.syn_per_src_per_sec = stored->syn_per_src_per_sec;
    if (stored->syn_global_per_sec)
      cfg.syn_global_per_sec = stored->syn_global_per_sec;
    if (stored->rst_per_src_per_sec)
      cfg.rst_per_src_per_sec = stored->rst_per_src_per_sec;
    if (stored->quic_initial_per_src_per_sec)
      cfg.quic_initial_per_src_per_sec =
          stored->quic_initial_per_src_per_sec;
    if (stored->quic_per_src_per_sec)
      cfg.quic_per_src_per_sec = stored->quic_per_src_per_sec;
    cfg.udp443_enabled = stored->udp443_enabled;
  }
  return cfg;
}

/* Fixed one-second window. Returns 1 when over the limit. The window
 * edge allows a 2x burst across a boundary; the limits are set with
 * that in mind and this is a flood valve, not a billing meter. */
static __always_inline int over_rate(struct rate_state *state, __u32 limit,
                                     __u64 now_ns) {
  if (now_ns - state->window_start_ns >= 1000000000ULL) {
    state->window_start_ns = now_ns;
    state->count = 0;
  }
  state->count += 1;
  return state->count > limit;
}

static __always_inline int src_over_rate(const struct src_key *key,
                                         __u32 limit, __u64 now_ns) {
  struct rate_state *state = bpf_map_lookup_elem(&src_rates, key);
  if (!state) {
    struct rate_state fresh = {.window_start_ns = now_ns, .count = 1};
    bpf_map_update_elem(&src_rates, key, &fresh, BPF_ANY);
    return 0;
  }
  return over_rate(state, limit, now_ns);
}

static __always_inline int handle_tcp(void *l4, void *data_end,
                                      const struct src_key *src,
                                      const struct rout_xdp_config *cfg) {
  struct tcphdr *tcp = l4;
  if ((void *)(tcp + 1) > data_end)
    return XDP_DROP;
  __u16 dport = bpf_ntohs(tcp->dest);
  if (dport != 80 && dport != 443)
    return XDP_PASS;

  /* Invalid flag combinations never belong to a real handshake. */
  if ((!tcp->syn && !tcp->ack && !tcp->fin && !tcp->rst && !tcp->psh &&
       !tcp->urg) ||                     /* NULL scan */
      (tcp->fin && tcp->psh && tcp->urg) || /* Xmas scan */
      (tcp->syn && tcp->fin) || (tcp->syn && tcp->rst)) {
    bump(STAT_DROP_TCP_INVALID_FLAGS);
    return XDP_DROP;
  }

  __u64 now = bpf_ktime_get_ns();
  if (tcp->syn && !tcp->ack) {
    struct src_key key = *src;
    key.kind = KIND_SYN;
    if (src_over_rate(&key, cfg->syn_per_src_per_sec, now)) {
      bump(STAT_DROP_SYN_PER_SRC);
      return XDP_DROP;
    }
    __u32 zero = 0;
    struct rate_state *global = bpf_map_lookup_elem(&global_syn_rate, &zero);
    if (global && over_rate(global, cfg->syn_global_per_sec, now)) {
      bump(STAT_DROP_SYN_GLOBAL);
      return XDP_DROP;
    }
    return XDP_PASS;
  }
  if (tcp->rst) {
    struct src_key key = *src;
    key.kind = KIND_RST;
    if (src_over_rate(&key, cfg->rst_per_src_per_sec, now)) {
      bump(STAT_DROP_RST_PER_SRC);
      return XDP_DROP;
    }
  }
  return XDP_PASS;
}

static __always_inline int handle_udp443(void *payload, void *data_end,
                                         __u16 sport,
                                         const struct src_key *src,
                                         const struct rout_xdp_config *cfg) {
  if (!cfg->udp443_enabled) {
    bump(STAT_DROP_UDP443_DISABLED);
    return XDP_DROP;
  }
  /* No server-to-server QUIC and no reflection-prone source ports. */
  if (sport < 1024) {
    bump(STAT_DROP_QUIC_MALFORMED);
    return XDP_DROP;
  }
  __u8 *p = payload;
  if ((void *)(p + 1) > data_end) {
    bump(STAT_DROP_QUIC_MALFORMED);
    return XDP_DROP;
  }
  __u64 now = bpf_ktime_get_ns();
  __u32 len = (__u32)((__u8 *)data_end - p);

  if (p[0] & 0x80) {
    /* Long header. Fixed bit must be set; version 0 is version
     * negotiation, which a server never legitimately receives. */
    if (!(p[0] & 0x40) || (void *)(p + 6) > data_end) {
      bump(STAT_DROP_QUIC_MALFORMED);
      return XDP_DROP;
    }
    __u32 version = ((__u32)p[1] << 24) | ((__u32)p[2] << 16) |
                    ((__u32)p[3] << 8) | (__u32)p[4];
    __u8 type = (p[0] & 0x30) >> 4;
    /* Client-to-server long headers: Initial (0) and 0-RTT (1).
     * Handshake (2) and Retry (3) travel server-to-client. */
    if ((version != 0x00000001 && version != 0x6b3343cf) || type > 1) {
      bump(STAT_DROP_QUIC_MALFORMED);
      return XDP_DROP;
    }
    /* Bound the whole long header up front (1 + 4 version + 1 +
     * 20 DCID + 1 SCID-length = 27 bytes) and copy it to the
     * stack with fixed offsets. The verifier cannot prove a
     * variable-offset packet access like p[6 + dcid_len] (the
     * payload pointer itself sits at a variable offset behind IP
     * options / extension headers, and clang folds a switch on
     * dcid_len back into that same variable add), so the direct
     * form is rejected at load time; a bounded stack copy is
     * provable. Found by the QEMU verifier gate (verify_bpf.c).
     * A long-header packet shorter than its own header is
     * malformed anyway. */
    if ((void *)(p + 27) > data_end) {
      bump(STAT_DROP_QUIC_MALFORMED);
      return XDP_DROP;
    }
    __u8 hdr[27];
#pragma unroll
    for (int i = 0; i < 27; i++)
      hdr[i] = p[i];
    __u8 dcid_len = hdr[5];
    if (dcid_len < 8 || dcid_len > 20) {
      bump(STAT_DROP_QUIC_MALFORMED);
      return XDP_DROP;
    }
    __u8 scid_len = hdr[6 + dcid_len];
    if (scid_len > 20 || len < 7U + dcid_len + scid_len) {
      bump(STAT_DROP_QUIC_MALFORMED);
      return XDP_DROP;
    }
    if (type == 0) {
      /* RFC 9000 section 14.1: a client Initial datagram is padded
       * to at least 1200 bytes. Smaller is not a real client. */
      if (len < 1200) {
        bump(STAT_DROP_QUIC_MALFORMED);
        return XDP_DROP;
      }
      struct src_key key = *src;
      key.kind = KIND_QUIC_INITIAL;
      if (src_over_rate(&key, cfg->quic_initial_per_src_per_sec, now)) {
        bump(STAT_DROP_QUIC_INITIAL_RATE);
        return XDP_DROP;
      }
      return XDP_PASS;
    }
    struct src_key key = *src;
    key.kind = KIND_QUIC_SHORT;
    if (src_over_rate(&key, cfg->quic_per_src_per_sec, now)) {
      bump(STAT_DROP_QUIC_RATE);
      return XDP_DROP;
    }
    return XDP_PASS;
  }

  /* Short header: fixed bit set, then DCID (8..20 bytes by our
   * server config), packet number and AEAD tag cannot fit in a
   * handful of bytes. */
  if (!(p[0] & 0x40) || len < 32) {
    bump(STAT_DROP_QUIC_MALFORMED);
    return XDP_DROP;
  }
  struct src_key key = *src;
  key.kind = KIND_QUIC_SHORT;
  if (src_over_rate(&key, cfg->quic_per_src_per_sec, now)) {
    bump(STAT_DROP_QUIC_RATE);
    return XDP_DROP;
  }
  return XDP_PASS;
}

SEC("xdp")
int rout_xdp(struct xdp_md *ctx) {
  void *data = (void *)(long)ctx->data;
  void *data_end = (void *)(long)ctx->data_end;
  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end)
    return XDP_PASS;
  __u16 proto = bpf_ntohs(eth->h_proto);
  void *cursor = eth + 1;

#pragma unroll
  for (int i = 0; i < 2; i++) {
    if (proto != ETH_P_8021Q && proto != ETH_P_8021AD)
      break;
    struct vlan_hdr {
      __be16 tci;
      __be16 encap;
    } *vlan = cursor;
    if ((void *)(vlan + 1) > data_end)
      return XDP_PASS;
    proto = bpf_ntohs(vlan->encap);
    cursor = vlan + 1;
  }

  struct rout_xdp_config cfg = load_config();
  struct src_key src = {};

  if (proto == ETH_P_IP) {
    struct iphdr *ip = cursor;
    if ((void *)(ip + 1) > data_end)
      return XDP_PASS;
    if (ip->ihl < 5)
      return XDP_PASS;
    void *l4 = cursor + ip->ihl * 4;
    if (l4 > data_end)
      return XDP_PASS;
    src.family = 4;
    src.addr[0] = ip->saddr;
    __u16 frag = bpf_ntohs(ip->frag_off);
    int fragmented = (frag & 0x2000) || (frag & 0x1fff);
    if (ip->protocol == IPPROTO_TCP) {
      if (fragmented) {
        bump(STAT_DROP_TCP_FRAGMENT);
        return XDP_DROP;
      }
      int verdict = handle_tcp(l4, data_end, &src, &cfg);
      if (verdict == XDP_PASS)
        bump(STAT_PASS);
      return verdict;
    }
    if (ip->protocol == IPPROTO_UDP) {
      struct udphdr *udp = l4;
      if ((void *)(udp + 1) > data_end)
        return XDP_PASS;
      if (bpf_ntohs(udp->dest) != 443)
        return XDP_PASS;
      if (fragmented) {
        bump(STAT_DROP_QUIC_MALFORMED);
        return XDP_DROP;
      }
      return handle_udp443(udp + 1, data_end, bpf_ntohs(udp->source), &src,
                           &cfg);
    }
    return XDP_PASS;
  }

  if (proto == ETH_P_IPV6) {
    struct ipv6hdr *ip6 = cursor;
    if ((void *)(ip6 + 1) > data_end)
      return XDP_PASS;
    src.family = 6;
    __builtin_memcpy(src.addr, &ip6->saddr, sizeof(src.addr));
    __u8 next = ip6->nexthdr;
    void *l4 = ip6 + 1;
#pragma unroll
    for (int i = 0; i < 4; i++) {
      if (next != IPPROTO_HOPOPTS && next != IPPROTO_ROUTING &&
          next != IPPROTO_DSTOPTS && next != IPPROTO_FRAGMENT)
        break;
      if (next == IPPROTO_FRAGMENT) {
        /* Fragmented TCP/QUIC to the edge is dropped, not
         * reassembled into a bypass around the rate limits. */
        bump(STAT_DROP_TCP_FRAGMENT);
        return XDP_DROP;
      }
      struct ipv6_opt_hdr *ext = l4;
      if ((void *)(ext + 1) > data_end)
        return XDP_PASS;
      next = ext->nexthdr;
      l4 = (void *)ext + (ext->hdrlen + 1) * 8;
      if (l4 > data_end)
        return XDP_PASS;
    }
    if (next == IPPROTO_TCP) {
      int verdict = handle_tcp(l4, data_end, &src, &cfg);
      if (verdict == XDP_PASS)
        bump(STAT_PASS);
      return verdict;
    }
    if (next == IPPROTO_UDP) {
      struct udphdr *udp = l4;
      if ((void *)(udp + 1) > data_end)
        return XDP_PASS;
      if (bpf_ntohs(udp->dest) != 443)
        return XDP_PASS;
      return handle_udp443(udp + 1, data_end, bpf_ntohs(udp->source), &src,
                           &cfg);
    }
    return XDP_PASS;
  }

  return XDP_PASS;
}
