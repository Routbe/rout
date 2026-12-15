/*
 * ROUT BPF verifier + behaviour proof, run inside a QEMU microVM
 * (verify-bpf-qemu.sh) and never on a production node.
 *
 * Compile-only CI cannot prove the kernel verifier accepts these
 * programs: CO-RE relocations, map types and LSM attach targets are
 * only checked at load time against a real kernel BTF. This loader
 * therefore, as root in a throwaway guest booted with
 * lsm=...,bpf:
 *
 *   xdp <rout_xdp.bpf.o>
 *     - libbpf load (verifier) of the XDP program and its maps;
 *     - bpf_prog_test_run verdicts: valid SYN passes, SYN+FIN drops,
 *       UDP/443 drops while QUIC is disabled (both families),
 *       UDP/53 passes untouched, and after enabling QUIC in the
 *       config map a structurally valid 1200-byte Initial passes
 *       while a malformed one drops;
 *     - generic XDP attach/detach on loopback (native virtio-net
 *       attach in dc4-a stays a staging proof, labelled as such).
 *
 *   lsm <rout_lsm.bpf.o>
 *     - libbpf load (verifier, BTF/CO-RE) and attach of every LSM
 *       hook in the object; the hook count is asserted so a hook
 *       silently disappearing fails the gate;
 *     - a child process registered as a protected target (cgroup +
 *       tgid maps, exactly as load-rout-lsm.sh registers openbao /
 *       rout-app / rout-admin) cannot be ptraced or /proc-read
 *       (mem, maps, environ) by this root process, while an
 *       unprotected control child still can: the deny is scoped to
 *       protected targets and binds root, it is not a global ban;
 *     - a child in a cgroup with deny_connect|deny_bind gets EPERM
 *       on connect() and bind().
 *
 * Exit status is the verdict: 0 only if every assertion held.
 * Every check prints one "ok"/"FAIL" line so CI logs show exactly
 * which proof ran; nothing is skipped silently.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/if.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef XDP_DROP
#define XDP_DROP 1
#define XDP_PASS 2
#endif
#ifndef XDP_FLAGS_SKB_MODE
#define XDP_FLAGS_SKB_MODE (1U << 1)
#endif

static int failures;

static void check(int cond, const char *name) {
  if (cond) {
    printf("ok - %s\n", name);
  } else {
    printf("FAIL - %s (errno=%d %s)\n", name, errno, strerror(errno));
    failures++;
  }
  fflush(stdout);
}

static int libbpf_print(enum libbpf_print_level level, const char *fmt,
                        va_list args) {
  if (level == LIBBPF_DEBUG)
    return 0;
  return vfprintf(stderr, fmt, args);
}

static void bump_memlock(void) {
  struct rlimit r = {RLIM_INFINITY, RLIM_INFINITY};
  setrlimit(RLIMIT_MEMLOCK, &r);
}

/* ---------------- XDP ---------------- */

struct pkt {
  unsigned char buf[1600];
  size_t len;
};

static void pkt_eth(struct pkt *p, uint16_t proto) {
  struct ethhdr *eth = (struct ethhdr *)p->buf;
  memset(p->buf, 0, sizeof(p->buf));
  memset(eth->h_dest, 0x02, 6);
  memset(eth->h_source, 0x03, 6);
  eth->h_proto = htons(proto);
  p->len = sizeof(*eth);
}

static void pkt_ipv4(struct pkt *p, uint8_t proto) {
  struct iphdr *ip = (struct iphdr *)(p->buf + p->len);
  ip->version = 4;
  ip->ihl = 5;
  ip->ttl = 64;
  ip->protocol = proto;
  ip->saddr = htonl(0xC0000201); /* 192.0.2.1, fixture only */
  ip->daddr = htonl(0xC0000202);
  p->len += sizeof(*ip);
}

static void pkt_ipv6_udp(struct pkt *p, uint16_t dport) {
  struct ipv6hdr *ip6 = (struct ipv6hdr *)(p->buf + p->len);
  ip6->version = 6;
  ip6->nexthdr = IPPROTO_UDP;
  ip6->hop_limit = 64;
  ip6->saddr.s6_addr[0] = 0x20;
  ip6->saddr.s6_addr[15] = 1;
  ip6->daddr.s6_addr[0] = 0x20;
  ip6->daddr.s6_addr[15] = 2;
  p->len += sizeof(*ip6);
  struct udphdr *udp = (struct udphdr *)(p->buf + p->len);
  udp->source = htons(12345);
  udp->dest = htons(dport);
  udp->len = htons(sizeof(*udp) + 16);
  p->len += sizeof(*udp) + 16;
}

static void pkt_tcp(struct pkt *p, uint16_t dport, int syn, int fin,
                    int ack) {
  struct tcphdr *tcp = (struct tcphdr *)(p->buf + p->len);
  tcp->source = htons(12345);
  tcp->dest = htons(dport);
  tcp->doff = 5;
  tcp->syn = syn;
  tcp->fin = fin;
  tcp->ack = ack;
  tcp->window = htons(65535);
  p->len += sizeof(*tcp);
}

static void pkt_udp(struct pkt *p, uint16_t dport, size_t payload) {
  struct udphdr *udp = (struct udphdr *)(p->buf + p->len);
  udp->source = htons(12345);
  udp->dest = htons(dport);
  udp->len = htons(sizeof(*udp) + payload);
  p->len += sizeof(*udp) + payload;
}

static int xdp_verdict(int prog_fd, struct pkt *p) {
  unsigned char out[1600];
  struct bpf_test_run_opts opts = {
      .sz = sizeof(opts),
      .data_in = p->buf,
      .data_size_in = p->len,
      .data_out = out,
      .data_size_out = sizeof(out),
      .repeat = 1,
  };
  int err = bpf_prog_test_run_opts(prog_fd, &opts);
  if (err) {
    errno = -err;
    return -1;
  }
  return (int)opts.retval;
}

struct rout_xdp_config {
  uint32_t syn_per_src_per_sec;
  uint32_t syn_global_per_sec;
  uint32_t rst_per_src_per_sec;
  uint32_t quic_initial_per_src_per_sec;
  uint32_t quic_per_src_per_sec;
  uint32_t udp443_enabled;
};

static int run_xdp(const char *path) {
  struct bpf_object *obj = bpf_object__open_file(path, NULL);
  check(obj != NULL, "xdp object opens");
  if (!obj)
    return 1;
  int err = bpf_object__load(obj);
  errno = err ? -err : 0;
  check(err == 0, "xdp program passes kernel verifier (libbpf load)");
  if (err)
    return 1;
  struct bpf_program *prog = bpf_object__find_program_by_name(obj, "rout_xdp");
  check(prog != NULL, "xdp program rout_xdp present");
  if (!prog)
    return 1;
  int fd = bpf_program__fd(prog);
  struct pkt p;

  pkt_eth(&p, ETH_P_IP);
  pkt_ipv4(&p, IPPROTO_TCP);
  pkt_tcp(&p, 443, 1, 0, 0);
  check(xdp_verdict(fd, &p) == XDP_PASS, "valid SYN to 443 passes");

  pkt_eth(&p, ETH_P_IP);
  pkt_ipv4(&p, IPPROTO_TCP);
  pkt_tcp(&p, 443, 1, 1, 0);
  check(xdp_verdict(fd, &p) == XDP_DROP, "SYN+FIN drops");

  pkt_eth(&p, ETH_P_IP);
  pkt_ipv4(&p, IPPROTO_UDP);
  pkt_udp(&p, 443, 64);
  check(xdp_verdict(fd, &p) == XDP_DROP,
        "UDP/443 drops while QUIC disabled (IPv4)");

  pkt_eth(&p, ETH_P_IPV6);
  pkt_ipv6_udp(&p, 443);
  check(xdp_verdict(fd, &p) == XDP_DROP,
        "UDP/443 drops while QUIC disabled (IPv6)");

  pkt_eth(&p, ETH_P_IP);
  pkt_ipv4(&p, IPPROTO_UDP);
  pkt_udp(&p, 53, 32);
  check(xdp_verdict(fd, &p) == XDP_PASS, "UDP/53 passes untouched");

  /* Enable QUIC through the same config map the loader writes. */
  struct bpf_map *cfg_map = bpf_object__find_map_by_name(obj, "xdp_config");
  check(cfg_map != NULL, "xdp_config map present");
  if (cfg_map) {
    struct rout_xdp_config cfg = {20, 20000, 100, 10, 5000, 1};
    uint32_t zero = 0;
    err = bpf_map__update_elem(cfg_map, &zero, sizeof(zero), &cfg,
                               sizeof(cfg), BPF_ANY);
    errno = err ? -err : 0;
    check(err == 0, "xdp_config QUIC enable via map update");

    /* Valid long-header Initial, padded to the RFC 9000 minimum. */
    pkt_eth(&p, ETH_P_IP);
    pkt_ipv4(&p, IPPROTO_UDP);
    size_t udp_at = p.len;
    pkt_udp(&p, 443, 1200);
    unsigned char *q = p.buf + udp_at + sizeof(struct udphdr);
    q[0] = 0xC0; /* long header, fixed bit, Initial */
    q[1] = 0;
    q[2] = 0;
    q[3] = 0;
    q[4] = 1;    /* QUIC v1 */
    q[5] = 8;    /* DCID length */
    memset(q + 6, 0xAA, 8);
    q[14] = 0;   /* SCID length */
    check(xdp_verdict(fd, &p) == XDP_PASS,
          "valid QUIC Initial (>=1200B) passes when enabled");

    q[4] = 0x7F; /* unknown version */
    check(xdp_verdict(fd, &p) == XDP_DROP,
          "QUIC Initial with unknown version drops");
  }

  /* Generic attach/detach on loopback. Native driver attach on
   * virtio-net in dc4-a is a staging proof, not claimed here. */
  unsigned int lo = if_nametoindex("lo");
  check(lo != 0, "loopback interface present");
  if (lo) {
    err = bpf_xdp_attach((int)lo, fd, XDP_FLAGS_SKB_MODE, NULL);
    errno = err ? -err : 0;
    check(err == 0, "xdp generic attach on loopback");
    if (err == 0) {
      err = bpf_xdp_detach((int)lo, XDP_FLAGS_SKB_MODE, NULL);
      errno = err ? -err : 0;
      check(err == 0, "xdp detach from loopback");
    }
  }
  bpf_object__close(obj);
  return failures ? 1 : 0;
}

/* ---------------- LSM ---------------- */

static int write_file(const char *path, const char *value) {
  int fd = open(path, O_WRONLY);
  if (fd < 0)
    return -1;
  ssize_t n = write(fd, value, strlen(value));
  int saved = errno;
  close(fd);
  errno = saved;
  return n < 0 ? -1 : 0;
}

static pid_t spawn_pauser(void) {
  pid_t pid = fork();
  if (pid == 0) {
    for (;;)
      pause();
  }
  return pid;
}

static int move_to_cgroup(const char *dir, pid_t pid) {
  char path[256], value[32];
  mkdir(dir, 0755);
  snprintf(path, sizeof(path), "%s/cgroup.procs", dir);
  snprintf(value, sizeof(value), "%d", (int)pid);
  return write_file(path, value);
}

static int open_proc_file(pid_t pid, const char *name) {
  char path[128];
  snprintf(path, sizeof(path), "/proc/%d/%s", (int)pid, name);
  int fd = open(path, O_RDONLY);
  if (fd >= 0)
    close(fd);
  return fd;
}

static int run_lsm(const char *path) {
  char lsm_list[512] = {0};
  int lfd = open("/sys/kernel/security/lsm", O_RDONLY);
  if (lfd >= 0) {
    ssize_t n = read(lfd, lsm_list, sizeof(lsm_list) - 1);
    if (n > 0)
      lsm_list[n] = 0;
    close(lfd);
  }
  printf("active LSMs: %s\n", lsm_list);
  check(strstr(lsm_list, "bpf") != NULL,
        "bpf is in the active LSM list (lsm=...,bpf)");

  struct bpf_object *obj = bpf_object__open_file(path, NULL);
  check(obj != NULL, "lsm object opens");
  if (!obj)
    return 1;
  int err = bpf_object__load(obj);
  errno = err ? -err : 0;
  check(err == 0,
        "all LSM programs pass kernel verifier (libbpf load, BTF/CO-RE)");
  if (err)
    return 1;

  struct bpf_program *prog;
  struct bpf_link *links[32];
  int nlinks = 0;
  bpf_object__for_each_program(prog, obj) {
    struct bpf_link *link = bpf_program__attach(prog);
    long lerr = libbpf_get_error(link);
    char name[160];
    snprintf(name, sizeof(name), "lsm hook attaches: %s (%s)",
             bpf_program__name(prog), bpf_program__section_name(prog));
    errno = lerr ? (int)-lerr : 0;
    check(lerr == 0, name);
    if (lerr == 0 && nlinks < 32)
      links[nlinks++] = link;
  }
  /* socket_connect, socket_bind, sb_mount, kernel_load_data,
   * kernel_module_request, bpf, ptrace_access_check, file_open. */
  check(nlinks == 8, "exactly 8 LSM hooks loaded and attached");

  struct bpf_map *protected_cgroups =
      bpf_object__find_map_by_name(obj, "protected_cgroups");
  struct bpf_map *protected_tgids =
      bpf_object__find_map_by_name(obj, "protected_tgids");
  struct bpf_map *cgroup_policy =
      bpf_object__find_map_by_name(obj, "cgroup_policy");
  check(protected_cgroups && protected_tgids && cgroup_policy,
        "lsm policy/protected maps present");
  if (!protected_cgroups || !protected_tgids || !cgroup_policy)
    return 1;

  /* Protected target child, registered like load-rout-lsm.sh does. */
  pid_t protected_pid = spawn_pauser();
  pid_t control_pid = spawn_pauser();
  check(protected_pid > 0 && control_pid > 0, "target/control children run");
  const char *cg_protected = "/sys/fs/cgroup/rout-verify-protected";
  check(move_to_cgroup(cg_protected, protected_pid) == 0,
        "protected child moved into its cgroup");
  struct stat st;
  check(stat(cg_protected, &st) == 0, "protected cgroup id readable");
  uint64_t cgid = (uint64_t)st.st_ino;
  uint32_t one = 1, tgid = (uint32_t)protected_pid;
  err = bpf_map__update_elem(protected_cgroups, &cgid, sizeof(cgid), &one,
                             sizeof(one), BPF_ANY);
  errno = err ? -err : 0;
  check(err == 0, "protected cgroup registered in map");
  err = bpf_map__update_elem(protected_tgids, &tgid, sizeof(tgid), &one,
                             sizeof(one), BPF_ANY);
  errno = err ? -err : 0;
  check(err == 0, "protected tgid registered in map");

  errno = 0;
  int fd = open_proc_file(protected_pid, "mem");
  check(fd < 0 && (errno == EPERM || errno == EACCES),
        "root cannot open protected /proc/<pid>/mem");
  errno = 0;
  fd = open_proc_file(protected_pid, "environ");
  check(fd < 0 && (errno == EPERM || errno == EACCES),
        "root cannot open protected /proc/<pid>/environ");
  errno = 0;
  fd = open_proc_file(protected_pid, "maps");
  check(fd < 0 && (errno == EPERM || errno == EACCES),
        "root cannot open protected /proc/<pid>/maps");
  errno = 0;
  long pr = ptrace(PTRACE_ATTACH, protected_pid, NULL, NULL);
  check(pr < 0 && errno == EPERM,
        "root cannot ptrace-attach protected target");

  errno = 0;
  fd = open_proc_file(control_pid, "mem");
  check(fd >= 0, "unprotected control /proc/<pid>/mem still opens (scoped deny)");

  /* deny_connect | deny_bind cgroup policy. */
  int go_pipe[2], result_pipe[2];
  if (pipe(go_pipe) == 0 && pipe(result_pipe) == 0) {
    pid_t confined = fork();
    if (confined == 0) {
      char byte;
      if (read(go_pipe[0], &byte, 1) != 1)
        _exit(90);
      int verdict = 0;
      int s = socket(AF_INET, SOCK_DGRAM, 0);
      struct sockaddr_in addr = {.sin_family = AF_INET,
                                 .sin_port = htons(9),
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
      if (s < 0 || connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0 ||
          errno != EPERM)
        verdict |= 1;
      int t = socket(AF_INET, SOCK_STREAM, 0);
      struct sockaddr_in bind_addr = {.sin_family = AF_INET,
                                      .sin_port = 0,
                                      .sin_addr.s_addr = htonl(INADDR_ANY)};
      if (t < 0 || bind(t, (struct sockaddr *)&bind_addr,
                        sizeof(bind_addr)) == 0 ||
          errno != EPERM)
        verdict |= 2;
      if (write(result_pipe[1], &verdict, sizeof(verdict)) < 0)
        _exit(91);
      _exit(0);
    }
    const char *cg_deny = "/sys/fs/cgroup/rout-verify-deny";
    check(move_to_cgroup(cg_deny, confined) == 0,
          "confined child moved into its cgroup");
    check(stat(cg_deny, &st) == 0, "confined cgroup id readable");
    uint64_t deny_cgid = (uint64_t)st.st_ino;
    uint32_t flags = 1U | 2U; /* DENY_CONNECT | DENY_BIND */
    err = bpf_map__update_elem(cgroup_policy, &deny_cgid, sizeof(deny_cgid),
                               &flags, sizeof(flags), BPF_ANY);
    errno = err ? -err : 0;
    check(err == 0, "deny_connect|deny_bind registered in cgroup_policy");
    if (write(go_pipe[1], "g", 1) < 0)
      check(0, "confined child released");
    int verdict = -1;
    ssize_t n = read(result_pipe[0], &verdict, sizeof(verdict));
    check(n == (ssize_t)sizeof(verdict) && verdict == 0,
          "confined cgroup gets EPERM on connect() and bind()");
    int status;
    waitpid(confined, &status, 0);
    rmdir(cg_deny);
  } else {
    check(0, "pipes for confined-child test");
  }

  kill(protected_pid, SIGKILL);
  kill(control_pid, SIGKILL);
  waitpid(protected_pid, NULL, 0);
  waitpid(control_pid, NULL, 0);
  rmdir(cg_protected);
  for (int i = 0; i < nlinks; i++)
    bpf_link__destroy(links[i]);
  bpf_object__close(obj);
  return failures ? 1 : 0;
}

int main(int argc, char **argv) {
  if (argc != 3 || (strcmp(argv[1], "xdp") && strcmp(argv[1], "lsm"))) {
    fprintf(stderr, "usage: %s xdp|lsm <object.bpf.o>\n", argv[0]);
    return 2;
  }
  libbpf_set_print(libbpf_print);
  bump_memlock();
  int rc = strcmp(argv[1], "xdp") == 0 ? run_xdp(argv[2]) : run_lsm(argv[2]);
  printf("%s %s: %s (%d failures)\n", argv[1], argv[2],
         rc == 0 ? "PASS" : "FAIL", failures);
  return rc;
}
