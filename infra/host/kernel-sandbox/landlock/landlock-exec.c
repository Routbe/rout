/*
 * landlock-exec: apply a Landlock ruleset, then exec the real service.
 *
 * systemd has no Landlock directive, so each service's ExecStart is
 * prefixed with this launcher and the per-service paths/ports from
 * ../policy.json. Fail-closed by construction:
 *
 *   - Landlock ABI < 3 (no truncate restriction) refuses to run.
 *   - TCP port rules requested on ABI < 4 refuse to run.
 *   - Any ruleset/path/port failure refuses to run; the service is
 *     never started unconfined as a "fallback".
 *   - PR_SET_NO_NEW_PRIVS is set before restrict_self, as Landlock
 *     requires for unprivileged use.
 *
 * Usage:
 *   landlock-exec --ro PATH --rw PATH --exec PATH
 *                 --tcp-connect PORT --tcp-bind PORT
 *                 -- COMMAND [ARGS...]
 *
 * --ro grants read file + read dir; --rw adds write/create/remove/
 * truncate; --exec adds execute. Paths that do not exist are an
 * error, not a silent skip: a typo must not widen or break policy
 * unnoticed on staging.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
#endif

static int landlock_create_ruleset(const struct landlock_ruleset_attr *attr,
                                   size_t size, __u32 flags) {
  return (int)syscall(SYS_landlock_create_ruleset, attr, size, flags);
}
static int landlock_add_rule(int fd, enum landlock_rule_type type,
                             const void *attr, __u32 flags) {
  return (int)syscall(SYS_landlock_add_rule, fd, type, attr, flags);
}
static int landlock_restrict_self(int fd, __u32 flags) {
  return (int)syscall(SYS_landlock_restrict_self, fd, flags);
}

static void die(const char *what) {
  fprintf(stderr, "landlock-exec: %s: %s\n", what, strerror(errno));
  exit(111);
}

#define MAX_RULES 64

struct path_rule {
  const char *path;
  __u64 access;
};
struct port_rule {
  long port;
  __u64 access;
};

int main(int argc, char **argv) {
  struct path_rule paths[MAX_RULES];
  struct port_rule ports[MAX_RULES];
  size_t n_paths = 0, n_ports = 0;
  int i = 1;

  const __u64 ro = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
  const __u64 rw = ro | LANDLOCK_ACCESS_FS_WRITE_FILE |
                   LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR |
                   LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
                   LANDLOCK_ACCESS_FS_TRUNCATE;
  const __u64 exec_access = ro | LANDLOCK_ACCESS_FS_EXECUTE;

  for (; i < argc; i++) {
    if (strcmp(argv[i], "--") == 0) {
      i++;
      break;
    } else if (strcmp(argv[i], "--ro") == 0 && i + 1 < argc) {
      if (n_paths >= MAX_RULES) die("too many path rules");
      paths[n_paths++] = (struct path_rule){argv[++i], ro};
    } else if (strcmp(argv[i], "--rw") == 0 && i + 1 < argc) {
      if (n_paths >= MAX_RULES) die("too many path rules");
      paths[n_paths++] = (struct path_rule){argv[++i], rw};
    } else if (strcmp(argv[i], "--exec") == 0 && i + 1 < argc) {
      if (n_paths >= MAX_RULES) die("too many path rules");
      paths[n_paths++] = (struct path_rule){argv[++i], exec_access};
    } else if (strcmp(argv[i], "--tcp-connect") == 0 && i + 1 < argc) {
      if (n_ports >= MAX_RULES) die("too many port rules");
      char *end = NULL;
      long port = strtol(argv[++i], &end, 10);
      if (!end || *end || port < 1 || port > 65535) die("bad tcp-connect port");
      ports[n_ports++] = (struct port_rule){port, LANDLOCK_ACCESS_NET_CONNECT_TCP};
    } else if (strcmp(argv[i], "--tcp-bind") == 0 && i + 1 < argc) {
      if (n_ports >= MAX_RULES) die("too many port rules");
      char *end = NULL;
      long port = strtol(argv[++i], &end, 10);
      if (!end || *end || port < 1 || port > 65535) die("bad tcp-bind port");
      ports[n_ports++] = (struct port_rule){port, LANDLOCK_ACCESS_NET_BIND_TCP};
    } else {
      fprintf(stderr, "landlock-exec: unknown argument %s\n", argv[i]);
      return 111;
    }
  }
  if (i >= argc) {
    fprintf(stderr, "landlock-exec: no command after --\n");
    return 111;
  }

  int abi = landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 0) die("Landlock not available on this kernel");
  if (abi < 3) {
    fprintf(stderr, "landlock-exec: Landlock ABI %d < 3, refusing\n", abi);
    return 111;
  }
  if (n_ports > 0 && abi < 4) {
    fprintf(stderr,
            "landlock-exec: TCP rules need Landlock ABI >= 4, have %d, refusing\n",
            abi);
    return 111;
  }

  struct landlock_ruleset_attr attr = {
      .handled_access_fs = rw | LANDLOCK_ACCESS_FS_EXECUTE |
                           LANDLOCK_ACCESS_FS_MAKE_SYM |
                           LANDLOCK_ACCESS_FS_MAKE_FIFO |
                           LANDLOCK_ACCESS_FS_MAKE_SOCK |
                           LANDLOCK_ACCESS_FS_MAKE_CHAR |
                           LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                           LANDLOCK_ACCESS_FS_REFER,
      .handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP |
                            LANDLOCK_ACCESS_NET_CONNECT_TCP,
  };
  /* ABI 3 kernels reject unknown handled bits; net handling is ABI 4+. */
  if (abi < 4) attr.handled_access_net = 0;

  int ruleset = landlock_create_ruleset(&attr, sizeof(attr), 0);
  if (ruleset < 0) die("landlock_create_ruleset");

  for (size_t r = 0; r < n_paths; r++) {
    int fd = open(paths[r].path, O_PATH | O_CLOEXEC);
    if (fd < 0) die(paths[r].path);
    /* Directory-only rights on a regular file are EINVAL. */
    struct stat st;
    if (fstat(fd, &st) < 0) die("fstat");
    __u64 access = paths[r].access;
    if (!S_ISDIR(st.st_mode)) {
      access &= ~(__u64)(LANDLOCK_ACCESS_FS_READ_DIR |
                         LANDLOCK_ACCESS_FS_MAKE_REG |
                         LANDLOCK_ACCESS_FS_MAKE_DIR |
                         LANDLOCK_ACCESS_FS_REMOVE_FILE |
                         LANDLOCK_ACCESS_FS_REMOVE_DIR);
    }
    struct landlock_path_beneath_attr beneath = {
        .allowed_access = access,
        .parent_fd = fd,
    };
    if (landlock_add_rule(ruleset, LANDLOCK_RULE_PATH_BENEATH, &beneath, 0) < 0)
      die("landlock_add_rule path");
    close(fd);
  }
  for (size_t r = 0; r < n_ports; r++) {
    struct landlock_net_port_attr net = {
        .allowed_access = ports[r].access,
        .port = (__u64)ports[r].port,
    };
    if (landlock_add_rule(ruleset, LANDLOCK_RULE_NET_PORT, &net, 0) < 0)
      die("landlock_add_rule port");
  }

  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) die("PR_SET_NO_NEW_PRIVS");
  if (landlock_restrict_self(ruleset, 0) < 0) die("landlock_restrict_self");
  close(ruleset);

  execvp(argv[i], &argv[i]);
  die("execvp");
  return 111;
}
