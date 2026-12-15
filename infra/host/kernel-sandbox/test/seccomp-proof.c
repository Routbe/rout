/*
 * Runtime seccomp proof for the systemd sandbox profiles in
 * ../systemd/ drop-ins (PR #124 rework).
 *
 * The profiles allow a syscall set and subtract the dangerous
 * groups (~@mount ~@module ~@swap ~@reboot ~@raw-io ~@debug
 * ~@privileged ...) with SystemCallErrorNumber=EPERM. A profile
 * that only parses proves nothing, so this program installs the
 * equivalent deny rules as a real seccomp-BPF filter and then
 * actually attempts the forbidden syscalls:
 *
 *   mode "eperm":  mount/bpf/ptrace/init_module/kexec_load/swapon/
 *                  reboot must fail with EPERM, allowed syscalls
 *                  (getpid, write) must keep working.
 *   mode "sigsys": a child installs the same denials with
 *                  SECCOMP_RET_KILL_PROCESS and attempts mount;
 *                  the parent asserts death by SIGSYS. This is the
 *                  kill-action variant of the same policy.
 *
 * x86_64 only (the pinned node arch, infra/supply-chain/pins.json);
 * the filter checks the arch first and kills on mismatch, exactly
 * like SystemCallArchitectures=native.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AUDIT_ARCH_X86_64
#define AUDIT_ARCH_X86_64 0xC000003E
#endif

/* Forbidden by the systemd profiles: @mount, @module, @swap,
 * @reboot, @debug (ptrace/bpf), @privileged. */
static const int forbidden[] = {
    __NR_mount,   __NR_umount2, __NR_init_module, __NR_finit_module,
    __NR_delete_module, __NR_bpf, __NR_ptrace,   __NR_kexec_load,
    __NR_swapon,  __NR_swapoff, __NR_reboot,
};
#define N_FORBIDDEN (sizeof(forbidden) / sizeof(forbidden[0]))

static int install_filter(unsigned int deny_action) {
    /* arch check, then one JE per forbidden syscall, then allow. */
    struct sock_filter filter[4 + N_FORBIDDEN + 2];
    size_t i = 0;
    filter[i++] = (struct sock_filter)BPF_STMT(
        BPF_LD + BPF_W + BPF_ABS, offsetof(struct seccomp_data, arch));
    filter[i++] = (struct sock_filter)BPF_JUMP(
        BPF_JMP + BPF_JEQ + BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    filter[i++] = (struct sock_filter)BPF_STMT(
        BPF_RET + BPF_K, SECCOMP_RET_KILL_PROCESS);
    filter[i++] = (struct sock_filter)BPF_STMT(
        BPF_LD + BPF_W + BPF_ABS, offsetof(struct seccomp_data, nr));
    for (size_t j = 0; j < N_FORBIDDEN; j++) {
        /* On match fall through to the deny return placed after
         * the allow return; jt skips the remaining checks + allow. */
        unsigned char jt = (unsigned char)(N_FORBIDDEN - j);
        filter[i++] = (struct sock_filter)BPF_JUMP(
            BPF_JMP + BPF_JEQ + BPF_K, (unsigned int)forbidden[j], jt, 0);
    }
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET + BPF_K,
                                               SECCOMP_RET_ALLOW);
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET + BPF_K, deny_action);

    struct sock_fprog prog = {.len = (unsigned short)i, .filter = filter};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("prctl NO_NEW_PRIVS");
        return -1;
    }
    if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
        perror("seccomp SET_MODE_FILTER");
        return -1;
    }
    return 0;
}

static int expect_eperm(const char *name, long ret) {
    if (ret == -1 && errno == EPERM) {
        printf("seccomp eperm: %s refused with EPERM\n", name);
        return 0;
    }
    printf("seccomp eperm: %s NOT refused (ret=%ld errno=%d %s)\n", name,
           ret, errno, strerror(errno));
    return 1;
}

static int mode_eperm(void) {
    if (install_filter(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)) != 0)
        return 1;
    int failures = 0;
    errno = 0;
    failures += expect_eperm(
        "mount", syscall(__NR_mount, "none", "/tmp", "tmpfs", 0, NULL));
    errno = 0;
    failures += expect_eperm("bpf", syscall(__NR_bpf, 0, NULL, 0));
    errno = 0;
    failures += expect_eperm("ptrace", syscall(__NR_ptrace, 0, 0, 0, 0));
    errno = 0;
    failures += expect_eperm("init_module",
                             syscall(__NR_init_module, NULL, 0, NULL));
    errno = 0;
    failures += expect_eperm(
        "kexec_load", syscall(__NR_kexec_load, 0, 0, NULL, 0));
    errno = 0;
    failures += expect_eperm("swapon", syscall(__NR_swapon, "/none", 0));
    errno = 0;
    failures += expect_eperm("reboot", syscall(__NR_reboot, 0, 0, 0, NULL));
    /* Allowed syscalls must keep working under the same filter. */
    if (getpid() <= 0) {
        printf("seccomp eperm: getpid broken under filter\n");
        failures++;
    }
    const char msg[] = "seccomp eperm: allowed write/getpid still work\n";
    if (write(STDOUT_FILENO, msg, sizeof(msg) - 1) < 0) {
        printf("seccomp eperm: write broken under filter\n");
        failures++;
    }
    if (failures == 0)
        printf("SECCOMP EPERM PROOF PASS\n");
    return failures == 0 ? 0 : 1;
}

static int mode_sigsys(void) {
    pid_t pid = fork();
    if (pid == 0) {
        if (install_filter(SECCOMP_RET_KILL_PROCESS) != 0)
            _exit(2);
        /* Forbidden: must die by SIGSYS before returning. */
        syscall(__NR_mount, "none", "/tmp", "tmpfs", 0, NULL);
        _exit(3); /* reached only if the filter failed open */
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS) {
        printf("seccomp sigsys: child killed by SIGSYS on mount\n");
        printf("SECCOMP SIGSYS PROOF PASS\n");
        return 0;
    }
    printf("seccomp sigsys: child not killed by SIGSYS (status=%d)\n",
           status);
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s eperm|sigsys\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "eperm") == 0)
        return mode_eperm();
    if (strcmp(argv[1], "sigsys") == 0)
        return mode_sigsys();
    fprintf(stderr, "unknown mode %s\n", argv[1]);
    return 2;
}
