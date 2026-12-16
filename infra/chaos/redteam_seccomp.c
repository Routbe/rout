/* Red-team seccomp proof (CI runner, real kernel): after installing
 * a deny filter, ptrace / io_uring_setup / module-load / kexec
 * syscalls must fail with EPERM, while ordinary syscalls still work.
 * This proves the deny mechanism the kernel-sandbox systemd units
 * rely on; it does NOT prove the units are applied on staging, and
 * eBPF-LSM exfiltration blocking remains a staging gate (no KVM /
 * privileged eBPF load in CI). Exit 0 only if every deny holds. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif

static int deny_nr(long nr) {
    errno = 0;
    long r = syscall(nr, 0, 0, 0, 0, 0, 0);
    return (r == -1 && errno == EPERM) ? 0 : 1;
}

int main(void) {
#if defined(__x86_64__)
    const long denied[] = {__NR_ptrace, __NR_io_uring_setup,
                           __NR_init_module, __NR_finit_module,
                           __NR_kexec_load, __NR_open_by_handle_at};
    const char *names[] = {"ptrace", "io_uring_setup", "init_module",
                           "finit_module", "kexec_load", "open_by_handle_at"};
    struct sock_filter filter[4 + 2 * 6 + 1];
    int i = 0;
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                        offsetof(struct seccomp_data, arch));
    filter[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                        AUDIT_ARCH_X86_64, 1, 0);
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                        SECCOMP_RET_KILL_PROCESS);
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                        offsetof(struct seccomp_data, nr));
    for (int k = 0; k < 6; k++) {
        filter[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                            (unsigned)denied[k], 0, 1);
        filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                            SECCOMP_RET_ERRNO | EPERM);
    }
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                        SECCOMP_RET_ALLOW);
    struct sock_fprog prog = {.len = (unsigned short)i, .filter = filter};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        perror("seccomp install");
        return 2;
    }
    int fails = 0;
    for (int k = 0; k < 6; k++) {
        int bad = deny_nr(denied[k]);
        printf("%s: %s\n", names[k], bad ? "NOT DENIED" : "EPERM ok");
        fails += bad;
    }
    if (getpid() <= 0) { printf("getpid broken\n"); fails++; }
    printf("redteam-seccomp: %s\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
#else
    printf("redteam-seccomp: SKIP non-x86_64\n");
    return 0;
#endif
}
