/* Track 2B seccomp allowlist proof. ROUT / Delplanche.
 * Child installs the allowlist (default ERRNO/EPERM), then attempts
 * each forbidden syscall; every attempt must fail with EPERM.
 * clone(CLONE_NEWUSER) is asserted explicitly. Allowed write(2)
 * carries the result byte back, proving the filter is not a
 * blanket kill. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/sched.h>
#include <sched.h>
#include <seccomp.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *allowed[] = {
    "read","write","close","exit_group","brk","mmap","mprotect","munmap",
    "rt_sigaction","rt_sigprocmask","clock_gettime","getpid","sched_yield",
    "futex","restart_syscall","getrandom","prlimit64", NULL};

static int install_filter(void) {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ERRNO(EPERM));
    if (!ctx) return -1;
    for (int i = 0; allowed[i]; i++) {
        int nr = seccomp_syscall_resolve_name(allowed[i]);
        if (nr == __NR_SCMP_ERROR) return -1;
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0) != 0) return -1;
    }
    /* Explicit arg-filtered denial, defence in depth on top of the
     * allowlist: clone with CLONE_NEWUSER in flags (arg 0). */
    /* KILL_PROCESS, not ERRNO: libseccomp rejects an ERRNO rule
     * identical to the default action (observed -EACCES). */
    if (seccomp_rule_add(ctx, SCMP_ACT_KILL_PROCESS, SCMP_SYS(clone), 1,
            SCMP_CMP(0, SCMP_CMP_MASKED_EQ, CLONE_NEWUSER, CLONE_NEWUSER)) != 0)
        return -1;
    int rc = seccomp_load(ctx);
    seccomp_release(ctx);
    return rc;
}

struct attempt { const char *name; long nr; long a0,a1,a2,a3; int kill_expected; };
static const struct attempt attempts[] = {
    {"io_uring_setup", 425, 1, 0, 0, 0, 0},
    {"ptrace", SYS_ptrace, 0, 0, 0, 0, 0},
    {"bpf", SYS_bpf, 0, 0, 0, 0, 0},
    {"userfaultfd", 323, 0, 0, 0, 0, 0},
    {"mount", SYS_mount, 0, 0, 0, 0, 0},
    {"unshare", SYS_unshare, CLONE_NEWUSER, 0, 0, 0, 0},
     {"clone_NEWUSER", SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 1},
    {"execve", SYS_execve, 0, 0, 0, 0, 0},
    {"openat", SYS_openat, -100, 0, 0, 0, 0},
    {"socket", SYS_socket, 2, 1, 0, 0, 0},
};

int main(void) {
    int failures = 0;
    for (size_t i = 0; i < sizeof(attempts)/sizeof(attempts[0]); i++) {
        int pipefd[2];
        if (pipe(pipefd) != 0) { perror("pipe"); return 1; }
        pid_t pid = fork();
        if (pid == 0) {
            close(pipefd[0]);
            char result = 'F';
            if (install_filter() == 0) {
                errno = 0;
                long rc = syscall(attempts[i].nr, attempts[i].a0, attempts[i].a1,
                                  attempts[i].a2, attempts[i].a3, 0, 0);
                if (rc == -1 && errno == EPERM) result = 'P';
            }
            /* write is allowlisted: this byte proves allowed path works */
            (void)!write(pipefd[1], &result, 1);
            _exit(result == 'P' ? 0 : 1);
        }
        close(pipefd[1]);
        char result = '?';
        ssize_t n = read(pipefd[0], &result, 1);
        close(pipefd[0]);
        int status = 0; waitpid(pid, &status, 0);
        int ok = attempts[i].kill_expected
            ? (WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS)
            : (n == 1 && result == 'P' && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        printf("SECCOMPRESULT syscall=%s verdict=%s\n", attempts[i].name, ok ? (attempts[i].kill_expected ? "KILL_PROCESS-denied" : "EPERM-denied") : "FAIL");
        if (!ok) failures++;
    }
    printf("seccomp gate %s (%zu forbidden asserted)\n",
           failures ? "FAIL" : "PASS", sizeof(attempts)/sizeof(attempts[0]));
    return failures ? 1 : 0;
}
