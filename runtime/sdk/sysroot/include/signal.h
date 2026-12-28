#pragma once
/*
 * DinoForgeOS Sysroot <signal.h> — Structured crash/signal bridge (`FaultHandlerRegister = 28`).
 */
#include <stdint.h>
#include <dinoforge/posix_shim.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef volatile int sig_atomic_t;
typedef uint64_t     sigset_t;
typedef df_sighandler_t sighandler_t;

#define SIG_DFL DF_SIG_DFL
#define SIG_IGN DF_SIG_IGN
#define SIG_ERR DF_SIG_ERR

#define SIGHUP  DF_SIGHUP
#define SIGINT  DF_SIGINT
#define SIGQUIT DF_SIGQUIT
#define SIGILL  DF_SIGILL
#define SIGTRAP DF_SIGTRAP
#define SIGABRT DF_SIGABRT
#define SIGBUS  DF_SIGBUS
#define SIGFPE  DF_SIGFPE
#define SIGKILL DF_SIGKILL
#define SIGUSR1 DF_SIGUSR1
#define SIGSEGV DF_SIGSEGV
#define SIGUSR2 DF_SIGUSR2
#define SIGPIPE DF_SIGPIPE
#define SIGALRM DF_SIGALRM
#define SIGTERM DF_SIGTERM
#define SIGCHLD DF_SIGCHLD
#define NSIG    DF_NSIG

#define SA_RESTART   0x10000000
#define SA_NODEFER   0x40000000
#define SA_RESETHAND 0x80000000

struct sigaction {
    df_sighandler_t sa_handler;
    sigset_t        sa_mask;
    int             sa_flags;
};

static inline int sigemptyset(sigset_t* set) {
    if (!set) { *df_errno() = DF_EINVAL; return -1; }
    *set = 0u;
    return 0;
}

static inline int sigfillset(sigset_t* set) {
    if (!set) { *df_errno() = DF_EINVAL; return -1; }
    *set = ~0ULL;
    return 0;
}

static inline int sigaddset(sigset_t* set, int sig) {
    if (!set || sig <= 0 || sig >= NSIG) { *df_errno() = DF_EINVAL; return -1; }
    *set |= (1ULL << (uint32_t)sig);
    return 0;
}

static inline int sigdelset(sigset_t* set, int sig) {
    if (!set || sig <= 0 || sig >= NSIG) { *df_errno() = DF_EINVAL; return -1; }
    *set &= ~(1ULL << (uint32_t)sig);
    return 0;
}

static inline int sigismember(const sigset_t* set, int sig) {
    if (!set || sig <= 0 || sig >= NSIG) { *df_errno() = DF_EINVAL; return -1; }
    return ((*set) & (1ULL << (uint32_t)sig)) ? 1 : 0;
}

static inline int sigaction(int sig, const struct sigaction* act, struct sigaction* oldact) {
    df_sighandler_t prev = DF_SIG_DFL;
    if (act) {
        if (df_sigaction_ex(sig, act->sa_handler, oldact ? &prev : (df_sighandler_t*)0) < 0) {
            return -1;
        }
        if (oldact) {
            oldact->sa_handler = prev;
            oldact->sa_mask = 0u;
            oldact->sa_flags = 0;
        }
        return 0;
    }
    if (oldact) {
        df_sighandler_t cur = df_sigget(sig);
        if (cur == DF_SIG_ERR) return -1;
        oldact->sa_handler = cur;
        oldact->sa_mask = 0u;
        oldact->sa_flags = 0;
    }
    return 0;
}

static inline sighandler_t signal(int sig, sighandler_t handler) {
    return df_signal(sig, handler);
}

static inline int raise(int sig) {
    return df_raise(sig);
}

#ifdef __cplusplus
}
#endif
