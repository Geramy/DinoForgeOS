/*
 * libdino crt0 — Architecture-independent C/C++23 entry point for DinoForgeOS.
 * Reads CLI args via DF_SYS_PROC_GET_ARGS, invokes main(argc, argv), and exits cleanly.
 */
#include <dinoforge/abi.h>

extern int main(int argc, char** argv);

static char g_arg_storage[160];
static char* g_argv[16];

void _start(void) {
    df_ssize_t len = df_syscall6(
        DF_SYS_PROC_GET_ARGS,
        (uint64_t)(uintptr_t)g_arg_storage,
        sizeof(g_arg_storage) - 1,
        0, 0, 0, 0
    );
    if (len < 0) len = 0;
    g_arg_storage[len] = '\0';

    int argc = 1;
    g_argv[0] = (char*)"app";
    char* p = g_arg_storage;
    while (*p && argc < 15) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        g_argv[argc++] = p;
        while (*p && *p != ' ' && *p != '\t') ++p;
        if (*p) *p++ = '\0';
    }
    g_argv[argc] = (char*)0;

    int rc = main(argc, g_argv);
    df_syscall6(DF_SYS_TASK_EXIT, (uint64_t)(int64_t)rc, 0, 0, 0, 0, 0);
    for (;;) {}
}
