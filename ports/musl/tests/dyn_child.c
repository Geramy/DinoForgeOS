#include <stdio.h>
#include <string.h>

int main(int argc, char **argv, char **envp) {
    int ok = 1;
    if (argc < 2 || strcmp(argv[1], "spawn-arg-ok") != 0)
        ok = 0;
    int saw_env = 0;
    if (envp) {
        for (int i = 0; envp[i]; i++) {
            if (strcmp(envp[i], "DF_SPAWN_KEY=musl_v125") == 0) {
                saw_env = 1;
                break;
            }
        }
    }
    if (!saw_env) ok = 0;
    printf("[dyn_child] argc=%d arg1=%s env=%d\n", argc, argc > 1 ? argv[1] : "", saw_env);
    return ok ? 42 : 1;
}
