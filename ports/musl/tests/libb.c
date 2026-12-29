#include <stdint.h>

static int g_libb_ctor_ran = 0;
__thread int g_libb_tls_val = 41;

__attribute__((constructor))
static void libb_ctor(void) {
    g_libb_ctor_ran = 1;
}

int libb_ctor_ran(void) {
    return g_libb_ctor_ran;
}

int libb_add(int a, int b) {
    return a + b;
}

int libb_bump_tls(int delta) {
    g_libb_tls_val += delta;
    return g_libb_tls_val;
}

const char *libb_banner(void) {
    return "DinoForgeOS-libb";
}
