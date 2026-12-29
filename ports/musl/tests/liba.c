extern int libb_ctor_ran(void);
extern int libb_add(int a, int b);
extern int libb_bump_tls(int delta);

static int g_liba_ctor_saw_libb = 0;
static int g_liba_ctor_ran = 0;

__attribute__((constructor))
static void liba_ctor(void) {
    g_liba_ctor_saw_libb = libb_ctor_ran();
    g_liba_ctor_ran = 1;
}

int liba_ctor_order_ok(void) {
    return g_liba_ctor_ran && g_liba_ctor_saw_libb;
}

int liba_compute(int x) {
    return libb_add(x * 3, 7);
}

int liba_tls_probe(int delta) {
    return libb_bump_tls(delta);
}
