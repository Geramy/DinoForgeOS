volatile int g_plug_ctor_count = 0;

__attribute__((constructor))
static void plug_ctor(void) {
    g_plug_ctor_count += 100;
}

int plug_secret_op(int v) {
    return g_plug_ctor_count + v * 2;
}
