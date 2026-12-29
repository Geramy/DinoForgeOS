#ifndef SHARED
#include <dlfcn.h>
#include "dynlink.h"

static void *stub_dlsym_pub(void *restrict p, const char *restrict s)
{
	return __dlsym(p, s, 0);
}

weak_alias(stub_dlsym_pub, dlsym);
#else
typedef int __df_empty_dlsym_tu;
#endif
