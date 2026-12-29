#ifndef SHARED
#include <dlfcn.h>
#include "dynlink.h"

static void *stub_dlopen(const char *file, int mode)
{
	__dl_seterr("Dynamic loading not supported in static libc");
	return 0;
}

weak_alias(stub_dlopen, dlopen);
#else
typedef int __df_empty_dlopen_tu;
#endif
