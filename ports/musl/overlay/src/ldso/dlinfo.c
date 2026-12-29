#ifndef SHARED
#define _GNU_SOURCE
#include <dlfcn.h>
#include "dynlink.h"

static int stub_dlinfo(void *dso, int req, void *res)
{
	if (__dl_invalid_handle(dso)) return -1;
	if (req != RTLD_DI_LINKMAP) {
		__dl_seterr("Unsupported request %d", req);
		return -1;
	}
	*(struct link_map **)res = dso;
	return 0;
}
weak_alias(stub_dlinfo, dlinfo);
#else
typedef int __df_empty_dlinfo_tu;
#endif
