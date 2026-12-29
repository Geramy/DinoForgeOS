#ifndef SHARED
#include "pthread_impl.h"

static void *stub_tls_get_addr(tls_mod_off_t *v)
{
	pthread_t self = __pthread_self();
	return (void *)(self->dtv[v[0]] + v[1]);
}

weak_alias(stub_tls_get_addr, __tls_get_addr);
#else
typedef int __df_empty_tls_get_addr_tu;
#endif
