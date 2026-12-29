#define _GNU_SOURCE
#include "pthread_impl.h"
#include "libc.h"
#include <sys/mman.h>

/* DinoForgeOS kernel maps USER_STACK_PAGES = 64 (256 KiB on 4 KiB pages)
 * directly below USER_VA_MAX (libc.auxv page-aligned top), above an unmapped guard page. */
#define DF_MAIN_STACK_BYTES (64UL * PAGE_SIZE)

int pthread_getattr_np(pthread_t t, pthread_attr_t *a)
{
	*a = (pthread_attr_t){0};
	a->_a_detach = t->detach_state >= DT_DETACHED;
	a->_a_guardsize = t->guard_size;
	if (t->stack) {
		a->_a_stackaddr = (uintptr_t)t->stack;
		a->_a_stacksize = t->stack_size;
	} else {
		char *p = (void *)libc.auxv;
		p += -(uintptr_t)p & (PAGE_SIZE - 1);
		a->_a_stackaddr = (uintptr_t)p;
		a->_a_stacksize = DF_MAIN_STACK_BYTES;
		a->_a_guardsize = PAGE_SIZE;
	}
	return 0;
}
