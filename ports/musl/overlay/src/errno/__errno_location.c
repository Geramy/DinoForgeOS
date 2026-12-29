#include <errno.h>
#include "pthread_impl.h"
#include "libc.h"

static int __early_errno;

int *__errno_location(void)
{
	if (!libc.can_do_threads)
		return &__early_errno;
	return &__pthread_self()->errno_val;
}

weak_alias(__errno_location, ___errno_location);
