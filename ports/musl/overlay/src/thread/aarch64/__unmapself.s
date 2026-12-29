.global __unmapself
.type   __unmapself,%function
__unmapself:
	/* Preserve base (x0) and size (x1) in callee-saved registers before zero-stack release */
	mov x19,x0
	mov x20,x1

	/* Clear __thread_list_lock and wake 1 waiter (`DF_SYS_FUTEX_WAKE = 13`) */
	adrp x9,:got:__thread_list_lock
	ldr x9,[x9,:got_lo12:__thread_list_lock]
	dmb ish
	str wzr,[x9]
	dmb ish
	mov x0,x9
	mov x1,#1
	mov x8,#13
	svc #0

	/* DF_SYS_VMO_UNMAP = 18(base, size) */
	mov x0,x19
	mov x1,x20
	mov x8,#18
	svc #0

	/* DF_SYS_TASK_EXIT = 1(0) */
	mov x0,#0
	mov x8,#1
	svc #0
1:	b 1b
