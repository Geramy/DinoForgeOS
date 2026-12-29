.text
.global __unmapself
.type   __unmapself,@function
__unmapself:
	/* Preserve base (rdi) and size (rsi) in callee-saved registers */
	mov %rdi,%r12
	mov %rsi,%r13

	/* Clear __thread_list_lock and wake 1 waiter (`DF_SYS_FUTEX_WAKE = 13`) */
	mov __thread_list_lock@GOTPCREL(%rip),%rdi
	mfence
	movl $0,(%rdi)
	mfence
	movl $1,%esi
	movl $13,%eax
	syscall

	/* DF_SYS_VMO_UNMAP = 18(base, size) */
	mov %r12,%rdi
	mov %r13,%rsi
	movl $18,%eax
	syscall

	/* DF_SYS_TASK_EXIT = 1(0) */
	xor %edi,%edi
	movl $1,%eax
	syscall
1:	hlt
	jmp 1b
