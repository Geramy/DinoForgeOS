.text
.global __set_thread_area
.hidden __set_thread_area
.type   __set_thread_area,@function
__set_thread_area:
	/* DF_SYS_PROC_SET_TLS = 10; updates both IA32_FS_BASE and kernel tcb.user_tls */
	movl $10,%eax
	syscall
	ret
