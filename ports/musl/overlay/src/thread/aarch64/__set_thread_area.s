.global __set_thread_area
.hidden __set_thread_area
.type   __set_thread_area,%function
__set_thread_area:
	/* DF_SYS_PROC_SET_TLS = 10; updates both TPIDR_EL0 and kernel tcb.user_tls */
	mov x8,#10
	svc #0
	ret
