.text
.global __cp_begin
.hidden __cp_begin
.global __cp_end
.hidden __cp_end
.global __cp_cancel
.hidden __cp_cancel
.hidden __cancel
.hidden __dinoforge_syscall
.global __syscall_cp_asm
.hidden __syscall_cp_asm
.type   __syscall_cp_asm,@function
__syscall_cp_asm:
__cp_begin:
	mov (%rdi),%eax
	test %eax,%eax
	jnz __cp_cancel
	mov 8(%rsp),%r11
	mov 16(%rsp),%r10
	mov %rsi,%rdi
	mov %rdx,%rsi
	mov %rcx,%rdx
	mov %r8,%rcx
	mov %r9,%r8
	mov %r11,%r9
	sub $8,%rsp
	push %r10
	call __dinoforge_syscall
__cp_end:
	add $16,%rsp
	ret
__cp_cancel:
	jmp __cancel
