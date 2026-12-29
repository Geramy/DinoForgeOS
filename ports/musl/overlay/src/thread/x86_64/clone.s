.text
.global __clone
.hidden __clone
.hidden __dinoforge_clone
.type   __clone,@function
__clone:
	jmp __dinoforge_clone
