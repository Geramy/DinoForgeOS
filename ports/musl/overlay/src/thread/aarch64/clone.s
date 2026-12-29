// __clone(func, stack, flags, arg, ptid, tls, ctid)
.global __clone
.hidden __clone
.hidden __dinoforge_clone
.type   __clone,%function
__clone:
	b __dinoforge_clone
