package main

/*
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static int df_c_uname_sysname(char *buf, size_t len) {
	struct utsname u;
	if (uname(&u) != 0) {
		return -1;
	}
	strncpy(buf, u.sysname, len - 1);
	buf[len - 1] = '\0';
	return 0;
}

static int df_c_add(int a, int b) {
	return a + b;
}
*/
import "C"
import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"unsafe"
)

func main() {
	var buf [64]C.char
	if rc := C.df_c_uname_sysname(&buf[0], 64); rc != 0 {
		fmt.Fprintf(os.Stderr, "FAIL cgo uname rc=%d\n", int(rc))
		os.Exit(1)
	}
	sysname := C.GoString(&buf[0])
	sum := int(C.df_c_add(19, 23))

	var wg sync.WaitGroup
	ch := make(chan int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			p := C.malloc(32)
			defer C.free(p)
			if p != nil {
				*(*C.int)(unsafe.Pointer(p)) = C.int(v * 2)
				ch <- int(*(*C.int)(unsafe.Pointer(p)))
			}
		}(i)
	}
	wg.Wait()
	close(ch)
	total := 0
	for v := range ch {
		total += v
	}

	fmt.Printf("PASS cgo (%s/%s): sysname=%q c_add=%d goroutine_malloc_sum=%d\n",
		runtime.GOOS, runtime.GOARCH, sysname, sum, total)
}
