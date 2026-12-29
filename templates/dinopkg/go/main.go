package main

import (
	"fmt"
	"os"
	"runtime"
)

func main() {
	fmt.Printf("[dinoforge-go-app] os=%s arch=%s pid=%d\n",
		runtime.GOOS, runtime.GOARCH, os.Getpid())
}
