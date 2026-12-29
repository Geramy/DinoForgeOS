package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--child" {
		arg1 := ""
		if len(os.Args) > 2 {
			arg1 = os.Args[2]
		}
		fmt.Printf("CHILD_OK arg=%s env=%s pid=%d\n", arg1, os.Getenv("DF_GO_CHILD"), os.Getpid())
		return
	}

	fmt.Printf("DinoForge Go Smoke Test (%s/%s pid=%d GOMAXPROCS=%d)\n",
		runtime.GOOS, runtime.GOARCH, os.Getpid(), runtime.GOMAXPROCS(0))

	// 1. Walltime + Monotonic nanotime
	t0 := time.Now()
	if t0.Year() < 2026 {
		fmt.Fprintf(os.Stderr, "FAIL: unexpected walltime year %d\n", t0.Year())
		os.Exit(1)
	}
	time.Sleep(10 * time.Millisecond)
	elapsed := time.Since(t0)
	if elapsed < 5*time.Millisecond {
		fmt.Fprintf(os.Stderr, "FAIL: clock did not advance (%v)\n", elapsed)
		os.Exit(1)
	}
	fmt.Printf("PASS clock: now=%s elapsed=%v\n", t0.UTC().Format(time.RFC3339), elapsed)

	// 2. Getrandom entropy
	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL rand.Read: %v\n", err)
		os.Exit(1)
	}
	allZero := true
	for _, b := range rnd {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		fmt.Fprintln(os.Stderr, "FAIL rand.Read returned all zeroes")
		os.Exit(1)
	}
	fmt.Printf("PASS getrandom: first4=%x\n", rnd[:4])

	// 3. Goroutines + futex mutex + channels
	const workers = 16
	const iters = 200
	ch := make(chan int, workers)
	var mu sync.Mutex
	var counter atomic.Int64
	shared := 0
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				mu.Lock()
				shared++
				mu.Unlock()
				counter.Add(1)
				if i%50 == 0 {
					runtime.Gosched()
				}
			}
			ch <- id
		}(w)
	}
	wg.Wait()
	close(ch)
	sum := 0
	for id := range ch {
		sum += id
	}
	if shared != workers*iters || counter.Load() != workers*iters || sum != workers*(workers-1)/2 {
		fmt.Fprintf(os.Stderr, "FAIL goroutines/futex: shared=%d counter=%d sum=%d\n", shared, counter.Load(), sum)
		os.Exit(1)
	}
	fmt.Printf("PASS goroutines/futex/channels: count=%d sum=%d\n", shared, sum)

	// 4. Hardware fault -> sigpanic recover()
	recovered := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				recovered = true
			}
		}()
		var p *int
		*p = 42
	}()
	if !recovered {
		fmt.Fprintln(os.Stderr, "FAIL nil-pointer sigpanic recover did not trigger")
		os.Exit(1)
	}
	fmt.Println("PASS fault-handler sigpanic recover")

	// 5. File I/O + ReadDir
	tmpPath := "/tmp/go_smoke_test.txt"
	payload := []byte("hello dinoforge fs\n")
	if err := os.WriteFile(tmpPath, payload, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL WriteFile: %v\n", err)
		os.Exit(1)
	}
	got, err := os.ReadFile(tmpPath)
	if err != nil || !bytes.Equal(got, payload) {
		fmt.Fprintf(os.Stderr, "FAIL ReadFile: err=%v got=%q\n", err, got)
		os.Exit(1)
	}
	entries, err := os.ReadDir("/tmp")
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL ReadDir: %v\n", err)
		os.Exit(1)
	}
	found := false
	for _, e := range entries {
		if e.Name() == "go_smoke_test.txt" {
			found = true
			break
		}
	}
	if !found {
		fmt.Fprintln(os.Stderr, "FAIL ReadDir did not see go_smoke_test.txt")
		os.Exit(1)
	}
	_ = os.Remove(tmpPath)
	fmt.Printf("PASS file-io & readdir (%d entries in /tmp)\n", len(entries))

	// 6. os/exec zero-fork TaskSpawnEx with pipe stdout capture
	exePath, err := os.Executable()
	if err == nil && exePath != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, exePath, "--child", "hello_dinoforge")
		cmd.Env = append(os.Environ(), "DF_GO_CHILD=spawn_ex_ok")
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		var startErr error
		startErr = cmd.Start()
		cpid := -1
		if cmd.Process != nil {
			cpid = cmd.Process.Pid
		}
		var waitErr error
		if startErr == nil {
			waitErr = cmd.Wait()
		}
		cancel()
		out := outBuf.Bytes()
		if startErr != nil || waitErr != nil || !bytes.Contains(out, []byte("CHILD_OK arg=hello_dinoforge env=spawn_ex_ok")) {
			fmt.Fprintf(os.Stderr, "FAIL os/exec: cpid=%d ctxErr=%v startErr=%v waitErr=%v state=%v out=%q\n", cpid, ctx.Err(), startErr, waitErr, cmd.ProcessState, out)
			os.Exit(1)
		}
		fmt.Printf("PASS os/exec TaskSpawnEx: %s", out)
	} else {
		fmt.Printf("SKIP os/exec (Executable err=%v)\n", err)
	}

	// 7. crypto/x509 system cert pool (/etc/ssl/certs/ca-certificates.crt)
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		fmt.Fprintf(os.Stderr, "FAIL x509.SystemCertPool: err=%v\n", err)
		os.Exit(1)
	}
	if pemBytes, rerr := os.ReadFile("/etc/ssl/certs/ca-certificates.crt"); rerr == nil {
		p2 := x509.NewCertPool()
		if !p2.AppendCertsFromPEM(pemBytes) {
			fmt.Fprintln(os.Stderr, "FAIL AppendCertsFromPEM on ca-certificates.crt")
			os.Exit(1)
		}
		fmt.Printf("PASS crypto/x509: loaded ca-certificates.crt (%d bytes)\n", len(pemBytes))
	} else {
		fmt.Printf("PASS crypto/x509: SystemCertPool initialized (crt read=%v)\n", rerr)
	}

	// 8. Epoll netpoller + TCP / TLS client (optional --tcp host:port or --https url)
	httpsFailed := false
	for i := 1; i+1 < len(os.Args); i++ {
		switch os.Args[i] {
		case "--tcp":
			addr := os.Args[i+1]
			conn, derr := net.DialTimeout("tcp", addr, 5*time.Second)
			if derr != nil {
				fmt.Fprintf(os.Stderr, "FAIL TCP Dial %s: %v\n", addr, derr)
				os.Exit(1)
			}
			_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + addr + "\r\n\r\n"))
			buf := make([]byte, 256)
			rn, _ := conn.Read(buf)
			_ = conn.Close()
			fmt.Printf("PASS net/tcp dial %s (read %d bytes)\n", addr, rn)
		case "--https":
			url := os.Args[i+1]
			client := &http.Client{
				Timeout: 10 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: pool},
				},
			}
			resp, herr := client.Get(url)
			if herr != nil {
				fmt.Fprintf(os.Stderr, "FAIL HTTPS GET %s: %v\n", url, herr)
				diagHTTPS(url, pool)
				httpsFailed = true
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
			_ = resp.Body.Close()
			fmt.Printf("PASS net/tls HTTPS GET %s status=%d preview=%q\n", url, resp.StatusCode, string(body))
		}
	}
	if httpsFailed {
		os.Exit(1)
	}

	fmt.Println("ALL GO SMOKE CHECKS PASSED")
}

func diagHTTPS(rawURL string, pool *x509.CertPool) {
	rest := rawURL
	if len(rest) > 8 && rest[:8] == "https://" {
		rest = rest[8:]
	}
	host := rest
	path := "/"
	for idx := 0; idx < len(rest); idx++ {
		if rest[idx] == '/' {
			host = rest[:idx]
			path = rest[idx:]
			break
		}
	}
	t0 := time.Now()
	ips, lerr := net.LookupIP(host)
	fmt.Fprintf(os.Stderr, "  [diag %s] LookupIP elapsed=%v err=%v ips=%v\n", host, time.Since(t0), lerr, ips)
	t1 := time.Now()
	tcpConn, derr := net.DialTimeout("tcp", net.JoinHostPort(host, "443"), 5*time.Second)
	fmt.Fprintf(os.Stderr, "  [diag %s] TCP Dial elapsed=%v err=%v\n", host, time.Since(t1), derr)
	if derr != nil {
		return
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(8 * time.Second))
	t2 := time.Now()
	tconn := tls.Client(tcpConn, &tls.Config{
		ServerName: host,
		RootCAs:    pool,
		NextProtos: []string{"http/1.1"},
	})
	herr := tconn.Handshake()
	st := tconn.ConnectionState()
	fmt.Fprintf(os.Stderr, "  [diag %s] TLS Handshake elapsed=%v err=%v ver=0x%x alpn=%q\n",
		host, time.Since(t2), herr, st.Version, st.NegotiatedProtocol)
	if herr != nil {
		return
	}
	req := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: DinoForgeGo/1.0\r\nConnection: close\r\n\r\n"
	wn, werr := tconn.Write([]byte(req))
	fmt.Fprintf(os.Stderr, "  [diag %s] HTTP/1.1 Write n=%d err=%v\n", host, wn, werr)
	buf := make([]byte, 256)
	rn, rerr := tconn.Read(buf)
	fmt.Fprintf(os.Stderr, "  [diag %s] HTTP/1.1 Read n=%d err=%v preview=%q\n", host, rn, rerr, string(buf[:rn]))
}
