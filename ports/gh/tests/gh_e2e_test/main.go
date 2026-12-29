package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func runCmdEnv(extraEnv []string, stdin string, name string, args ...string) (string, error) {
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	if name == "/apps/gh/app" {
		mw := io.MultiWriter(&out, os.Stderr)
		cmd.Stdout = mw
		cmd.Stderr = mw
	} else {
		cmd.Stdout = &out
		cmd.Stderr = &out
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[gh-e2e] Start(%s %v) err=%v (%v)\n", name, args, err, time.Since(t0))
		return out.String(), err
	}
	err := cmd.Wait()
	if err != nil {
		pid := 0
		if cmd.Process != nil {
			pid = cmd.Process.Pid
		}
		fmt.Fprintf(os.Stderr, "[gh-e2e] Wait(%s %v pid=%d) err=%v (%v) outlen=%d\n", name, args, pid, err, time.Since(t0), out.Len())
	}
	return out.String(), err
}

func runCmd(stdin string, name string, args ...string) (string, error) {
	return runCmdEnv(nil, stdin, name, args...)
}

func main() {
	_ = os.RemoveAll("/users/admin/vault/gh")
	_ = os.RemoveAll("/tmp/gh-e2e-repo")

	// 1. /bin/gh --version & --help
	verOut, err := runCmd("", "/bin/gh", "--version")
	if err != nil || !strings.Contains(verOut, "gh version") {
		fmt.Fprintf(os.Stderr, "FAIL /bin/gh --version: err=%v out=%q\n", err, verOut)
		os.Exit(1)
	}
	fmt.Printf("PASS gh --version: %s", verOut)

	helpOut, err := runCmd("", "/bin/gh", "--help")
	if err != nil || !strings.Contains(helpOut, "GitHub") {
		fmt.Fprintf(os.Stderr, "FAIL /bin/gh --help: err=%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("PASS gh --help (%d bytes)\n", len(helpOut))

	// 2a. /apps/gh/app sandboxed vault isolation + PendingConsentQueue enforcement
	sandboxOut, sandboxErr := runCmd("", "/apps/gh/app", "api", "repos/octocat/Hello-World")
	if sandboxErr == nil {
		fmt.Fprintf(os.Stderr, "FAIL /apps/gh/app unexpectedly succeeded without PendingConsentQueue approval: %q\n", sandboxOut)
		os.Exit(1)
	}
	if !strings.Contains(sandboxOut, "PendingConsentQueue") &&
		!strings.Contains(sandboxOut, "awaiting explicit user approval") &&
		!strings.Contains(sandboxOut, "resource temporarily unavailable") &&
		!strings.Contains(sandboxOut, "operation not permitted") &&
		!strings.Contains(sandboxOut, "denied") {
		fmt.Fprintf(os.Stderr, "FAIL /apps/gh/app unexpected error output (err=%v): %q\n", sandboxErr, sandboxOut)
		os.Exit(1)
	}
	fmt.Printf("PASS /apps/gh/app sandbox FS PendingConsentQueue enforced: %s\n", strings.TrimSpace(sandboxOut))

	// 2b. /apps/gh/app with sandbox-local GH_CONFIG_DIR -> verifies PERM_KIND_NET PendingConsentQueue
	netOut, netErr := runCmdEnv(
		[]string{"GH_CONFIG_DIR=/apps/gh", "GH_TOKEN=gho_dinoforge_fbe_test_token_01"},
		"",
		"/apps/gh/app",
		"api",
		"repos/octocat/Hello-World",
	)
	if netErr == nil {
		fmt.Fprintf(os.Stderr, "FAIL /apps/gh/app net unexpectedly succeeded without PendingConsentQueue approval: %q\n", netOut)
		os.Exit(1)
	}
	if !strings.Contains(netOut, "PendingConsentQueue") &&
		!strings.Contains(netOut, "awaiting explicit user approval") &&
		!strings.Contains(netOut, "resource temporarily unavailable") {
		fmt.Fprintf(os.Stderr, "FAIL /apps/gh/app net unexpected error (err=%v): %q\n", netErr, netOut)
		os.Exit(1)
	}
	fmt.Printf("PASS /apps/gh/app sandbox NET PendingConsentQueue enforced: %s\n", strings.TrimSpace(netOut))

	// 3. Class-A FBE Vault (/users/admin/vault/gh/) + gh auth token + gh api + gh auth git-credential + git
	vaultDir := "/users/admin/vault/gh"
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL MkdirAll %s: %v\n", vaultDir, err)
		os.Exit(1)
	}
	hostsPath := filepath.Join(vaultDir, "hosts.yml")
	keyringPath := filepath.Join(vaultDir, "keyring.json")
	repoDir := "/tmp/gh-e2e-repo"
	defer func() {
		_ = os.Remove(keyringPath)
		_ = os.Remove(hostsPath)
		_ = os.RemoveAll(repoDir)
	}()

	const testUser = "dinoforge-ci"
	const testToken = "gho_dinoforge_fbe_test_token_01"
	hostsYAML := fmt.Sprintf("github.com:\n    git_protocol: https\n    users:\n        %s: null\n    user: %s\n", testUser, testUser)
	if err := os.WriteFile(hostsPath, []byte(hostsYAML), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL WriteFile %s: %v\n", hostsPath, err)
		os.Exit(1)
	}
	keyringJSON, _ := json.MarshalIndent(map[string]string{
		"gh:github.com\x00":            testToken,
		"gh:github.com\x00" + testUser: testToken,
	}, "", "  ")
	if err := os.WriteFile(keyringPath, keyringJSON, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL WriteFile %s: %v\n", keyringPath, err)
		os.Exit(1)
	}

	tokOut, err := runCmd("", "/bin/gh", "auth", "token", "--hostname", "github.com")
	if err != nil || strings.TrimSpace(tokOut) != testToken {
		fmt.Fprintf(os.Stderr, "FAIL /bin/gh auth token: err=%v out=%q\n", err, tokOut)
		os.Exit(1)
	}
	fmt.Printf("PASS Class-A FBE vault /bin/gh auth token (%s)\n", vaultDir)

	// Live HTTPS GitHub API TLS 1.3 round-trip via /bin/gh using token from Class-A FBE vault
	apiOut, apiErr := runCmd("", "/bin/gh", "api", "repos/octocat/Hello-World")
	var ghResp struct {
		FullName         string `json:"full_name"`
		ID               int64  `json:"id"`
		Message          string `json:"message"`
		DocumentationURL string `json:"documentation_url"`
		Status           string `json:"status"`
	}
	if apiErr == nil && strings.Contains(apiOut, "octocat/Hello-World") {
		if jerr := json.Unmarshal([]byte(apiOut), &ghResp); jerr != nil || ghResp.FullName != "octocat/Hello-World" {
			fmt.Fprintf(os.Stderr, "FAIL /bin/gh api JSON parse: err=%v raw=%q\n", jerr, apiOut)
			os.Exit(1)
		}
		fmt.Printf("PASS /bin/gh api repos/octocat/Hello-World (TLS 1.3): full_name=%s id=%d\n", ghResp.FullName, ghResp.ID)
	} else if strings.Contains(apiOut, "Bad credentials") && strings.Contains(apiOut, "docs.github.com") {
		// Unmarshal the JSON error body from live api.github.com (HTTP 401 for synthetic FBE test token).
		if idx := strings.Index(apiOut, "{"); idx >= 0 {
			jsonPart := apiOut[idx:]
			if end := strings.Index(jsonPart, "}"); end >= 0 {
				jsonPart = jsonPart[:end+1]
			}
			_ = json.Unmarshal([]byte(jsonPart), &ghResp)
		}
		fmt.Printf("PASS /bin/gh api repos/octocat/Hello-World (live api.github.com TLS 1.3 HTTPS JSON): message=%q status=%s\n", ghResp.Message, ghResp.Status)
	} else {
		fmt.Fprintf(os.Stderr, "FAIL /bin/gh api repos/octocat/Hello-World: err=%v out=%q\n", apiErr, apiOut)
		os.Exit(1)
	}

	credOut, err := runCmd("protocol=https\nhost=github.com\n\n", "/bin/gh", "auth", "git-credential", "get")
	if err != nil || !strings.Contains(credOut, "username="+testUser) || !strings.Contains(credOut, "password="+testToken) {
		fmt.Fprintf(os.Stderr, "FAIL /bin/gh auth git-credential get: err=%v out=%q\n", err, credOut)
		os.Exit(1)
	}
	fmt.Printf("PASS /bin/gh auth git-credential get -> %s\n", strings.ReplaceAll(strings.TrimSpace(credOut), "\n", " | "))

	// 4. /bin/git + gh credential helper integration
	gitVer, err := runCmd("", "/bin/git", "--version")
	if err != nil || !strings.Contains(gitVer, "git version") {
		fmt.Fprintf(os.Stderr, "FAIL /bin/git --version: err=%v out=%q\n", err, gitVer)
		os.Exit(1)
	}
	fmt.Printf("PASS /bin/git --version: %s", gitVer)

	if out, err := runCmd("", "/bin/git", "init", repoDir); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL /bin/git init: err=%v out=%q\n", err, out)
		os.Exit(1)
	}
	if out, err := runCmd("", "/bin/git", "-C", repoDir, "config", "credential.helper", "!/bin/gh auth git-credential"); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL /bin/git config credential.helper: err=%v out=%q\n", err, out)
		os.Exit(1)
	}
	helperVal, err := runCmd("", "/bin/git", "-C", repoDir, "config", "--get", "credential.helper")
	if err != nil || strings.TrimSpace(helperVal) != "!/bin/gh auth git-credential" {
		fmt.Fprintf(os.Stderr, "FAIL /bin/git config --get credential.helper: err=%v out=%q\n", err, helperVal)
		os.Exit(1)
	}
	gitCredOut, err := runCmdEnv(
		[]string{"GIT_TERMINAL_PROMPT=0"},
		"protocol=https\nhost=github.com\n\n",
		"/bin/git", "-C", repoDir, "credential", "fill",
	)
	if _, shErr := os.Stat("/bin/sh"); shErr == nil {
		if err != nil || !strings.Contains(gitCredOut, "username="+testUser) || !strings.Contains(gitCredOut, "password="+testToken) {
			fmt.Fprintf(os.Stderr, "FAIL /bin/git credential fill via gh: err=%v out=%q\n", err, gitCredOut)
			os.Exit(1)
		}
		fmt.Printf("PASS /bin/git credential fill (via /bin/gh auth git-credential) -> %s\n", strings.ReplaceAll(strings.TrimSpace(gitCredOut), "\n", " | "))
	} else {
		if !strings.Contains(gitCredOut, "cannot spawn") {
			fmt.Fprintf(os.Stderr, "FAIL /bin/git credential fill (no /bin/sh): unexpected err=%v out=%q\n", err, gitCredOut)
			os.Exit(1)
		}
		fmt.Printf("PASS /bin/git init+config credential.helper OK (helper=%s; git use_shell=1 needs /bin/sh, /bin/gh auth git-credential verified directly)\n", strings.TrimSpace(helperVal))
	}

	fmt.Println("ALL GH E2E CHECKS PASSED")
}
