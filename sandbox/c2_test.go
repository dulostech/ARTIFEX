package sandbox

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeCLIScript = `#!/bin/sh
echo "$@" >> "$FAKE_LOG"
case "$1" in
  info|version) echo amd64 ;;
  network)
    case "$2" in
      create) echo "network exists: fake"; exit 1 ;;
      *) exit 0 ;;
    esac ;;
  inspect)
    case "$*" in
      *NetworkSettings*) echo "${FAKE_IP:-10.88.0.2}" ;;
      *-c2*)
        if [ -n "$FAKE_NOT_RUNNING_C2" ]; then echo false; else echo true; fi ;;
      *) if [ -n "$FAKE_NOT_RUNNING" ]; then echo false; else echo true; fi ;;
    esac ;;
  logs) echo "egress proxy listening" ;;
  run)
    case "$*" in
      *-control-network*)
        if [ -n "$FAKE_FAIL_C2_RUN" ]; then echo "fake C2 run failure"; exit 1; fi ;;
    esac
    if [ -n "$FAKE_FAIL_RUN" ]; then echo "fake run failure"; exit 1; fi
    echo "fake-container-id" ;;
  exec)
    if [ -n "$FAKE_FAIL_EXEC" ]; then echo "fake exec failure"; exit 1; fi
    exit 0 ;;
  *) exit 0 ;;
esac
`

func installFakeCLI(t *testing.T) (cli string, logPath string) {
	t.Helper()
	dir := t.TempDir()
	cli = filepath.Join(dir, "fake-podman")
	if err := os.WriteFile(cli, []byte(fakeCLIScript), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath = filepath.Join(dir, "fake.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_LOG", logPath)
	return cli, logPath
}

func readFakeLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestC2SandboxIP(t *testing.T) {
	if got := c2SandboxIP("10.99.7.0/24"); got != "10.99.7.4" {
		t.Fatalf("c2SandboxIP = %q", got)
	}
}

func TestStartC2ListenerRequiresDockerAndOptions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := StartC2Listener(context.Background(), Config{Mode: ModeHost}, C2ListenerOptions{RuntimeDir: t.TempDir(), AppListener: ln}); err == nil || !strings.Contains(err.Error(), "ARTIFEX_SANDBOX_EXEC") {
		t.Fatalf("host mode err = %v", err)
	}
	if _, err := StartC2Listener(context.Background(), Config{Mode: ModeDocker}, C2ListenerOptions{RuntimeDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "pre-bound app listener") {
		t.Fatalf("missing app listener err = %v", err)
	}
	if _, err := StartC2Listener(context.Background(), Config{Mode: ModeDocker}, C2ListenerOptions{AppListener: ln}); err == nil || !strings.Contains(err.Error(), "runtime dir") {
		t.Fatalf("missing runtime dir err = %v", err)
	}
}

func TestStartC2ListenerHardenedArgsAndCleanup(t *testing.T) {
	cli, logPath := installFakeCLI(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "artifex-c2-listener")
	if err := os.WriteFile(bin, []byte("fake binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	cfg := Config{Mode: ModeDocker, CLI: cli, Image: "test-image", EgressBin: "/bin/sh"}

	l, err := StartC2Listener(context.Background(), cfg, C2ListenerOptions{
		Key: "global", Image: cfg.Image, RuntimeDir: runDir, ListenerBin: bin, AppListener: ln,
	})
	if err != nil {
		t.Fatalf("StartC2Listener: %v", err)
	}
	if !strings.Contains(l.ContainerName(), "-c2") {
		t.Fatalf("container name = %q", l.ContainerName())
	}
	log := readFakeLog(t, logPath)
	for _, want := range []string{
		"run -d --name " + l.ContainerName(),
		"--label artifex.sandbox=1",
		"--read-only",
		"--cap-drop ALL",
		"--security-opt no-new-privileges",
		"--pids-limit 128",
		"--memory 256m",
		"--cpus 0.5",
		"-v " + runDir + ":/run/artifex-c2:rw",
		"-v " + bin + ":/c2listener:ro",
		"--entrypoint /c2listener",
		"-control-network unix",
		"-control-addr /run/artifex-c2/control.sock",
		"-secret-file /run/artifex-c2/secret",
		"-listen 0.0.0.0:19001",
		"exec -d " + l.infra.proxyName + " /egress -relay-listen 10.88.0.2:19002 -relay-target " + c2SandboxIP(l.infra.subnet) + ":19001",
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("fake CLI log missing %q\n%s", want, log)
		}
	}
	for _, forbid := range []string{"-p ", "--publish", "/app/data", "secret.key", "--privileged"} {
		if strings.Contains(log, forbid) {
			t.Fatalf("fake CLI log unexpectedly contains %q", forbid)
		}
	}

	// Close tears down the container, the proxy, the network and the app
	// listener. It is idempotent.
	if err := l.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := l.Close(context.Background()); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	log = readFakeLog(t, logPath)
	for _, want := range []string{
		"rm -f " + l.ContainerName(),
		"rm -f " + l.infra.proxyName,
		"network rm " + l.infra.netName,
	} {
		if !strings.Contains(log, want) {
			t.Fatalf("cleanup log missing %q\n%s", want, log)
		}
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("app listener not closed: %v", err)
	}
}

func TestStartC2ListenerAppRelayForwards(t *testing.T) {
	cli, _ := installFakeCLI(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "artifex-c2-listener")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Fake proxy upstream IP is 127.0.0.1; the relay hop port is fixed.
	echo, err := net.Listen("tcp", "127.0.0.1:19002")
	if err != nil {
		t.Skipf("relay hop port unavailable: %v", err)
	}
	defer echo.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	t.Setenv("FAKE_IP", "127.0.0.1")
	cfg := Config{Mode: ModeDocker, CLI: cli, Image: "test-image", EgressBin: "/bin/sh"}
	l, err := StartC2Listener(context.Background(), cfg, C2ListenerOptions{
		Key: "relay", RuntimeDir: t.TempDir(), ListenerBin: bin, AppListener: ln,
	})
	if err != nil {
		t.Fatalf("StartC2Listener: %v", err)
	}
	defer l.Close(context.Background())

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial app relay: %v", err)
	}
	defer conn.Close()
	msg := []byte("relay-check")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("relay read: %v", err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("relay echoed %q", buf)
	}
}

func TestStartC2ListenerFailClosedCleansUp(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "container run fails", env: map[string]string{"FAKE_FAIL_C2_RUN": "1"}, want: "C2 listener container"},
		{name: "container not running", env: map[string]string{"FAKE_NOT_RUNNING_C2": "1"}, want: "C2 listener not running"},
		{name: "relay hop exec fails", env: map[string]string{"FAKE_FAIL_EXEC": "1"}, want: "C2 relay hop"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, logPath := installFakeCLI(t)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(t.TempDir(), "artifex-c2-listener")
			if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
				t.Fatal(err)
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg := Config{Mode: ModeDocker, CLI: cli, Image: "test-image", EgressBin: "/bin/sh"}
			l, err := StartC2Listener(context.Background(), cfg, C2ListenerOptions{
				Key: tc.name, RuntimeDir: t.TempDir(), ListenerBin: bin, AppListener: ln,
			})
			if err == nil || l != nil {
				t.Fatalf("expected fail-closed error, got l=%v err=%v", l, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
			log := readFakeLog(t, logPath)
			if !strings.Contains(log, "rm -f ") || !strings.Contains(log, "network rm ") {
				t.Fatalf("cleanup did not run after failure:\n%s", log)
			}
			if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("app listener not closed after failure: %v", err)
			}
		})
	}
}

func TestCloseAllC2ClosesRegisteredListeners(t *testing.T) {
	cli, logPath := installFakeCLI(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "artifex-c2-listener")
	if err := os.WriteFile(bin, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Mode: ModeDocker, CLI: cli, Image: "test-image", EgressBin: "/bin/sh"}
	l, err := StartC2Listener(context.Background(), cfg, C2ListenerOptions{
		Key: "closeall", RuntimeDir: t.TempDir(), ListenerBin: bin, AppListener: ln,
	})
	if err != nil {
		t.Fatalf("StartC2Listener: %v", err)
	}
	CloseAllC2(context.Background())
	if got := l.ContainerName(); got == "" {
		t.Fatal("missing container name")
	}
	log := readFakeLog(t, logPath)
	if !strings.Contains(log, "rm -f "+l.ContainerName()) {
		t.Fatalf("CloseAllC2 did not remove container:\n%s", log)
	}
	c2RegistryMu.Lock()
	n := len(c2Registry)
	c2RegistryMu.Unlock()
	if n != 0 {
		t.Fatalf("C2 registry not empty: %d", n)
	}
}
