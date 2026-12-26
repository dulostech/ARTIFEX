package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sebastianmkk/artifex/sandbox/egress"
)

const (
	// C2InternalPort is the port the thin listener binds inside the dedicated
	// C2 sandbox network. It is never published on the host; the app-container
	// relay on 0.0.0.0:<listen_port> forwards through the egress relay hop.
	C2InternalPort = 19001
	// c2RelayHopPort is the port the egress relay hop listens on inside the
	// egress container's upstream network.
	c2RelayHopPort = 19002

	c2ListenerBinaryName = "artifex-c2-listener"
)

// C2ListenerOptions configures the dedicated long-lived C2 listener sandbox.
type C2ListenerOptions struct {
	// Key scopes the sandbox container/network/resources.
	Key string
	// Image is the container image; empty uses cfg.Image.
	Image string
	// RuntimeDir is the per-start runtime directory (0700) mounted at
	// /run/artifex-c2. It contains the control Unix socket and per-start secret.
	RuntimeDir string
	// InternalPort is the port the listener binds inside the sandbox network.
	InternalPort int
	// ListenerBin overrides the listener binary path (tests).
	ListenerBin string
	// AppListener is the pre-bound host listener (0.0.0.0:<listen_port>) that
	// receives target TCP connections; the app relay accepts on it and forwards
	// through the egress relay hop to the sandbox listener.
	AppListener net.Listener
	// OnRelayError is called if the app relay stops unexpectedly before Close.
	OnRelayError func(error)
}

// C2Listener is one live dedicated C2 listener sandbox plus its app relay.
type C2Listener struct {
	infra     *infra
	name      string
	appLn     net.Listener
	relayDone chan struct{}
	closeOnce sync.Once
}

// ContainerName returns the dedicated C2 listener container name.
func (l *C2Listener) ContainerName() string {
	if l == nil {
		return ""
	}
	return l.name
}

var (
	c2RegistryMu sync.Mutex
	c2Registry   = map[*C2Listener]struct{}{}
)

func registerC2Listener(l *C2Listener) {
	c2RegistryMu.Lock()
	c2Registry[l] = struct{}{}
	c2RegistryMu.Unlock()
}

func unregisterC2Listener(l *C2Listener) {
	c2RegistryMu.Lock()
	delete(c2Registry, l)
	c2RegistryMu.Unlock()
}

// CloseAllC2 tears down every registered C2 listener sandbox. Called by
// CloseAll and by the server shutdown path.
func CloseAllC2(ctx context.Context) {
	c2RegistryMu.Lock()
	list := make([]*C2Listener, 0, len(c2Registry))
	for l := range c2Registry {
		list = append(list, l)
	}
	c2Registry = map[*C2Listener]struct{}{}
	c2RegistryMu.Unlock()
	for _, l := range list {
		_ = l.Close(ctx)
	}
}

func c2SandboxIP(subnet string) string {
	base := strings.TrimSuffix(subnet, ".0/24")
	return base + ".4"
}

const c2CleanupTimeout = 30 * time.Second

func cleanupC2Listener(l *C2Listener) {
	if l == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), c2CleanupTimeout)
	defer cancel()
	_ = l.Close(ctx)
}

// StartC2Listener starts the dedicated long-lived C2 listener sandbox: internal
// network + egress relay, read-only rootfs, dropped capabilities, the thin
// listener binary and the mounted per-start runtime directory. Startup is
// fail-closed: every failure tears down whatever this attempt created and
// returns an error; there is no host-listener fallback.
func StartC2Listener(ctx context.Context, cfg Config, opts C2ListenerOptions) (l *C2Listener, err error) {
	if !cfg.Docker() {
		return nil, fmt.Errorf("C2 listener sandbox requires ARTIFEX_SANDBOX_EXEC=docker/podman")
	}
	if opts.AppListener == nil {
		return nil, fmt.Errorf("%w: C2 listener requires a pre-bound app listener", ErrSpawn)
	}
	if strings.TrimSpace(opts.RuntimeDir) == "" {
		return nil, fmt.Errorf("%w: C2 listener requires a runtime dir", ErrSpawn)
	}
	image := opts.Image
	if image == "" {
		image = cfg.Image
	}
	internalPort := opts.InternalPort
	if internalPort <= 0 {
		internalPort = C2InternalPort
	}
	bin := strings.TrimSpace(opts.ListenerBin)
	if bin == "" {
		bin, err = c2ListenerBinary(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("%w: C2 listener binary: %v", ErrSpawn, err)
		}
	}

	key := strings.TrimSpace(opts.Key)
	if key == "" {
		key = "default"
	}
	inf := newInfra(cfg, "c2-"+key)
	// The C2 listener needs no internet egress; the proxy exists only as the
	// dual-homed relay hop between the host network and the sandbox network.
	inf.cfg.ExtraAllow = nil
	name := inf.slug + "-c2"
	l = &C2Listener{infra: inf, name: name, appLn: opts.AppListener}
	created := l
	defer func() {
		if err != nil {
			cleanupC2Listener(created)
			l = nil
		}
	}()
	if err := inf.ensureProxy(ctx); err != nil {
		return nil, err
	}
	_, _ = cli(ctx, inf.cfg, "rm", "-f", name)

	args := []string{
		"run", "-d", "--name", name,
		"--label", sandboxLabel + "=1",
		"--network", inf.netName,
		"--ip", c2SandboxIP(inf.subnet),
		"--read-only",
		"--tmpfs", "/tmp:rw,size=16m",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
	}
	args = append(args, resourceArgs(inf.cfg, "128", "256m", "0.5")...)
	args = append(args,
		"-e", "HOME=/tmp",
		"-v", opts.RuntimeDir+":/run/artifex-c2:rw",
		"-v", bin+":/c2listener:ro",
		"--entrypoint", "/c2listener",
		image,
		"-control-network", "unix",
		"-control-addr", "/run/artifex-c2/control.sock",
		"-secret-file", "/run/artifex-c2/secret",
		"-listen", fmt.Sprintf("0.0.0.0:%d", internalPort),
	)
	if out, err := cli(ctx, inf.cfg, args...); err != nil {
		return nil, fmt.Errorf("%w: C2 listener container: %v (%s)", ErrSpawn, err, strings.TrimSpace(out))
	}
	if err := waitC2Container(ctx, inf.cfg, name); err != nil {
		logs, _ := cli(ctx, inf.cfg, "logs", "--tail", "40", name)
		return nil, fmt.Errorf("%w: C2 listener not running: %v (%s)", ErrSpawn, err, strings.TrimSpace(logs))
	}

	upstreamIP, err := proxyUpstreamIP(ctx, inf.cfg, inf.proxyName, inf.upstreamNetwork())
	if err != nil {
		return nil, err
	}
	hopAddr := fmt.Sprintf("%s:%d", upstreamIP, c2RelayHopPort)
	if out, err := cli(ctx, inf.cfg, "exec", "-d", inf.proxyName, "/egress",
		"-relay-listen", hopAddr,
		"-relay-target", fmt.Sprintf("%s:%d", c2SandboxIP(inf.subnet), internalPort),
	); err != nil {
		return nil, fmt.Errorf("%w: C2 relay hop: %v (%s)", ErrSpawn, err, strings.TrimSpace(out))
	}

	relayDone := make(chan struct{})
	l.relayDone = relayDone
	go func() {
		defer close(relayDone)
		if err := egress.RelayListenerRetry(opts.AppListener, hopAddr, 1500*time.Millisecond); err != nil && opts.OnRelayError != nil {
			opts.OnRelayError(err)
		}
	}()
	registerC2Listener(l)
	return l, nil
}

// Close tears down the app relay, C2 listener container, egress relay container
// and network. Idempotent; always uses the caller's fresh bounded context.
func (l *C2Listener) Close(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		unregisterC2Listener(l)
		if l.appLn != nil {
			_ = l.appLn.Close()
		}
		if l.relayDone != nil {
			select {
			case <-l.relayDone:
			case <-time.After(2 * time.Second):
			}
		}
		if l.infra != nil {
			_, _ = cli(ctx, l.infra.cfg, "rm", "-f", l.name)
			l.infra.close(ctx)
		}
	})
	return nil
}

func waitC2Container(ctx context.Context, cfg Config, name string) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		running, err := cli(ctx, cfg, "inspect", "-f", "{{.State.Running}}", name)
		if err == nil {
			if strings.TrimSpace(running) != "true" {
				return fmt.Errorf("container exited")
			}
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// c2ListenerBinary returns a linux binary for the thin C2 listener. It prefers
// an operator override or an image-baked binary and otherwise cross-compiles it.
func c2ListenerBinary(ctx context.Context, cfg Config) (string, error) {
	if p := strings.TrimSpace(os.Getenv("ARTIFEX_SANDBOX_C2_BIN")); p != "" {
		return p, nil
	}
	if p := "/app/" + c2ListenerBinaryName; fileExists(p) {
		return p, nil
	}
	arch := containerArch(ctx, cfg)
	cache, err := os.UserCacheDir()
	if err != nil {
		cache = os.TempDir()
	}
	dir := filepath.Join(cache, "artifex", "sandbox")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	out := filepath.Join(dir, c2ListenerBinaryName+"-linux-"+arch)
	if freshC2Binary(out) {
		return out, nil
	}
	if _, err := exec.LookPath("go"); err != nil {
		return "", fmt.Errorf("no %s and Go toolchain unavailable to build it", out)
	}
	root := moduleRoot()
	if root == "" {
		return "", errors.New("cannot locate module root")
	}
	tmp, err := os.CreateTemp(dir, c2ListenerBinaryName+"-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	if err := os.Remove(tmpName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags", "-s -w", "-o", tmpName, "./cmd/artifex-c2-listener")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("build: %v (%s)", err, strings.TrimSpace(string(b)))
	}
	if err := os.Rename(tmpName, out); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return out, nil
}

func freshC2Binary(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	newest := st.ModTime()
	root := moduleRoot()
	if root == "" {
		return false
	}
	for _, dir := range []string{
		filepath.Join(root, "c2proto"),
		filepath.Join(root, "c2listener"),
		filepath.Join(root, "cmd", c2ListenerBinaryName),
	} {
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && strings.HasSuffix(p, ".go") && info.ModTime().After(newest) {
				newest = info.ModTime()
			}
			return nil
		})
	}
	return newest.Equal(st.ModTime())
}
