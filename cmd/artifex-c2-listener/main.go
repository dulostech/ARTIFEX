// Command artifex-c2-listener is the thin sandboxed raw-TCP C2 listener.
// It is mounted read-only into the dedicated C2 Podman sandbox and dials the
// per-start Unix control socket created by ARTIFEX.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/sebastianmkk/artifex/c2listener"
)

func main() {
	controlNetwork := flag.String("control-network", "unix", "control transport: unix or tcp")
	controlAddr := flag.String("control-addr", "/run/artifex-c2/control.sock", "control socket path or host:port")
	secretFile := flag.String("secret-file", "/run/artifex-c2/secret", "per-start control secret file")
	secret := flag.String("secret", "", "per-start control secret (used when -secret-file is empty)")
	listen := flag.String("listen", "0.0.0.0:19001", "raw TCP listen address")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cfg := c2listener.Config{
		ControlNetwork: *controlNetwork,
		ControlAddr:    *controlAddr,
		SecretFile:     *secretFile,
		Secret:         *secret,
		ListenAddr:     *listen,
		Logf: func(format string, args ...any) {
			log.Printf(format, args...)
		},
	}
	if err := c2listener.Run(ctx, cfg); err != nil {
		log.Printf("c2 listener stopped: %v", err)
		os.Exit(1)
	}
}
