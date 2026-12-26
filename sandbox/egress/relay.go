package egress

import (
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// Relay forwards a published TCP port to a loopback-only service in the same
// container (Chromium's DevTools endpoint binds 127.0.0.1).
func Relay(listen, target string) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	log.Printf("relay listening on %s -> %s", listen, target)
	return RelayListener(ln, target)
}

// RelayListener accepts on an existing listener and forwards each connection to
// target with a single dial attempt until ln is closed.
func RelayListener(ln net.Listener, target string) error {
	return RelayListenerRetry(ln, target, 0)
}

// RelayListenerRetry accepts on an existing listener and forwards each
// connection to target until ln is closed. When retryWindow > 0, each upstream
// dial retries within retryWindow (used by the C2 relay hop while the sandbox
// listener finishes binding); a zero window performs a single dial.
func RelayListenerRetry(ln net.Listener, target string, retryWindow time.Duration) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		if retryWindow > 0 {
			go relayConnRetry(conn, target, retryWindow)
		} else {
			go relayConn(conn, target)
		}
	}
}

func relayConn(client net.Conn, target string) {
	defer client.Close()
	up, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer up.Close()
	pipeConn(client, up)
}

func relayConnRetry(client net.Conn, target string, retryWindow time.Duration) {
	defer client.Close()
	var up net.Conn
	var err error
	deadline := time.Now().Add(retryWindow)
	for {
		up, err = net.DialTimeout("tcp", target, time.Second)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer up.Close()
	pipeConn(client, up)
}

func pipeConn(client, up net.Conn) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			client.Close()
			up.Close()
		})
	}
	go func() { _, _ = io.Copy(up, client); closeBoth() }()
	_, _ = io.Copy(client, up)
	closeBoth()
}
