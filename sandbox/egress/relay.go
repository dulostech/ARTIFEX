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
// target until ln is closed.
func RelayListener(ln net.Listener, target string) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			return err
		}
		go relayConn(conn, target)
	}
}

func relayConn(client net.Conn, target string) {
	defer client.Close()
	var up net.Conn
	var err error
	deadline := time.Now().Add(1500 * time.Millisecond)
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
