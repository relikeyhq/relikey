// SPDX-License-Identifier: EUPL-1.2

// relikey-thebastion is the edge agent's adapter for The Bastion (OVHcloud): it listens on a Unix socket for
// relikey-bastion-v1 and drives the bastion's --osh commands over SSH as an administrator account (decision 0035).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"relikey/adapters/thebastion/internal/adapter"
	"relikey/adapters/thebastion/internal/osh"
)

func main() {
	socket := flag.String("socket", "", "the Unix socket the agent connects to (agent.json bastion.adapter_socket)")
	mode := flag.Uint("socket-mode", 0o600, "the socket's permissions: only the agent may open it")
	addr := flag.String("bastion", "", "host:port of The Bastion's SSH ingress")
	user := flag.String("user", "", "the administrator account the adapter acts as")
	key := flag.String("key", "", "the administrator's private key file")
	known := flag.String("known-hosts", "", "a known_hosts file holding the bastion's host key")
	flag.Parse()
	if *socket == "" || *addr == "" || *user == "" || *key == "" || *known == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*socket, fs.FileMode(*mode), *addr, *user, *key, *known); err != nil {
		log.Fatal(err)
	}
}

func run(socket string, mode fs.FileMode, addr, user, key, known string) error {
	r, err := osh.NewSSH(addr, user, key, known)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the old socket %s: %w", socket, err)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, mode); err != nil {
		_ = l.Close()
		return fmt.Errorf("the socket's permissions: %w", err)
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-stop; _ = l.Close() }()
	log.Printf("relikey-thebastion: %s as %s, listening on %s", addr, user, socket)
	adapter.Serve(l, &adapter.Adapter{R: r}, 18*time.Second)
	return nil
}
