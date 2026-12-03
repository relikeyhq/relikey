// SPDX-License-Identifier: EUPL-1.2

package osh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSH runs commands as an administrator account of the bastion over one SSH connection, opened on first use and again
// after it breaks. The bastion's host key must be in the known_hosts file: an unknown or changed key is refused.
type SSH struct {
	Addr     string // host:port of the bastion's SSH ingress
	User     string // the administrator account the adapter acts as
	Signer   ssh.Signer
	HostKeys ssh.HostKeyCallback
	Parallel int // sessions at once on the connection; 4 when zero

	mu     sync.Mutex
	client *ssh.Client
	slots  chan struct{}
}

// NewSSH reads the private key and the known_hosts file.
func NewSSH(addr, user, keyFile, knownHostsFile string) (*SSH, error) {
	pem, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("osh: the administrator's key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, fmt.Errorf("osh: the administrator's key %s: %w", keyFile, err)
	}
	hk, err := knownhosts.New(knownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("osh: the bastion's known_hosts: %w", err)
	}
	return &SSH{Addr: addr, User: user, Signer: signer, HostKeys: hk}, nil
}

func (s *SSH) conn(ctx context.Context) (*ssh.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.slots == nil {
		n := s.Parallel
		if n <= 0 {
			n = 4
		}
		s.slots = make(chan struct{}, n)
	}
	if s.client != nil {
		return s.client, nil
	}
	cfg := &ssh.ClientConfig{User: s.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(s.Signer)}, HostKeyCallback: s.HostKeys,
		Timeout: 15 * time.Second}
	d := net.Dialer{Timeout: 15 * time.Second}
	nc, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, err
	}
	c, chans, reqs, err := ssh.NewClientConn(nc, s.Addr, cfg)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	s.client = ssh.NewClient(c, chans, reqs)
	return s.client, nil
}

func (s *SSH) drop(c *ssh.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == c {
		_ = c.Close()
		s.client = nil
	}
}

// Run runs command in a new session and returns its output (stdout, then stderr). A non-zero exit is not an error.
func (s *SSH) Run(ctx context.Context, command string) ([]byte, error) {
	c, err := s.conn(ctx)
	if err != nil {
		return nil, err
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	sess, err := c.NewSession()
	if err != nil {
		s.drop(c)
		return nil, err
	}
	defer sess.Close()
	var out, errOut bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errOut
	done := make(chan error, 1)
	go func() { done <- sess.Run(command) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = sess.Close()
		return nil, ctx.Err()
	}
	var exit *ssh.ExitError
	if err != nil && !errors.As(err, &exit) {
		s.drop(c)
		return nil, err
	}
	return append(out.Bytes(), errOut.Bytes()...), nil
}

// Close ends the connection.
func (s *SSH) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client == nil {
		return nil
	}
	err := s.client.Close()
	s.client = nil
	return err
}
