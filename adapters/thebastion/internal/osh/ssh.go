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

// SSH runs commands as an administrator account of the bastion, one command per SSH connection at a time (The Bastion
// allows one session per connection); connections are kept and reused, and one that breaks is dropped. The bastion's host key must be in the known_hosts file: an unknown or changed key is refused.
type SSH struct {
	Addr     string // host:port of the bastion's SSH ingress
	User     string // the administrator account the adapter acts as
	Signer   ssh.Signer
	HostKeys ssh.HostKeyCallback
	// HostKeyAlgorithms are the host key algorithms asked for: those of the bastion's keys in known_hosts, so the
	// bastion shows a key that is there (otherwise it may show another type and the check reads it as a changed key).
	HostKeyAlgorithms []string
	Parallel          int // commands, and so connections, at once; 4 when zero

	mu    sync.Mutex
	slots chan struct{}    // commands running
	idle  chan *ssh.Client // connections kept for the next command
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
	kh, err := os.ReadFile(knownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("osh: the bastion's known_hosts: %w", err)
	}
	algos := HostKeyAlgorithms(kh, addr)
	if len(algos) == 0 {
		return nil, fmt.Errorf("osh: %s holds no key for %s: add the bastion's host key (ssh-keyscan, checked against "+
			"the bastion's console)", knownHostsFile, addr)
	}
	return &SSH{Addr: addr, User: user, Signer: signer, HostKeys: hk, HostKeyAlgorithms: algos}, nil
}

// HostKeyAlgorithms lists the host key algorithms of addr's keys in a known_hosts file, in the file's order; an RSA key
// is asked for by its SHA-2 signatures only.
func HostKeyAlgorithms(knownHosts []byte, addr string) []string {
	want := knownhosts.Normalize(addr)
	var out []string
	seen := map[string]bool{}
	add := func(a string) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for rest := knownHosts; len(rest) > 0; {
		marker, hosts, key, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			break
		}
		rest = next
		if marker == "revoked" || !matches(hosts, want, addr) {
			continue
		}
		switch t := key.Type(); t {
		case ssh.KeyAlgoRSA:
			add(ssh.KeyAlgoRSASHA512)
			add(ssh.KeyAlgoRSASHA256)
		default:
			add(t)
		}
	}
	return out
}

// matches says whether a known_hosts line's hosts name addr; a hashed name is checked through the callback instead,
// so it counts as a match here.
func matches(hosts []string, want, addr string) bool {
	for _, h := range hosts {
		if h == want || h == addr || (len(h) > 0 && h[0] == '|') {
			return true
		}
	}
	return false
}

func (s *SSH) init() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.slots == nil {
		n := s.Parallel
		if n <= 0 {
			n = 4
		}
		s.slots = make(chan struct{}, n)
		s.idle = make(chan *ssh.Client, n)
	}
}

// get takes an idle connection or opens one. The Bastion allows one session per connection (sshd MaxSessions 1, seen
// on 3.24.01), so each command has a connection of its own while it runs, and Parallel bounds the connections.
func (s *SSH) get(ctx context.Context) (*ssh.Client, error) {
	select {
	case c := <-s.idle:
		return c, nil
	default:
	}
	cfg := &ssh.ClientConfig{User: s.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(s.Signer)}, HostKeyCallback: s.HostKeys,
		HostKeyAlgorithms: s.HostKeyAlgorithms, Timeout: 15 * time.Second}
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
	return ssh.NewClient(c, chans, reqs), nil
}

// put keeps a healthy connection for the next command, or closes it when the pool is full.
func (s *SSH) put(c *ssh.Client) {
	select {
	case s.idle <- c:
	default:
		_ = c.Close()
	}
}

// Run runs command in a new session and returns its output (stdout, then stderr). A non-zero exit is not an error.
func (s *SSH) Run(ctx context.Context, command string) ([]byte, error) {
	s.init()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c, err := s.get(ctx)
	if err != nil {
		return nil, err
	}
	sess, err := c.NewSession()
	if err != nil {
		// an idle connection the bastion closed meanwhile: one fresh try
		_ = c.Close()
		if c, err = s.get(ctx); err != nil {
			return nil, err
		}
		if sess, err = c.NewSession(); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	var out, errOut bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errOut
	done := make(chan error, 1)
	go func() { done <- sess.Run(command) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = sess.Close()
		_ = c.Close()
		return nil, ctx.Err()
	}
	_ = sess.Close()
	var exit *ssh.ExitError
	if err != nil && !errors.As(err, &exit) {
		_ = c.Close()
		return nil, err
	}
	s.put(c)
	return append(out.Bytes(), errOut.Bytes()...), nil
}

// Close ends the idle connections.
func (s *SSH) Close() error {
	s.init()
	for {
		select {
		case c := <-s.idle:
			_ = c.Close()
		default:
			return nil
		}
	}
}
