// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"relikey/agent/internal/agent"
	"relikey/agent/internal/clock"
	"relikey/agent/internal/kcedge"
	"relikey/agent/internal/unlock"
)

// unlockSetup builds this node's phoned-unlock settings from agent.json: its unlock key, the pinned desk unlock key,
// the targets deploy/edge/targets.py recorded, and the ceiling the agent's tick last verified (decision 0030).
func unlockSetup(c *Config, st *unlock.State) (unlock.Params, error) {
	if c.Unlock.KeyFile == "" || c.Unlock.DeskKey == "" {
		return unlock.Params{}, errors.New("phoned unlock is not set up on this node: unlock.key_file and unlock.desk_key " +
			"in agent.json (decision 0030)")
	}
	uk, err := unlockKey(c.Unlock.KeyFile)
	if err != nil {
		return unlock.Params{}, err
	}
	ek, err := enrolmentKey(c.EnrolmentKeyFile)
	if err != nil {
		return unlock.Params{}, err
	}
	node := kcedge.KeyID(hex.EncodeToString(ek.Public().(ed25519.PublicKey)))
	roles, err := unlock.LoadTargets(c.StateDir)
	if err != nil {
		return unlock.Params{}, err
	}
	p := unlock.Params{Edge: c.Edge, Node: node, Targets: roles, MaxMinutes: c.Unlock.MaxMinutes,
		ChallengeLife: time.Duration(c.Unlock.ChallengeMinutes) * time.Minute, WrongPerHour: c.Unlock.WrongPerHour,
		Lockout:    time.Duration(c.Unlock.LockoutMinutes) * time.Minute,
		RequirePIN: c.Unlock.RequirePIN == nil || *c.Unlock.RequirePIN,
		Secret: func() ([]byte, error) {
			return kcedge.UnlockSecret(uk, c.Unlock.DeskKey, kcedge.UnlockPublicString(uk), c.Edge, node)
		}}
	if st != nil && st.Ceiling != "" {
		p.Judge = unlock.CeilingJudge(st.Ceiling, st.LeaseRoles)
	}
	if st != nil {
		p = p.Tighten(st.Limits) // the bundle's unlock_limits: min(policy, own), never looser (edge protocol 1.7)
	}
	return p, p.Check()
}

// unlockFlags are the flags every unlock command takes: the configuration and which entry runs it.
func unlockFlags(name string) (*flag.FlagSet, *string, *string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	cfg := fs.String("config", "/etc/relikey/agent.json", "configuration file")
	entry := &onceString{v: unlock.EntryAdmin}
	fs.Var(entry, "entry", "admin (the site admin, in the agent's container) or self (the self-service account); given once")
	return fs, cfg, &entry.v
}

// onceString is a flag that may be given once: a second -entry is refused, never the last one winning, so a wrapper
// that appends a person's arguments to its own fixed ones cannot be turned into the admin entry (security review 2026-12
// 2026-12-01, E-M5).
type onceString struct {
	v   string
	set bool
}

func (o *onceString) String() string { return o.v }

func (o *onceString) Set(s string) error {
	if o.set {
		return errors.New("given more than once: the entry is fixed by the command that runs this")
	}
	o.v, o.set = s, true
	return nil
}

// unlockRun loads the configuration and runs fn on the unlock state under its lock. The self-service entry works only
// where the site turned it on (decision 0030 point 3: off by default).
func unlockRun(cfgPath, entry string, fn func(*Config, unlock.Params, *unlock.State) error) error {
	c, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	if err := entryAllowed(c, entry); err != nil {
		return err
	}
	return unlock.Update(c.StateDir, func(st *unlock.State) error {
		p, err := unlockSetup(c, st)
		if err != nil {
			return err
		}
		return fn(c, p, st)
	})
}

// unlockEnforcing refuses a challenge, proof or grant on a node in shadow mode (security review 2026-12): a spare
// applies nothing, so a grant there would sit unapplied, reported from a node that 0028 says changes nothing, and
// come alive at a promotion. Phoned unlock runs on the node that enforces.
func unlockEnforcing(c *Config) error {
	if c.Mode != agent.Enforce {
		return errors.New("this node runs in shadow mode (a spare, or a trial beside the bastion), so it grants no phoned " +
			"unlock: use the node that enforces, or promote this one first (relikey-agent promote)")
	}
	return nil
}

// entryAllowed refuses the self-service entry unless agent.json turns it on, and any entry it does not know.
func entryAllowed(c *Config, entry string) error {
	switch entry {
	case unlock.EntryAdmin:
		return nil
	case unlock.EntrySelf:
		if !c.Unlock.SelfService {
			return errors.New("self-service phoned unlock is off on this edge (unlock.self_service in agent.json): ask the site admin")
		}
		return nil
	}
	return fmt.Errorf("unknown entry %q: admin or self", entry)
}

// readArg reads a file, or standard input for "-".
func readArg(path string) (string, error) {
	if path == "-" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
		return string(b), err
	}
	b, err := os.ReadFile(path)
	return string(b), err
}

// unlockChallenge starts a phoned unlock and prints the text the person signs with their security key.
func unlockChallenge(args []string) error {
	fs, cfg, entry := unlockFlags("unlock-challenge")
	person := fs.String("person", "", "the person's anchor as KeyClerk names them (scheme:value)")
	target := fs.String("target", "", "the target to reach")
	minutes := fs.Int("minutes", 0, "how long, in minutes")
	key := fs.String("ssh-key", "", "the person's security-key public key file (OpenSSH .pub), - for standard input")
	_ = fs.Parse(args)
	if *person == "" || *target == "" || *minutes == 0 || *key == "" {
		return errors.New("usage: relikey-agent unlock-challenge -person ANCHOR -target T -minutes M -ssh-key FILE")
	}
	line, err := readArg(*key)
	if err != nil {
		return err
	}
	return unlockRun(*cfg, *entry, func(c *Config, p unlock.Params, st *unlock.State) error {
		if err := unlockEnforcing(c); err != nil {
			return err
		}
		ch, err := unlock.NewChallenge(st, clock.System{}, p, rand.Reader, *entry, *person, *target, *minutes, line)
		if err != nil {
			return err
		}
		fmt.Printf("challenge %s for %s on %s, %d minutes, key %s\n", unlock.Group(ch.Nonce), ch.Person, ch.Target,
			ch.Minutes, ch.Fingerprint)
		fmt.Println("sign this with the security key (touch it, and give its PIN), then run unlock-prove:")
		fmt.Println()
		fmt.Printf("  printf '%%s' '%s' | ssh-keygen -Y sign -f YOUR_KEY -n %s > proof.sig\n",
			unlock.ProofText(p.Edge, p.Node, ch.Nonce), unlock.Namespace)
		fmt.Printf("  relikey-agent unlock-prove -nonce %s -proof proof.sig\n", ch.Nonce)
		return nil
	})
}

// unlockProve checks the presence proof and prints what the person reads to the approver.
func unlockProve(args []string) error {
	fs, cfg, entry := unlockFlags("unlock-prove")
	nonce := fs.String("nonce", "", "the challenge's nonce")
	proof := fs.String("proof", "", "the ssh-keygen -Y sign output, - for standard input")
	_ = fs.Parse(args)
	if *nonce == "" || *proof == "" {
		return errors.New("usage: relikey-agent unlock-prove -nonce N -proof FILE")
	}
	sig, err := readArg(*proof)
	if err != nil {
		return err
	}
	return unlockRun(*cfg, *entry, func(c *Config, p unlock.Params, st *unlock.State) error {
		if err := unlockEnforcing(c); err != nil {
			return err
		}
		if err := unlock.Prove(st, clock.System{}, p, *nonce, sig); err != nil {
			return err
		}
		if ch := st.Challenge(*nonce); ch != nil {
			fmt.Println("proved. Read this to the approver (KeyClerk, the edge's phoned unlock):")
			fmt.Println()
			fmt.Printf("  edge     %s\n  node     %s\n  person   %s\n  target   %s\n  key      %s\n  nonce    %s\n  minutes  %d\n",
				p.Edge, p.Node, ch.Person, ch.Target, ch.Fingerprint, unlock.Group(ch.Nonce), ch.Minutes)
			fmt.Println()
			fmt.Printf("then: relikey-agent unlock -nonce %s -code CODE\n", ch.Nonce)
		}
		return nil
	})
}

// unlockGrant takes the code the approver read and, when it is right, grants and prints the receipt.
func unlockGrant(args []string) error {
	fs, cfg, entry := unlockFlags("unlock")
	nonce := fs.String("nonce", "", "the challenge's nonce")
	code := fs.String("code", "", "the code the approver read")
	minutes := fs.Int("minutes", 0, "the minutes the approver approved, when fewer than asked")
	_ = fs.Parse(args)
	if *nonce == "" || *code == "" {
		return errors.New("usage: relikey-agent unlock -nonce N -code CODE [-minutes M]")
	}
	return unlockRun(*cfg, *entry, func(c *Config, p unlock.Params, st *unlock.State) error {
		if err := unlockEnforcing(c); err != nil {
			return err
		}
		g, err := unlock.Unlock(st, clock.System{}, p, *entry, *nonce, *code, *minutes)
		if err != nil {
			return err
		}
		fmt.Printf("granted: account %s reaches %s for %d minutes with the key %s (a reboot ends it)\n",
			g.Account, g.Target, g.Minutes, g.Fingerprint)
		fmt.Printf("read this receipt back to the approver: %s\n", g.Receipt)
		fmt.Printf("sign in through Warpgate as %s with the security key; the agent applies it at its next tick\n", g.Account)
		return nil
	})
}

// unlockCancel drops a pending challenge.
func unlockCancel(args []string) error {
	fs, cfg, entry := unlockFlags("unlock-cancel")
	nonce := fs.String("nonce", "", "the challenge's nonce")
	_ = fs.Parse(args)
	if *nonce == "" {
		return errors.New("usage: relikey-agent unlock-cancel -nonce N")
	}
	return unlockRun(*cfg, *entry, func(c *Config, p unlock.Params, st *unlock.State) error {
		return unlock.Cancel(st, clock.System{}, p, *nonce)
	})
}

// unlockStatus prints the pending challenges, the live grants and any lock-out.
func unlockStatus(args []string) error {
	fs, cfg, entry := unlockFlags("unlock-status")
	_ = fs.Parse(args)
	return unlockRun(*cfg, *entry, func(c *Config, p unlock.Params, st *unlock.State) error {
		clk := clock.System{}
		unlock.Prune(st, clk, p)
		for _, ch := range st.Pending {
			fmt.Printf("pending  %s  %s on %s, %d min, proved %v, wrong %d\n", unlock.Group(ch.Nonce), ch.Person, ch.Target,
				ch.Minutes, ch.Proven, ch.Wrong)
		}
		for _, g := range unlock.Live(st, clk) {
			fmt.Printf("granted  %s  %s on %s as %s, %d min, receipt %s\n", unlock.Group(g.Nonce), g.Person, g.Target,
				g.Account, g.Minutes, g.Receipt)
		}
		for e := range st.Lockout {
			fmt.Printf("locked out: %s\n", e)
		}
		if st.Ceiling == "" {
			fmt.Println("no verified ceiling yet: every unlock is refused until the agent verifies a bundle with one")
		}
		return nil
	})
}
