// SPDX-License-Identifier: EUPL-1.2

// Package osh speaks to The Bastion's --osh commands: it builds a command line no value can break out of, runs it
// through a Runner (SSH as an administrator account) and reads the one JSON answer the command prints. The shapes
// read here are the ones recorded from The Bastion 3.24.01 (testdata/3.24.01): never a guessed one.
package osh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Runner runs one remote command line (what follows `ssh admin@bastion --`) and returns what it printed. A command
// that ran and exited non-zero is not an error: its answer says why. An error is a transport failure.
type Runner interface {
	Run(ctx context.Context, command string) ([]byte, error)
}

// Text is a value that may hold spaces (a key line, a comment): it is sent in double quotes, as The Bastion's help
// asks ('"KEY"'). It may not hold a quote, a backslash, a dollar, a backtick or a control character.
type Text string

var (
	bare = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_*-]+$`)
	text = regexp.MustCompile(`^[A-Za-z0-9 @%+=:,./_-]+$`) // only what the recordings carried through quotes
)

// Command builds the command line for cmd with args: each a string (a flag or a bare value) or a Text. A value
// outside the allowed characters is refused here, before anything is sent.
func Command(cmd string, args ...any) (string, error) {
	if !bare.MatchString(cmd) || strings.HasPrefix(cmd, "-") {
		return "", fmt.Errorf("osh: command %q refused", cmd)
	}
	parts := []string{"--json-greppable", "--osh", cmd}
	for _, a := range args {
		switch v := a.(type) {
		case string:
			if v != "--" && !bare.MatchString(v) {
				return "", fmt.Errorf("osh: value %q holds a character The Bastion's command line cannot carry", v)
			}
			parts = append(parts, v)
		case Text:
			if !text.MatchString(string(v)) {
				return "", fmt.Errorf("osh: text %q holds a character The Bastion's command line cannot carry", string(v))
			}
			parts = append(parts, `"`+string(v)+`"`)
		default:
			return "", fmt.Errorf("osh: argument of type %T", a)
		}
	}
	return strings.Join(parts, " "), nil
}

// Answer is one command's JSON answer.
type Answer struct {
	Code    string         // error_code: OK, OK_EMPTY, OK_NO_CHANGE, KO_..., ERR_...
	Message string         // error_message
	Command string         // the command that answered (empty when The Bastion left it null)
	Value   jsontext.Value // null when there is none
	Raw     []byte         // the whole output (its header names the version)
}

// OK reports whether the command succeeded (OK, OK_EMPTY, OK_NO_CHANGE).
func (a Answer) OK() bool { return strings.HasPrefix(a.Code, "OK") }

type wire struct {
	Code    *string        `json:"error_code"`
	Message *string        `json:"error_message"`
	Command *string        `json:"command"`
	Value   jsontext.Value `json:"value"`
}

// ErrNoAnswer is returned when the output holds no JSON answer from the command asked for.
var ErrNoAnswer = errors.New("osh: no JSON answer")

// Parse reads the answer of want from out: the first `JSON_OUTPUT=` line whose command is want, or null (The Bastion
// leaves it null on some refusals, such as a disabled plugin). Through adminSudo, want is the inner command: its
// line comes first and adminSudo's own may follow.
func Parse(out []byte, want string) (Answer, error) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		line, ok := bytes.CutPrefix(bytes.TrimRight(sc.Bytes(), "\r"), []byte("JSON_OUTPUT="))
		if !ok {
			continue
		}
		var w wire
		if err := json.Unmarshal(line, &w); err != nil {
			return Answer{}, fmt.Errorf("osh: %s: the JSON answer does not parse: %w", want, err)
		}
		if w.Code == nil {
			return Answer{}, fmt.Errorf("osh: %s: the JSON answer has no error_code", want)
		}
		a := Answer{Code: *w.Code, Value: w.Value, Raw: out}
		if w.Message != nil {
			a.Message = *w.Message
		}
		if w.Command != nil {
			a.Command = *w.Command
		}
		if a.Command != "" && a.Command != want {
			continue
		}
		if len(a.Value) == 0 {
			a.Value = jsontext.Value("null")
		}
		return a, nil
	}
	if err := sc.Err(); err != nil {
		return Answer{}, fmt.Errorf("osh: %s: %w", want, err)
	}
	return Answer{}, fmt.Errorf("%w from %s", ErrNoAnswer, want)
}

// TransportError is a failure to reach the bastion or to finish the call: asking again later may work.
type TransportError struct{ Err error }

func (e TransportError) Error() string { return "osh: transport: " + e.Err.Error() }
func (e TransportError) Unwrap() error { return e.Err }

// Call runs cmd with args through r and returns its answer. want names the command whose answer is read (cmd, or the
// inner command of adminSudo).
func Call(ctx context.Context, r Runner, want, cmd string, args ...any) (Answer, error) {
	out, err := run(ctx, r, cmd, args...)
	if err != nil {
		return Answer{}, err
	}
	return Parse(out, want)
}

func run(ctx context.Context, r Runner, cmd string, args ...any) ([]byte, error) {
	line, err := Command(cmd, args...)
	if err != nil {
		return nil, err
	}
	out, err := r.Run(ctx, line)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, TransportError{err}
	}
	return out, nil
}

// Sudo runs the self command inner as account through adminSudo, with the inner answer in JSON. When adminSudo
// refused before running inner, its own answer is returned (it says why); an OK from adminSudo without the inner
// answer is an error.
func Sudo(ctx context.Context, r Runner, account, inner string, args ...any) (Answer, error) {
	all := append([]any{"--", "--sudo-as", account, "--sudo-cmd", inner, "--", "--json-greppable"}, args...)
	out, err := run(ctx, r, "adminSudo", all...)
	if err != nil {
		return Answer{}, err
	}
	a, err := Parse(out, inner)
	if !errors.Is(err, ErrNoAnswer) {
		return a, err
	}
	outer, oerr := Parse(out, "adminSudo")
	if oerr != nil || outer.OK() {
		return Answer{}, err
	}
	return outer, nil
}
