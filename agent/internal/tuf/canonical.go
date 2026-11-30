// SPDX-License-Identifier: EUPL-1.2

// Package tuf is ReliKey's own TUF metadata verifier for the updater's privileged unit (decision 0029 point 7): the
// standard library only, so the unit that installs a release does not trust the fetcher's TUF client. It verifies the
// top-level roles (root, timestamp, snapshot, targets) as the TUF specification's client workflow does, against the
// root the edge's installer pinned and the versions the unit has seen before. Delegations are not followed: a vendor
// repository signs its releases with the top-level targets role.
package tuf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// parse reads one JSON document strictly: no duplicate member names at any depth (two parsers must never read
// different documents from the same bytes), integers only (canonical JSON has no other numbers), nothing after it.
func parse(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := value(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("JSON: something follows the document")
	}
	return v, nil
}

func value(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, fmt.Errorf("JSON: %w", err)
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			m := map[string]any{}
			for d.More() {
				kt, err := d.Token()
				if err != nil {
					return nil, fmt.Errorf("JSON: %w", err)
				}
				k := kt.(string)
				if _, dup := m[k]; dup {
					return nil, fmt.Errorf("JSON: the member %q appears twice", k)
				}
				if m[k], err = value(d); err != nil {
					return nil, err
				}
			}
			_, err := d.Token()
			return m, err
		case '[':
			l := []any{}
			for d.More() {
				v, err := value(d)
				if err != nil {
					return nil, err
				}
				l = append(l, v)
			}
			_, err := d.Token()
			return l, err
		}
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil || strings.ContainsAny(string(x), ".eE+") {
			return nil, fmt.Errorf("JSON: %s is not an integer (canonical JSON holds integers only)", x)
		}
		return n, nil
	case string, bool, nil:
		return x, nil
	}
	return nil, fmt.Errorf("JSON: unexpected %v", t)
}

// canonical writes a parsed value in OLPC canonical JSON, as securesystemslib's encode_canonical does: members sorted
// by name, no whitespace, strings escaping only the backslash and the double quote, integers only.
func canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := canon(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func canon(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case string:
		b.WriteByte('"')
		b.WriteString(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(x))
		b.WriteByte('"')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canon(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			_ = canon(b, k)
			b.WriteByte(':')
			if err := canon(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("canonical JSON: %T has no canonical form", v)
	}
	return nil
}
