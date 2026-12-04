// SPDX-License-Identifier: EUPL-1.2

// Package update is the updater's privileged unit (decision 0029 point 7). It verifies the fetcher's refresh again
// with ReliKey's own TUF verifier, keeps the updater's state (the installed release, the floor, the last release whose
// gate passed, revocations, rejections), chooses the one release it may install (the newest valid target of its
// profile above the installed serial: the fetcher cannot choose an older signed one), and runs an install as a journal
// that is written before each step and resumed after a crash, so an install is never left half applied. What a step
// does on the edge (pull, snapshot, switch, gate, restore) is the profile's (compose, hosted).
package update

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"relikey/agent/internal/tuf"
)

// The edge profiles (decision 0029 point 1).
const (
	ProfileCompose = "compose"
	ProfileHosted  = "hosted"
)

// Rollback is what a target says about going back after a failed gate (decision 0029 point 7).
const (
	RollbackSnapshot = "snapshot" // the default: state is snapshotted before the switch and restored on a failed gate
	RollbackNone     = "none"     // a one-way migration: never rolled back automatically, said at install
)

// ManifestSchema names the release manifest's format.
const ManifestSchema = "relikey-release-v1"

var (
	versionRe  = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})(-[0-9A-Za-z.-]{1,40})?$`)
	artefactRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	digestRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	refRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]{0,254}$`)
)

// Release is one target of the vendor repository as its signed custom member describes it.
type Release struct {
	Name         string `json:"name"`
	Profile      string `json:"profile"`
	Version      string `json:"version"`
	Serial       int64  `json:"serial"`
	RequiresCore string `json:"requires_core"`
	Rollback     string `json:"rollback"`
	Urgent       bool   `json:"urgent,omitempty"`
	MinUpdater   string `json:"min_updater,omitempty"`
	target       tuf.Target
}

// releaseOf reads a target's custom member. Every field the decision names is checked when present; profile, version,
// serial and requires_core are required.
func releaseOf(t tuf.Target) (Release, error) {
	r := Release{Name: t.Name, Rollback: RollbackSnapshot, target: t}
	c := t.Custom
	if c == nil {
		return r, errors.New("the target has no custom member (profile, version, serial, requires_core)")
	}
	var ok bool
	for k := range c { // security review 2026-12: unknown members were ignored
		if !knownCustom[k] {
			return r, fmt.Errorf("unknown custom member %q: this updater reads %s", k, knownCustomList)
		}
	}
	if v, present := c["reference_values"]; present {
		if _, ok := v.(map[string]any); !ok {
			return r, fmt.Errorf("reference_values %v: an object is required", v)
		}
	}
	if r.Profile, ok = c["profile"].(string); !ok || (r.Profile != ProfileCompose && r.Profile != ProfileHosted) {
		return r, fmt.Errorf("profile %v: compose or hosted", c["profile"])
	}
	if r.Version, ok = c["version"].(string); !ok || !versionRe.MatchString(r.Version) {
		return r, fmt.Errorf("version %v: a version such as 0.5.0 is required", c["version"])
	}
	if r.Serial, ok = c["serial"].(int64); !ok || r.Serial < 1 {
		return r, fmt.Errorf("serial %v: a positive integer is required", c["serial"])
	}
	if r.RequiresCore, ok = c["requires_core"].(string); !ok || !versionRe.MatchString(r.RequiresCore) {
		return r, fmt.Errorf("requires_core %v: a version such as 0.5.0 is required", c["requires_core"])
	}
	if v, present := c["rollback"]; present {
		if r.Rollback, ok = v.(string); !ok || (r.Rollback != RollbackSnapshot && r.Rollback != RollbackNone) {
			return r, fmt.Errorf("rollback %v: snapshot or none", v)
		}
	}
	if v, present := c["urgent"]; present {
		if r.Urgent, ok = v.(bool); !ok {
			return r, fmt.Errorf("urgent %v: true or false", v)
		}
	}
	if v, present := c["min_updater"]; present {
		if r.MinUpdater, ok = v.(string); !ok || !versionRe.MatchString(r.MinUpdater) {
			return r, fmt.Errorf("min_updater %v: a version such as 0.5.0 is required", v)
		}
	}
	return r, nil
}

// Artefact is one thing a release consists of, named by digest.
type Artefact struct {
	Name   string `json:"name"`   // agent, warpgate, caddy, lldap, ... unique in the manifest
	Kind   string `json:"kind"`   // image, binary or package
	Ref    string `json:"ref"`    // where it is pulled from, without a tag or digest (an image repository)
	Digest string `json:"digest"` // sha256:<64 hex>
}

// Manifest is a release manifest: the target file itself, naming every artefact of one release for one profile by
// digest (decision 0029 point 1).
type Manifest struct {
	Schema    string     `json:"schema"`
	Profile   string     `json:"profile"`
	Version   string     `json:"version"`
	Serial    int64      `json:"serial"`
	Artefacts []Artefact `json:"artefacts"`
}

// parseManifest reads a manifest strictly (no unknown members, nothing after it) and checks it describes r.
func parseManifest(b []byte, r Release) (Manifest, error) {
	var m Manifest
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, fmt.Errorf("the release manifest %s: %w", r.Name, err)
	}
	if d.More() {
		return m, fmt.Errorf("the release manifest %s: data after the manifest", r.Name)
	}
	if m.Schema != ManifestSchema {
		return m, fmt.Errorf("the release manifest %s: schema %q, want %q", r.Name, m.Schema, ManifestSchema)
	}
	if m.Profile != r.Profile || m.Version != r.Version || m.Serial != r.Serial {
		return m, fmt.Errorf("the release manifest %s says %s %s serial %d, its signed target %s %s serial %d",
			r.Name, m.Profile, m.Version, m.Serial, r.Profile, r.Version, r.Serial)
	}
	if len(m.Artefacts) == 0 || len(m.Artefacts) > 64 {
		return m, fmt.Errorf("the release manifest %s names %d artefacts: 1 to 64", r.Name, len(m.Artefacts))
	}
	seen := map[string]bool{}
	for _, a := range m.Artefacts {
		switch {
		case !artefactRe.MatchString(a.Name) || seen[a.Name]:
			return m, fmt.Errorf("the release manifest %s: artefact name %q is invalid or repeated", r.Name, a.Name)
		case a.Kind != "image" && a.Kind != "binary" && a.Kind != "package":
			return m, fmt.Errorf("the release manifest %s: artefact %s: kind %q (image, binary or package)", r.Name, a.Name, a.Kind)
		case !refRe.MatchString(a.Ref) || strings.Contains(a.Ref, "@") || strings.Contains(a.Ref, ".."):
			return m, fmt.Errorf("the release manifest %s: artefact %s: ref %q", r.Name, a.Name, a.Ref)
		case !digestRe.MatchString(a.Digest):
			return m, fmt.Errorf("the release manifest %s: artefact %s: digest %q (sha256:<64 hex>)", r.Name, a.Name, a.Digest)
		}
		seen[a.Name] = true
	}
	return m, nil
}

var knownCustom = map[string]bool{"profile": true, "version": true, "serial": true, "requires_core": true,
	"rollback": true, "urgent": true, "min_updater": true, "reference_values": true}

const knownCustomList = "profile, version, serial, requires_core, rollback, urgent, min_updater, reference_values"

// comparePre orders two pre-release strings by SemVer 2.0 section 11: dot-separated identifiers, numeric ones by
// value and below alphanumeric ones, a shorter list first when all before are equal (security review 2026-12:
// rc.10 sorted below rc.9).
func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, xerr := strconv.ParseUint(as[i], 10, 64)
		y, yerr := strconv.ParseUint(bs[i], 10, 64)
		switch {
		case xerr == nil && yerr == nil:
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		case xerr == nil:
			return -1
		case yerr == nil:
			return 1
		default:
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// compareVersions orders two versions versionRe accepts: by number, and a pre-release below its release.
func compareVersions(a, b string) int {
	ma, mb := versionRe.FindStringSubmatch(a), versionRe.FindStringSubmatch(b)
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(ma[i])
		y, _ := strconv.Atoi(mb[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case ma[4] == mb[4]:
		return 0
	case ma[4] == "":
		return 1
	case mb[4] == "":
		return -1
	}
	return comparePre(ma[4], mb[4])
}
