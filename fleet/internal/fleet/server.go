// SPDX-License-Identifier: EUPL-1.2

package fleet

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"relikey/agent/pkg/fleetproto"
	"relikey/fleet/internal/admin"
	"relikey/fleet/internal/enrol"
	"strings"
	"sync"
	"time"

	"relikey/agent/pkg/events"
)

// Server is the fleet service's HTTP side: reports in, the view out.
type Server struct {
	Inv  *Inventory
	Keys map[string]ed25519.PublicKey
	Now  func() time.Time
	Log  *slog.Logger
	Emit func(events.Event) // nil emits nothing
	// Admin, when set, takes edges' presentations for their enrolment slots (decision 0026 point 15).
	Admin *admin.Store

	warned map[string]time.Time // refusal warnings, at most one a minute per peer: no log flood from bad reports
	mu     sync.Mutex
	window time.Time // the enrolment route's current minute, and the presentations taken in it
	tried  int
	// bySource and bySlot count the minute's presentations per source address and per slot, checked before the
	// fleet-wide cap (security review 2026-12)
	bySource map[string]int
	bySlot   map[string]int
}

// MaxPresentPerMinute caps presentations on the enrolment route for the whole fleet: a code is single-use and
// enrolment is rare, so beyond it the route answers 429 and the installer retries later. A source address and a slot
// each get at most MaxPresentPerSource and MaxPresentPerSlot of them, counted first, so one source cannot use up the
// fleet's minute.
const (
	MaxPresentPerMinute = 20
	MaxPresentPerSource = 10
	MaxPresentPerSlot   = 5
)

// allowPresent counts one presentation from source (for slot, when known) and says whether it may be tried.
func (s *Server) allowPresent(source, slot string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := s.Now(); now.Sub(s.window) >= time.Minute || s.bySource == nil {
		s.window, s.tried, s.bySource, s.bySlot = now, 0, map[string]int{}, map[string]int{}
	}
	s.bySource[source]++
	if s.bySource[source] > MaxPresentPerSource {
		return false
	}
	if slot != "" {
		s.bySlot[slot]++
		if s.bySlot[slot] > MaxPresentPerSlot {
			return false
		}
	}
	s.tried++
	return s.tried <= MaxPresentPerMinute
}

// sourceOf is the client address the front put first in X-Forwarded-For (the fleet listens on the pod's loopback,
// behind the front alone), else the connection's address.
func sourceOf(r *http.Request) string {
	if f := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0]); f != "" {
		return f
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// keys are the edges' report keys: the configured ones and those enrolled by code. A name both list with different
// keys is in neither: a second key for an edge is shown and refused, never chosen (0026 point 15). An approved
// rotation moves a configured edge from its old key to the new one (#26); approving it updates an enrolled edge's slot.
func (s *Server) keys() map[string]ed25519.PublicKey {
	if s.Admin == nil {
		return s.Keys
	}
	out := maps.Clone(s.Keys)
	for _, r := range s.Admin.ApprovedRotations() {
		k, err := hex.DecodeString(r.NewKey)
		if have, ok := out[r.Edge]; ok && err == nil && hex.EncodeToString(have) == r.OldKey {
			out[r.Edge] = ed25519.PublicKey(k)
		}
	}
	for name, h := range s.Admin.Enrolled() {
		k, err := hex.DecodeString(h)
		if err != nil || len(k) != ed25519.PublicKeySize {
			continue
		}
		if have, ok := out[name]; ok && !have.Equal(ed25519.PublicKey(k)) {
			delete(out, name)
			s.Log.Error("an edge enrolled by code carries another key than the configured one: its reports are refused",
				"edge", name, "next", "remove the edge from fleet.json or decommission the slot; keep the one you enrolled")
			continue
		}
		out[name] = ed25519.PublicKey(k)
	}
	return out
}

// reportKeys are the keys reports are verified with: keys, less, once the fleet is anchored, an edge listed in
// fleet.json that no officer has activated (decision 0032 point 8, security review 2026-12 C-L4: write access to the
// fleet's secrets directory added an edge). An officer activates one by enrolling it by code or by approving its key
// rotation with a passkey (#26); the rotation's handover is still verified with keys, so that path stays open.
func (s *Server) reportKeys() map[string]ed25519.PublicKey {
	out := s.keys()
	if s.Admin == nil || s.Admin.Anchor() == "" {
		return out
	}
	for name, k := range out {
		if !s.activated(name, k) {
			delete(out, name)
			s.warn("fleet.json:"+name, fmt.Errorf("edge %s is listed in fleet.json but not activated in the anchored "+
				"officer registry: its reports are refused. Enrol it by code, or have an officer approve its key "+
				"rotation; or remove it from fleet.json", name))
		}
	}
	return out
}

// activated says whether an officer's passkey stands behind the key the fleet holds for an edge: an active slot with
// that key, or an approved rotation to it.
func (s *Server) activated(name string, k ed25519.PublicKey) bool {
	h := hex.EncodeToString(k)
	if e, ok := s.Admin.Enrolled()[name]; ok && e == h {
		return true
	}
	for _, r := range s.Admin.ApprovedRotations() {
		if r.Edge == name && r.NewKey == h {
			return true
		}
	}
	return false
}

// View is the inventory as the routes and the page show it, each edge with its standing (decision 0032 point 8).
func (s *Server) View() []Edge {
	view := s.Inv.View()
	if s.Admin == nil {
		return view
	}
	anchored := s.Admin.Anchor() != ""
	held := s.keys()
	for i, e := range view {
		k, ok := held[e.Edge]
		switch {
		case ok && s.activated(e.Edge, k):
			view[i].Standing = ""
		case anchored:
			view[i].Standing = "refused"
		default:
			view[i].Standing = "unanchored"
		}
	}
	return view
}

// Held is the key (hex) the fleet holds for an edge now: what its reports must be signed with.
func (s *Server) Held(edge string) (string, bool) {
	k, ok := s.keys()[edge]
	return hex.EncodeToString(k), ok
}

func (s *Server) warn(peer string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.warned == nil {
		s.warned = map[string]time.Time{}
	}
	if now := s.Now(); now.Sub(s.warned[peer]) >= time.Minute {
		s.warned[peer] = now
		s.Log.Warn("fleet report refused", "peer", peer, "err", err)
	}
}

const maxReport = 64 << 10

// Handler serves POST /fleet/v1/report and GET /fleet/v1/edges.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /fleet/v1/report", func(w http.ResponseWriter, r *http.Request) {
		var signed fleetproto.Signed
		if err := json.NewDecoder(io.LimitReader(r.Body, maxReport)).Decode(&signed); err != nil {
			http.Error(w, "a signed report: {report, signature}", http.StatusBadRequest)
			return
		}
		rep, err := fleetproto.Verify(signed, s.reportKeys())
		if err == nil {
			err = s.Inv.Know(rep.Edge) // an edge enrolled by code joins the inventory with its first verified report
		}
		if err == nil {
			err = s.Inv.Accept(rep, s.Now())
		}
		if err != nil {
			s.warn(r.RemoteAddr, err)
			http.Error(w, "refused", http.StatusForbidden) // the reason stays in the service's log
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// An edge presents its key for its slot (point 15): 204 taken in, 409 the slot is already taken (the installer
	// shows it), 403 anything else (the reason is kept on the slot and in the evidence log, never sent back).
	mux.HandleFunc("POST /fleet/v1/enrol", func(w http.ResponseWriter, r *http.Request) {
		if s.Admin == nil {
			http.Error(w, "enrolment is not set up on this fleet", http.StatusNotFound)
			return
		}
		var p enrol.Presentation
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&p); err != nil {
			if !s.allowPresent(sourceOf(r), "") { // a malformed body counts toward its source too
				http.Error(w, "too many presentations: try again in a minute", http.StatusTooManyRequests)
				return
			}
			http.Error(w, "a presentation: {slot, key, secret, sig}", http.StatusBadRequest)
			return
		}
		if !s.allowPresent(sourceOf(r), p.Slot) {
			http.Error(w, "too many presentations: try again in a minute", http.StatusTooManyRequests)
			return
		}
		switch err := s.Admin.Present(p, r.Header.Get("X-Forwarded-For"), s.Now()); {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, enrol.ErrTaken):
			http.Error(w, "slot already taken", http.StatusConflict)
		default:
			s.warn(r.RemoteAddr, err)
			http.Error(w, "refused", http.StatusForbidden)
		}
	})
	// An edge hands its new enrolment key over after the desk took it (0026 point 3, #26): signed by the key the fleet
	// holds and the new one, carrying the desk's rotation statement. 204: pending, for an officer to approve on the page
	// (the same handover again is 204 too); 403 anything else (the reason in the service's log). Until the approval
	// the fleet holds the old key; the fleet never checks the desk officer's signature, its trust root is its own.
	mux.HandleFunc("POST /fleet/v1/rotation", func(w http.ResponseWriter, r *http.Request) {
		if s.Admin == nil {
			http.Error(w, "rotation needs the fleet's officers (the admin section)", http.StatusNotFound)
			return
		}
		var signed fleetproto.SignedHandover
		if err := json.NewDecoder(io.LimitReader(r.Body, maxReport)).Decode(&signed); err != nil {
			http.Error(w, "a signed handover: {handover, old_signature, new_signature}", http.StatusBadRequest)
			return
		}
		h, f, err := fleetproto.VerifyHandover(signed, s.keys(), s.Now())
		if err == nil {
			err = s.Admin.Handover(h, f, r.Header.Get("X-Forwarded-For"), s.Now())
		}
		if err != nil {
			s.warn(r.RemoteAddr, fmt.Errorf("rotation handover: %w", err))
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		s.Log.Warn("an edge handed over a new enrolment key: an officer approves it on the fleet page",
			"edge", h.Edge, "new_key_fingerprint", enrol.Fingerprint(h.NewKey))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /fleet/v1/edges", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"basis": "self-reported, not attested (no clerk facts yet)",
			"edges": s.View()})
	})
	return LoopbackOnly(mux)
}

// Watch sweeps for silence every interval until stop, emitting an event per state change.
func (s *Server) Watch(interval time.Duration, stop <-chan struct{}) {
	prev := map[string]string{}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		for _, tr := range s.Inv.Sweep(s.Now(), prev) {
			s.emitTransition(tr)
		}
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

func (s *Server) emitTransition(tr Transition) {
	if s.Emit == nil {
		return
	}
	typ, outcome, severity, activity, status := "relikey.edge.silent.v1", events.Failure, events.Warning, 1, "New"
	if tr.To == "ok" {
		typ, outcome, severity, activity, status = "relikey.edge.back.v1", events.Success, events.Info, 3, "Resolved"
	}
	ev, err := events.NewFor("relikey-fleet", "urn:relikey:fleet", typ, "edge:"+tr.Edge+"/fleet", outcome, severity,
		tr.From+"->"+tr.To, s.Now(), map[string]any{"class_uid": 2004, "category_uid": 2, "class_name": "Detection Finding",
			"activity_id": activity, "status": status, "severity_id": 3,
			"metadata":     map[string]any{"version": "1.6.0", "product": map[string]any{"name": "ReliKey fleet service", "vendor_name": "ReliKey"}},
			"finding_info": map[string]any{"uid": "silent:" + tr.Edge, "title": "an edge stopped reporting to the fleet"}})
	if err != nil {
		s.Log.Error("event not emitted", "err", err)
		return
	}
	s.Emit(ev)
}

// LoopbackOnly answers only requests addressed to a loopback name or address: a page in a browser on the core host,
// whose attacker name was rebound to 127.0.0.1 in DNS, sends its own name as Host and is refused (GUI red team
// 2026-10-25, A2). The front forwards with Host set to the loopback address (Caddyfile).
func LoopbackOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if ip := net.ParseIP(strings.Trim(host, "[]")); !(host == "localhost" || (ip != nil && ip.IsLoopback())) {
			http.Error(w, "not this host", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}
