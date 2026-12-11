package chriscord

// roster_client.go — the signed member list (roster.go, copied from the
// desktop) on the phone: fetched from the server, checked, and remembered
// per server, the same way as the desktop's roster_app.go.
//
// The phone reads it, and goes by it exactly as the desktop does when it
// hands out keys: a channel's new key (e2ee.go's newGeneration) and keys
// shared with newcomers (runPending) only go to who the list lets read the
// channel, and call keys (voice_crypto.go) only to members it lets into the
// voice channel — so a server can't slip in a reader or listener of its
// own. Someone losing access on it marks the channels they could read as
// needing a new key. Proposing, approving and joining with signed invites
// stay on the desktop.
//
// The states, for a server:
//
//	loading   not fetched and checked yet: call keys go to nobody
//	none      the server has no member list: call keys go to nobody (the
//	          desktop does the same — nobody's app shares keys until the
//	          owner sets one up)
//	active    a list that checks out: keys only go to who it allows
//	replaced  this phone saw a list here before, and now there's none or a
//	          different one: keys go to nobody

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	rosterLoading  = "loading"
	rosterNone     = "none"
	rosterActive   = "active"
	rosterReplaced = "replaced"
)

// rosterPin is what this phone remembers about a server's list (the
// desktop's, minus the parts only the desktop uses).
type rosterPin struct {
	ID      string `json:"id"`
	Applied int    `json:"applied"`
	Head    string `json:"head,omitempty"`
	// Channels someone lost access to since their newest key: the next
	// message there starts a new key (as the desktop).
	Rotate map[string]bool `json:"rotate,omitempty"`
	// Rules: the rules (roster.go: rosterRules) Head was worked out under;
	// a pin from older rules takes the head these give, once (as the
	// desktop). RulesAt: when this phone moved to them.
	Rules   int   `json:"rules,omitempty"`
	RulesAt int64 `json:"rules_at,omitempty"`
}

type rosterClient struct {
	c *Client

	mu       sync.Mutex
	scope    string // domain|identity
	entries  []RosterEntry
	lastSeq  int64
	r        *Roster
	state    string
	problem  string
	pin      *rosterPin
	refreshT *time.Timer
	loading  bool
	again    bool
	// Called after each refresh (who may hear calls may have changed).
	onChange func()
}

func newRosterClient(c *Client) *rosterClient {
	return &rosterClient{c: c, state: rosterNone}
}

func (rc *rosterClient) pinPath() string { return filepath.Join(rc.c.dataDir, "roster_pins.json") }

var rosterPinsMu sync.Mutex

func (rc *rosterClient) loadPin(key string) *rosterPin {
	rosterPinsMu.Lock()
	defer rosterPinsMu.Unlock()
	all := map[string]*rosterPin{}
	if b, err := os.ReadFile(rc.pinPath()); err == nil {
		if err := json.Unmarshal(b, &all); err != nil {
			// Damaged: moved aside rather than taken as empty (which would
			// accept every server's list as if seen for the first time).
			_ = os.Rename(rc.pinPath(), rc.pinPath()+".damaged")
			log.Printf("roster: WARNING: roster_pins.json is damaged (%v) — checking member lists from scratch", err)
			return nil
		}
	}
	if p := all[key]; p != nil {
		c := *p
		return &c
	}
	return nil
}

func (rc *rosterClient) savePin(key string, p *rosterPin) {
	rosterPinsMu.Lock()
	defer rosterPinsMu.Unlock()
	all := map[string]*rosterPin{}
	if b, err := os.ReadFile(rc.pinPath()); err == nil {
		_ = json.Unmarshal(b, &all)
	}
	all[key] = p
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return
	}
	tmp := rc.pinPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err == nil {
		err = os.Rename(tmp, rc.pinPath())
		if err != nil {
			log.Printf("roster: saving: %v", err)
		}
	}
}

// begin: connected to a server — load what's remembered, then the list.
func (rc *rosterClient) begin(domain, idHex string) {
	scope := serverKeyOf(domain) + "|" + strings.ToLower(idHex)
	rc.mu.Lock()
	if rc.scope != scope {
		rc.scope = scope
		rc.entries, rc.lastSeq, rc.r = nil, 0, nil
		rc.pin = rc.loadPin(scope)
		rc.state, rc.problem = rosterLoading, "checking the member list"
	}
	rc.mu.Unlock()
	go rc.refresh()
}

// changed: the server says the list changed — fetch it soon.
func (rc *rosterClient) changed() {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.refreshT != nil {
		rc.refreshT.Stop()
	}
	rc.refreshT = time.AfterFunc(300*time.Millisecond, rc.refresh)
}

type rosterResp struct {
	ID      string        `json:"id"`
	Entries []RosterEntry `json:"entries"`
	More    bool          `json:"more"`
}

func (rc *rosterClient) refresh() {
	rc.mu.Lock()
	if rc.loading {
		rc.again = true
		rc.mu.Unlock()
		return
	}
	rc.loading = true
	rc.mu.Unlock()
	for {
		rc.refreshOnce()
		rc.mu.Lock()
		if !rc.again {
			rc.loading = false
			cb := rc.onChange
			rc.mu.Unlock()
			if cb != nil {
				cb()
			}
			return
		}
		rc.again = false
		rc.mu.Unlock()
	}
}

func (rc *rosterClient) refreshOnce() {
	rc.mu.Lock()
	scope, after, known := rc.scope, rc.lastSeq, rc.r
	rc.mu.Unlock()
	if scope == "" {
		return
	}
	var all []RosterEntry
	for page := 0; page < 100; page++ {
		var resp rosterResp
		if err := rc.c.call("GET", fmt.Sprintf("/api/roster?after=%d", after), nil, &resp); err != nil {
			var h *httpError
			if errors.As(err, &h) && h.code == 404 {
				resp = rosterResp{}
				rc.mu.Lock()
				rc.problem = "this server is too old for signed member lists"
				rc.mu.Unlock()
			} else {
				log.Printf("roster: fetching: %v", err)
				return
			}
		}
		if known != nil && resp.ID != known.ID {
			// Started over (or a different list): from the beginning.
			known, after, all = nil, 0, nil
			rc.mu.Lock()
			rc.entries, rc.lastSeq, rc.r = nil, 0, nil
			rc.mu.Unlock()
			page = -1
			continue
		}
		all = append(all, resp.Entries...)
		if len(resp.Entries) > 0 {
			after = resp.Entries[len(resp.Entries)-1].Seq
		}
		if !resp.More {
			break
		}
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.scope != scope {
		return
	}
	rc.integrateLocked(all, after)
}

// integrateLocked works newly fetched entries into the list (as the
// desktop's, without the parts that only matter for making keys).
func (rc *rosterClient) integrateLocked(fresh []RosterEntry, lastSeq int64) {
	rc.entries = append(rc.entries, fresh...)
	rc.lastSeq = lastSeq
	if len(rc.entries) == 0 {
		rc.r = nil
		if rc.pin != nil && rc.pin.ID != "" {
			rc.state = rosterReplaced
			rc.problem = "this server's member list is gone — it was started over, or the server is hiding it"
		} else {
			rc.state = rosterNone
			if !strings.Contains(rc.problem, "too old") {
				rc.problem = "this server doesn't have its signed member list yet"
			}
		}
		return
	}
	if rc.r == nil {
		k := len(rc.entries)
		if rc.pin != nil && rc.pin.Applied > 0 && rc.pin.Applied < k {
			k = rc.pin.Applied
		}
		r, err := BuildRoster(rc.entries[:k])
		if err != nil {
			rc.state, rc.problem = rosterReplaced, "the member list doesn't check out: "+err.Error()
			return
		}
		if rc.pin != nil && rc.pin.ID == r.ID && rc.pin.Applied > 0 {
			why := ""
			switch {
			case rc.pin.Applied > len(rc.entries):
				why = fmt.Sprintf("is missing changes this phone has already seen (it has %d, this phone had %d)", len(rc.entries), rc.pin.Applied)
			case rc.pin.Head != "" && headPrefix(r.Head) != rc.pin.Head:
				if rc.pin.Rules < rosterRulesHeads {
					// Worked out under older rules, which could differ from
					// app to app (roster.go: checkedSigners).
					log.Printf("roster: the member list's code is %s under this version's rules (was %s here) — taking it", headPrefix(r.Head), rc.pin.Head)
					break
				}
				why = "isn't the one this phone saw before: changes it had seen were altered"
			}
			if why != "" {
				rc.r, rc.entries, rc.lastSeq = nil, nil, 0
				rc.state, rc.problem = rosterReplaced, "the server's member list "+why
				log.Printf("roster: WARNING: %s", rc.problem)
				return
			}
		}
		rc.r = r
		rc.applyLocked(rc.entries[k:], rc.pin != nil && rc.pin.ID == r.ID)
	} else {
		rc.applyLocked(fresh, true)
	}
	switch {
	case rc.pin == nil || rc.pin.ID == "":
		rc.pin = &rosterPin{ID: rc.r.ID}
		rc.state, rc.problem = rosterActive, ""
	case rc.pin.ID != rc.r.ID:
		rc.state = rosterReplaced
		rc.problem = "this server's member list was started over — accept the new one on the desktop first"
		return
	default:
		rc.state, rc.problem = rosterActive, ""
	}
	rc.pin.Applied = rc.r.Applied + len(rc.r.Rejected)
	rc.pin.Head = headPrefix(rc.r.Head)
	if rc.pin.Rules < rosterRules {
		if rc.pin.Rules < rosterRulesHeads {
			rc.pin.RulesAt = time.Now().Unix()
		}
		rc.pin.Rules = rosterRules
	}
	rc.savePin(rc.scope, rc.pin)
}

// applyLocked applies entries one by one; with notice, a removal marks the
// channels it affects as needing a new key.
func (rc *rosterClient) applyLocked(es []RosterEntry, notice bool) {
	for _, e := range es {
		var losing []string
		if notice {
			losing = rc.losingAccess(e)
		}
		if err := rc.r.Apply(e); err != nil {
			rc.r.Rejected = append(rc.r.Rejected, RosterRejected{Index: rc.r.Applied + len(rc.r.Rejected), Why: err.Error()})
			continue
		}
		if len(losing) > 0 && rc.pin != nil {
			if rc.pin.Rotate == nil {
				rc.pin.Rotate = map[string]bool{}
			}
			for _, b := range losing {
				rc.pin.Rotate[b] = true
			}
		}
	}
}

// losingAccess: the channels whose readers this entry would take someone
// away from (worked out before it's applied).
func (rc *rosterClient) losingAccess(e RosterEntry) []string {
	r := rc.r
	op, err := e.op()
	if err != nil {
		return nil
	}
	var out []string
	switch op.Op {
	case opRemove:
		for _, b := range append(r.Boards(), presenceKeyID) {
			if b == presenceKeyID || r.CanRead(op.Key, b) {
				out = append(out, b)
			}
		}
	case opAccess:
		all, _ := r.Access(op.Board)
		if len(op.Remove) > 0 || (op.All != nil && !*op.All && all) {
			out = append(out, op.Board)
		}
	}
	return out
}

// allows: whether key may be given board's keys (presence's too) — only
// ever by the signed member list (the desktop's rosterAllows).
func (rc *rosterClient) allows(key, board string) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.state != rosterActive || rc.r == nil {
		return false
	}
	key = strings.ToLower(key)
	if board == presenceKeyID {
		m, ok := rc.r.Members[key]
		return ok && m.Kind != kindPlugin
	}
	return rc.r.CanRead(key, board)
}

// kindOf: what the list says key is ("" if it isn't on it), and its state.
func (rc *rosterClient) kindOf(key string) (kind, state string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.state == rosterActive && rc.r != nil {
		if m, ok := rc.r.Members[strings.ToLower(key)]; ok {
			kind = m.Kind
		}
	}
	return kind, rc.state
}

// needsNewKey: someone lost access to board since its newest key.
func (rc *rosterClient) needsNewKey(board string) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.pin != nil && rc.pin.Rotate[board]
}

// madeNewKey: board has a new key now.
func (rc *rosterClient) madeNewKey(board string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.pin != nil && rc.pin.Rotate[board] {
		delete(rc.pin.Rotate, board)
		rc.savePin(rc.scope, rc.pin)
	}
}

// head: the list's head as messages carry it ("" without a list).
func (rc *rosterClient) head() string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.state != rosterActive || rc.r == nil {
		return ""
	}
	return headPrefix(rc.r.Head)
}

func headPrefix(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// allowsCall: whether key is a member the list lets read board — the only
// people this phone's call keys go to (the desktop's rosterAllowsCall).
func (rc *rosterClient) allowsCall(key, board string) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.state != rosterActive || rc.r == nil {
		return false
	}
	key = strings.ToLower(key)
	m, ok := rc.r.Members[key]
	return ok && m.Kind == kindMember && rc.r.CanRead(key, board)
}

// isAutomated: the list has key as a bot or plugin.
func (rc *rosterClient) isAutomated(key string) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.state != rosterActive || rc.r == nil {
		return false
	}
	m, ok := rc.r.Members[strings.ToLower(key)]
	return ok && (m.Kind == kindBot || m.Kind == kindPlugin)
}

// whyNoKeys: why this phone won't hand out call keys here ("" if it will).
func (rc *rosterClient) whyNoKeys() string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	switch rc.state {
	case rosterActive:
		return ""
	case rosterLoading:
		return "still checking this server's signed member list"
	}
	if rc.problem == "" {
		return "this server doesn't have its signed member list yet"
	}
	return rc.problem
}
