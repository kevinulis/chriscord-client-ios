package chriscord

// voice_crypto.go — end-to-end encryption for calls, ported from the
// desktop's e2ee.go so the phone and the desktop can hear each other. The
// server keeps forwarding RTP; it can't read what's inside.
//
//   - Each call, this phone makes a fresh X25519 key pair and a fresh
//     ML-KEM-768 one and says hello to everyone in the channel, signed by
//     the account's identity key. The server relays it with the sender's
//     identity key attached, and the signature is checked against that.
//   - Every frame this phone sends is sealed with its own random sending
//     key (voice_frame.go), which it hands to each other person in the call
//     wrapped for their call keys. Only people the signed member list
//     (roster_client.go) lets read the voice channel get it.
//   - Whenever someone joins or leaves, a new sending key is made, handed
//     out, and switched to shortly after, so someone who joins can't hear
//     what came before and someone who left can't hear what comes after.
//   - A frame that doesn't open is dropped.
//   - The call code is worked out from everyone's identity keys; everyone
//     in the call should see the same one.

import (
	"bytes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	rotateDebounce = 200 * time.Millisecond // joins/leaves this close together make one new key
	switchDelay    = 800 * time.Millisecond // a new key is handed out this long before it's used
	keysKept       = 4                      // per person: their current key and a few before it
	helloGrace     = 5 * time.Second        // no hello after this long: their app can't encrypt
	resyncEvery    = 2 * time.Second        // how often to chase anyone keys haven't reached yet
)

type sendKey struct {
	kid     uint32
	raw     []byte
	aead    cipher.AEAD
	counter uint32
}

type peerKey struct {
	kid  uint32
	aead cipher.AEAD
	win  replayWindow
}

type e2eePeer struct {
	identity    ed25519.PublicKey
	identityHex string
	eph         [32]byte
	kem         *mlkem.EncapsulationKey768
	keys        []*peerKey // oldest first
	changed     bool       // their identity key isn't the one remembered for them
}

// callCrypto is the encryption state of the call this phone is in. It
// lives on the Client, not the voice session, so a reconnect keeps its keys.
type callCrypto struct {
	c *Client

	mu      sync.Mutex
	board   string // "" when not in a call
	me      string
	myIDHex string
	domain  string
	ephPriv [32]byte
	ephPub  [32]byte
	kemDK   *mlkem.DecapsulationKey768

	cur      *sendKey
	next     *sendKey
	switchAt time.Time
	lastKID  uint32
	rotate   *time.Timer

	peers    map[string]*e2eePeer
	roster   map[string]time.Time // the others in this call, and since when
	channels map[string][]string  // the latest voice_state (kept between calls)
	resync   *time.Timer
	dropped  int
	dropLast time.Time
	oldApps  map[string]bool

	transport func(v interface{}) error
}

func newCallCrypto(c *Client) *callCrypto { return &callCrypto{c: c, transport: c.writeJSON} }

type e2eeMsg struct {
	BoardID string `json:"board_id"`
	From    string `json:"from"`
	FromKey string `json:"from_key"`
	To      string `json:"to"`
	Data    struct {
		T     string `json:"t"`
		V     int    `json:"v"`
		Eph   string `json:"eph"`
		Kem   string `json:"kem"`
		Sig   string `json:"sig"`
		PQS   string `json:"pqs"` // ML-DSA signature over the same as Sig (pqsign.go)
		Reply bool   `json:"reply"`
		KID   uint32 `json:"kid"`
		Box   string `json:"box"`
	} `json:"data"`
}

type outMsg struct {
	to   string
	data map[string]interface{}
}

func newSendKey(kid uint32) (*sendKey, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	aead, err := newFrameAEAD(raw)
	if err != nil {
		return nil, err
	}
	return &sendKey{kid: kid, raw: raw, aead: aead}, nil
}

func (cc *callCrypto) whoami() (me, domain string, id *identity) {
	cc.c.mu.Lock()
	defer cc.c.mu.Unlock()
	return cc.c.username, cc.c.domain, cc.c.id
}

// begin starts (or, for the same channel, carries on) this call's
// encryption and says hello to everyone in it.
func (cc *callCrypto) begin(board string) {
	me, domain, id := cc.whoami()
	if id == nil {
		log.Printf("e2ee: no identity key — can't encrypt this call")
		return
	}
	cc.mu.Lock()
	if cc.board != board || cc.me != me || cc.domain != domain {
		cc.resetLocked()
		var err error
		cc.ephPriv, cc.ephPub, err = newEphemeral()
		if err == nil {
			cc.kemDK, err = mlkem.GenerateKey768()
		}
		if err == nil {
			cc.cur, err = newSendKey(1)
		}
		if err != nil {
			cc.mu.Unlock()
			log.Printf("e2ee: making keys: %v", err)
			return
		}
		cc.board, cc.me, cc.myIDHex, cc.domain, cc.lastKID = board, me, id.idHex, domain, 1
		cc.peers, cc.roster, cc.oldApps = map[string]*e2eePeer{}, map[string]time.Time{}, map[string]bool{}
		cc.resync = time.AfterFunc(resyncEvery, cc.resyncLoop)
		log.Printf("e2ee: call in %s is end-to-end encrypted", board)
	}
	if cc.channels != nil {
		cc.applyRosterLocked(cc.channels)
	}
	hello := cc.helloLocked(id.idPriv, false)
	cc.mu.Unlock()
	cc.send([]outMsg{{data: hello}})
	cc.emitState()
}

// rehello says hello to everyone in the call again, once the call's
// connection is up. Everyone already known answers with their hello, which
// makes each side send its current keys again (duplicates are ignored). So
// a key message that went missing while joining — someone already in the
// call never getting this phone's key, so they couldn't hear it until it
// left and joined again — is put right as soon as the call connects.
func (cc *callCrypto) rehello() {
	_, _, id := cc.whoami()
	cc.mu.Lock()
	if cc.board == "" || id == nil {
		cc.mu.Unlock()
		return
	}
	hello := cc.helloLocked(id.idPriv, false)
	cc.mu.Unlock()
	cc.send([]outMsg{{data: hello}})
}

// end forgets the call's keys.
func (cc *callCrypto) end() {
	cc.mu.Lock()
	was := cc.board != ""
	cc.resetLocked()
	cc.mu.Unlock()
	if was {
		cc.emitState()
	}
}

// forget drops everything, the last voice_state too (left the server).
func (cc *callCrypto) forget() {
	cc.end()
	cc.mu.Lock()
	cc.channels = nil
	cc.mu.Unlock()
}

func (cc *callCrypto) resetLocked() {
	if cc.rotate != nil {
		cc.rotate.Stop()
		cc.rotate = nil
	}
	if cc.resync != nil {
		cc.resync.Stop()
		cc.resync = nil
	}
	for _, k := range []*sendKey{cc.cur, cc.next} {
		if k != nil {
			clear(k.raw)
		}
	}
	clear(cc.ephPriv[:])
	cc.kemDK = nil
	cc.board, cc.cur, cc.next, cc.peers, cc.roster, cc.oldApps = "", nil, nil, nil, nil, nil
}

func (cc *callCrypto) helloLocked(priv ed25519.PrivateKey, reply bool) map[string]interface{} {
	kem := cc.kemDK.EncapsulationKey().Bytes()
	msg := helloMessage(cc.board, cc.me, cc.ephPub[:], kem)
	h := map[string]interface{}{
		"t": "hello", "v": pqVersion, "reply": reply,
		"eph": base64.StdEncoding.EncodeToString(cc.ephPub[:]),
		"kem": base64.StdEncoding.EncodeToString(kem),
		"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)),
	}
	// And with the ML-DSA key (pqsign.go), where the server carries it
	// (an older one drops call messages this big).
	if serverPQSigs.Load() {
		h["pqs"] = pqSign64(priv, msg)
	}
	return h
}

// keyMsgLocked wraps one of this phone's sending keys for one peer — only
// someone the signed member list lets into this call (anyone else may
// speak, but can't listen).
func (cc *callCrypto) keyMsgLocked(user string, p *e2eePeer, k *sendKey) (outMsg, bool) {
	if !cc.c.roster.allowsCall(p.identityHex, cc.board) {
		return outMsg{}, false
	}
	box, err := wrapKey(cc.ephPriv, cc.ephPub, p.eph, p.kem, cc.board, cc.me, user, k.kid, k.raw)
	if err != nil {
		log.Printf("e2ee: wrapping a key for %s: %v", user, err)
		return outMsg{}, false
	}
	return outMsg{to: user, data: map[string]interface{}{
		"t": "key", "v": pqVersion, "kid": k.kid, "box": base64.StdEncoding.EncodeToString(box),
	}}, true
}

func (cc *callCrypto) send(msgs []outMsg) {
	cc.mu.Lock()
	board := cc.board
	cc.mu.Unlock()
	if board == "" {
		return
	}
	for _, m := range msgs {
		v := map[string]interface{}{"type": "voice_e2ee", "board_id": board, "data": m.data}
		if m.to != "" {
			v["to"] = m.to
		}
		if err := cc.transport(v); err != nil {
			log.Printf("e2ee: sending %v: %v", m.data["t"], err)
		}
	}
}

// ── Frames ────────────────────────────────────────────────────────────────

// seal encrypts one outgoing frame. nil means don't send it.
func (cc *callCrypto) seal(kind byte, frame []byte) []byte {
	cc.mu.Lock()
	if cc.cur == nil {
		cc.mu.Unlock()
		return nil
	}
	if cc.next != nil && !time.Now().Before(cc.switchAt) {
		clear(cc.cur.raw)
		cc.cur, cc.next = cc.next, nil
	}
	k := cc.cur
	counter := k.counter
	k.counter++
	if k.counter == 0 {
		cc.scheduleRotateLocked()
	}
	cc.mu.Unlock()
	return sealFrameWith(k.aead, byte(k.kid), counter, kind, frame)
}

// open decrypts one frame from sender; ok false means drop it.
func (cc *callCrypto) open(sender string, kind byte, frame []byte) ([]byte, bool) {
	sealed, kid, counter, err := frameHeader(kind, frame)
	if err != nil {
		cc.noteDropped(sender, "not encrypted")
		return nil, false
	}
	cc.mu.Lock()
	var pk *peerKey
	if p := cc.peers[sender]; p != nil {
		for i := len(p.keys) - 1; i >= 0; i-- {
			if byte(p.keys[i].kid) == kid {
				pk = p.keys[i]
				break
			}
		}
	}
	cc.mu.Unlock()
	if pk == nil {
		cc.noteDropped(sender, "no key yet")
		return nil, false
	}
	plain, err := openSealed(pk.aead, kind, sealed)
	if err != nil {
		cc.noteDropped(sender, "didn't decrypt")
		return nil, false
	}
	cc.mu.Lock()
	fresh := pk.win.check(counter)
	cc.mu.Unlock()
	if !fresh {
		return nil, false
	}
	return plain, true
}

func (cc *callCrypto) noteDropped(sender, why string) {
	cc.mu.Lock()
	cc.dropped++
	n := cc.dropped
	logIt := time.Since(cc.dropLast) > 5*time.Second
	if logIt {
		cc.dropped, cc.dropLast = 0, time.Now()
	}
	cc.mu.Unlock()
	if logIt {
		log.Printf("e2ee: dropped %d frame(s) recently (latest from %s: %s)", n, sender, why)
	}
}

// ── Key exchange ──────────────────────────────────────────────────────────

func (cc *callCrypto) handleMessage(raw []byte) {
	var m e2eeMsg
	if err := json.Unmarshal(raw, &m); err != nil {
		return
	}
	cc.mu.Lock()
	if cc.board == "" || m.BoardID != cc.board || m.From == "" || m.From == cc.me || (m.To != "" && m.To != cc.me) {
		cc.mu.Unlock()
		return
	}
	var out []outMsg
	changedState := false
	switch m.Data.T {
	case "hello":
		out, changedState = cc.onHelloLocked(&m)
	case "key":
		changedState = cc.onKeyLocked(&m)
	}
	cc.mu.Unlock()
	cc.send(out)
	if changedState {
		cc.emitState()
	}
}

func (cc *callCrypto) onHelloLocked(m *e2eeMsg) ([]outMsg, bool) {
	if m.Data.V < pqVersion {
		if !cc.oldApps[m.From] {
			cc.oldApps[m.From] = true
			log.Printf("e2ee: %s's app is too old for quantum-safe call keys", m.From)
		}
		return nil, false
	}
	identity, err1 := hex.DecodeString(m.FromKey)
	eph, err2 := base64.StdEncoding.DecodeString(m.Data.Eph)
	kemB, err3 := base64.StdEncoding.DecodeString(m.Data.Kem)
	sig, err4 := base64.StdEncoding.DecodeString(m.Data.Sig)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || !verifyHello(identity, cc.board, m.From, eph, kemB, sig) {
		log.Printf("e2ee: %s's call key didn't check out — ignoring it", m.From)
		return nil, false
	}
	kem, err := mlkem.NewEncapsulationKey768(kemB)
	if err != nil {
		log.Printf("e2ee: %s's call key didn't check out — ignoring it", m.From)
		return nil, false
	}
	var ephArr [32]byte
	copy(ephArr[:], eph)
	idHex := strings.ToLower(m.FromKey)
	// The ML-DSA half (pqsign.go): once their key is pinned, required where
	// the server carries it, and checked whenever it's there.
	if pk, pinned := pqIdentityOf(idHex); pinned && (m.Data.PQS != "" || serverPQSigs.Load()) {
		if !pqVerify64(pk, helloMessage(cc.board, m.From, eph, kemB), m.Data.PQS) {
			log.Printf("e2ee: %s's call key has no valid quantum-safe signature — ignoring it", m.From)
			return nil, false
		}
	}

	p := cc.peers[m.From]
	isNew := p == nil || p.eph != ephArr || !bytes.Equal(p.kem.Bytes(), kemB) || p.identityHex != idHex
	if isNew {
		p = &e2eePeer{identity: identity, identityHex: idHex, eph: ephArr, kem: kem}
		p.changed = !cc.c.pinCallIdentity(cc.domain, m.From, idHex) && !cc.c.roster.isAutomated(idHex)
		if p.changed {
			log.Printf("e2ee: WARNING: %s's identity key is different from the one seen before", m.From)
		}
		cc.peers[m.From] = p
	}

	var out []outMsg
	if !m.Data.Reply {
		if _, _, id := cc.whoami(); id != nil {
			out = append(out, outMsg{to: m.From, data: cc.helloLocked(id.idPriv, true)})
		}
	}
	if _, inCall := cc.roster[m.From]; inCall {
		if isNew && cc.curUnusedLocked() {
			if km, ok := cc.keyMsgLocked(m.From, p, cc.cur); ok {
				out = append(out, km)
			}
		} else if isNew {
			cc.scheduleRotateLocked()
		} else {
			for _, k := range []*sendKey{cc.cur, cc.next} {
				if k == nil {
					continue
				}
				if km, ok := cc.keyMsgLocked(m.From, p, k); ok {
					out = append(out, km)
				}
			}
		}
	}
	return out, isNew
}

func (cc *callCrypto) curUnusedLocked() bool {
	return cc.cur != nil && cc.cur.counter == 0 && cc.next == nil && cc.rotate == nil
}

// rosterChanged: the signed member list changed — a new key for whoever
// it allows now.
func (cc *callCrypto) rosterChanged() {
	cc.mu.Lock()
	in := cc.board != ""
	if in {
		cc.scheduleRotateLocked()
	}
	cc.mu.Unlock()
	if in {
		cc.emitState()
	}
}

func (cc *callCrypto) onKeyLocked(m *e2eeMsg) bool {
	p := cc.peers[m.From]
	if p == nil || m.Data.V < pqVersion {
		return false
	}
	box, err := base64.StdEncoding.DecodeString(m.Data.Box)
	if err != nil {
		return false
	}
	raw, err := unwrapKey(cc.ephPriv, cc.ephPub, p.eph, cc.kemDK, cc.board, m.From, cc.me, m.Data.KID, box)
	if err != nil {
		log.Printf("e2ee: a key from %s didn't unwrap: %v", m.From, err)
		return false
	}
	for _, k := range p.keys {
		if k.kid == m.Data.KID {
			return false
		}
	}
	aead, err := newFrameAEAD(raw)
	clear(raw)
	if err != nil {
		return false
	}
	p.keys = append(p.keys, &peerKey{kid: m.Data.KID, aead: aead})
	sort.Slice(p.keys, func(i, j int) bool { return p.keys[i].kid < p.keys[j].kid })
	if len(p.keys) > keysKept {
		p.keys = p.keys[len(p.keys)-keysKept:]
	}
	return len(p.keys) == 1
}

// updateRoster takes who's in which call (voice_state).
func (cc *callCrypto) updateRoster(channels map[string][]string) {
	cc.mu.Lock()
	cc.channels = channels
	if cc.board == "" {
		cc.mu.Unlock()
		return
	}
	changed, added := cc.applyRosterLocked(channels)
	cc.mu.Unlock()
	if changed || added {
		cc.emitState()
	}
}

func (cc *callCrypto) applyRosterLocked(channels map[string][]string) (changed, added bool) {
	now := map[string]bool{}
	for _, u := range channels[cc.board] {
		if u != cc.me {
			now[u] = true
		}
	}
	for u := range cc.roster {
		if !now[u] {
			delete(cc.roster, u)
			delete(cc.peers, u)
			changed = true
		}
	}
	for u := range now {
		if _, ok := cc.roster[u]; !ok {
			cc.roster[u] = time.Now()
			added = true
			if cc.peers[u] != nil {
				changed = true
			}
		}
	}
	if changed {
		cc.scheduleRotateLocked()
	}
	return changed, added
}

func (cc *callCrypto) resyncLoop() {
	_, _, id := cc.whoami()
	cc.mu.Lock()
	if cc.board == "" || id == nil {
		cc.mu.Unlock()
		return
	}
	var out []outMsg
	for u, since := range cc.roster {
		p := cc.peers[u]
		if (p == nil || len(p.keys) == 0) && time.Since(since) >= resyncEvery {
			out = append(out, outMsg{to: u, data: cc.helloLocked(id.idPriv, false)})
		}
	}
	cc.resync = time.AfterFunc(resyncEvery, cc.resyncLoop)
	cc.mu.Unlock()
	cc.send(out)
	cc.emitState()
}

func (cc *callCrypto) scheduleRotateLocked() {
	if cc.rotate == nil {
		cc.rotate = time.AfterFunc(rotateDebounce, cc.doRotate)
	}
}

func (cc *callCrypto) doRotate() {
	cc.mu.Lock()
	cc.rotate = nil
	if cc.board == "" {
		cc.mu.Unlock()
		return
	}
	if cc.next != nil {
		clear(cc.cur.raw)
		cc.cur = cc.next
	}
	k, err := newSendKey(cc.lastKID + 1)
	if err != nil {
		cc.mu.Unlock()
		log.Printf("e2ee: new key: %v", err)
		return
	}
	cc.lastKID++
	cc.next, cc.switchAt = k, time.Now().Add(switchDelay)
	var out []outMsg
	for u := range cc.roster {
		if p := cc.peers[u]; p != nil {
			if km, ok := cc.keyMsgLocked(u, p, k); ok {
				out = append(out, km)
			}
		}
	}
	cc.mu.Unlock()
	cc.send(out)
}

// ── What the app shows ────────────────────────────────────────────────────

type e2eePeerState struct {
	User   string `json:"user"`
	Status string `json:"status"` // ok, waiting, unsupported, changed, playonly, unapproved
}

type e2eeState struct {
	Active bool            `json:"active"`
	Code   string          `json:"code"`
	Peers  []e2eePeerState `json:"peers"`
	// Why this phone isn't handing its key to anyone ("" if it is): then
	// nobody can hear you, though you can hear them.
	NoKeys string `json:"no_keys,omitempty"`
}

func (cc *callCrypto) snapshot() e2eeState {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	st := e2eeState{Peers: []e2eePeerState{}}
	if cc.board == "" {
		return st
	}
	st.Active = true
	st.NoKeys = cc.c.roster.whyNoKeys()
	members := map[string]string{cc.me: cc.myIDHex}
	for u, since := range cc.roster {
		p := cc.peers[u]
		s := "waiting"
		switch {
		case p == nil && time.Since(since) > helloGrace:
			s = "unsupported"
		case p != nil && p.changed:
			s = "changed"
		case p != nil && cc.c.roster.isAutomated(p.identityHex) && len(p.keys) > 0:
			s = "playonly"
		case p != nil && cc.c.roster.isAutomated(p.identityHex):
			s = "waiting"
		case p != nil && !cc.c.roster.allowsCall(p.identityHex, cc.board):
			s = "unapproved"
		case p != nil && len(p.keys) > 0:
			s = "ok"
		}
		if p != nil {
			members[u] = p.identityHex
		} else {
			members[u] = "?"
		}
		st.Peers = append(st.Peers, e2eePeerState{User: u, Status: s})
	}
	sort.Slice(st.Peers, func(i, j int) bool { return st.Peers[i].User < st.Peers[j].User })
	st.Code = callCode(members)
	return st
}

func (cc *callCrypto) emitState() { cc.c.emit("voice_e2ee", cc.snapshot()) }

// ── Remembered identity keys ──────────────────────────────────────────────

// pinCallIdentity remembers the identity key seen for user on this server
// (the same file chat uses, e2ee.go's pin) and reports whether it matches
// the one seen before (true the first time).
func (c *Client) pinCallIdentity(domain, user, idHex string) bool {
	pinsMu.Lock()
	path := filepath.Join(c.dataDir, "identity_pins.json")
	pins := map[string]map[string]string{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &pins)
	}
	idHex = strings.ToLower(idHex)
	old, seen := pins[domain][user]
	pinsMu.Unlock()
	if seen && old == idHex {
		return true
	}
	c.e2.pin(domain, user, idHex) // saves it, flags a change on their profile
	return !seen
}
