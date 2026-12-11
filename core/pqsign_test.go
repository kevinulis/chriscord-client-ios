package chriscord

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/chriso13541/chriscord-ios/core/internal/cloudproto"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// resetPQ gives a test its own pin file, with the server carrying ML-DSA
// signatures (or not).
func resetPQ(t *testing.T, serverCarries bool) {
	pqIDMu.Lock()
	pqIDDir, pqIDs = t.TempDir(), nil
	pqIDMu.Unlock()
	pqSignMu.Lock()
	pqSignCache = map[string]*mldsa65.PrivateKey{}
	pqSignMu.Unlock()
	serverPQSigs.Store(serverCarries)
	t.Cleanup(func() { serverPQSigs.Store(false) })
}

func TestPQSigKeys(t *testing.T) {
	resetPQ(t, true)
	_, a, _ := ed25519.GenerateKey(rand.Reader)
	_, b, _ := ed25519.GenerateKey(rand.Reader)
	pa1, _, _ := pqSigKeyFromSeed(a.Seed())
	pa2, _, _ := pqSigKeyFromSeed(a.Seed())
	pb, _, _ := pqSigKeyFromSeed(b.Seed())
	if !pa1.Equal(pa2) || pa1.Equal(pb) {
		t.Fatal("ML-DSA key isn't a function of the seed alone")
	}
	msg := []byte("hello")
	sig := pqSign(a, msg)
	if len(sig) != mldsa65.SignatureSize || !pqVerify(pa1, msg, sig) {
		t.Fatal("signature didn't verify")
	}
	if pqVerify(pb, msg, sig) || pqVerify(pa1, []byte("hellp"), sig) {
		t.Fatal("signature verified where it shouldn't")
	}
	// The context string is part of it: a bare ML-DSA signature isn't ours.
	_, sk, _ := pqSigKeyFromSeed(a.Seed())
	other := make([]byte, mldsa65.SignatureSize)
	mldsa65.SignTo(sk, msg, nil, true, other)
	if pqVerify(pa1, msg, other) {
		t.Fatal("a signature without chriscord's context verified")
	}
}

// published is what an account's app puts on the server.
func published(t *testing.T, priv ed25519.PrivateKey) (enc, ek []byte, f map[string]string) {
	t.Helper()
	id, err := newIdentity(priv)
	if err != nil {
		t.Fatal(err)
	}
	enc, ek = id.encPub[:], id.pqDK.EncapsulationKey().Bytes()
	// Not via pqIdentityFields: that pins one's own key, which the test is
	// about to check as someone else's.
	sk, _ := pqSigKey(priv)
	edPub := priv.Public().(ed25519.PublicKey)
	sigPub := sk.Public().(*mldsa65.PublicKey).Bytes()
	f = map[string]string{
		"pq_id":      base64.StdEncoding.EncodeToString(sigPub),
		"pq_id_bind": hex.EncodeToString(ed25519.Sign(priv, pqIDBindMessage(edPub, sigPub))),
		"pq_id_sig":  base64.StdEncoding.EncodeToString(pqSign(priv, pqIDBundleMessage(edPub, sigPub, enc, ek))),
	}
	return
}

func ptr(s string) *string { return &s }

func TestPQIdentityPinning(t *testing.T) {
	resetPQ(t, true)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	edHex := hex.EncodeToString(pub)
	enc, ek, f := published(t, priv)

	// Before it's pinned, an account without ML-DSA (an older app) passes.
	if !pqCheckMember(edHex, nil, nil, nil, enc, ek) {
		t.Fatal("an older app's keys refused")
	}
	// Tampered: the ML-DSA key vouching for other encryption keys.
	otherEnc := append([]byte(nil), enc...)
	otherEnc[0] ^= 1
	if pqCheckMember(edHex, ptr(f["pq_id"]), ptr(f["pq_id_bind"]), ptr(f["pq_id_sig"]), otherEnc, ek) {
		t.Fatal("ML-DSA signature over different encryption keys accepted")
	}
	// Genuine: accepted and pinned.
	if !pqCheckMember(edHex, ptr(f["pq_id"]), ptr(f["pq_id_bind"]), ptr(f["pq_id_sig"]), enc, ek) {
		t.Fatal("genuine keys refused")
	}
	if !pqRequired(edHex) {
		t.Fatal("not pinned")
	}
	// Now without ML-DSA (a server, or someone who forged Ed25519, leaving
	// it off): refused.
	if pqCheckMember(edHex, nil, nil, nil, enc, ek) {
		t.Fatal("keys without ML-DSA accepted after pinning")
	}
	// Someone who can forge Ed25519 binds an ML-DSA key of their own:
	// it isn't the pinned one, so it's refused.
	_, attacker, _ := ed25519.GenerateKey(rand.Reader)
	ask, _ := pqSigKey(attacker)
	apub := ask.Public().(*mldsa65.PublicKey).Bytes()
	bind := hex.EncodeToString(ed25519.Sign(priv, pqIDBindMessage(pub, apub))) // "forged" Ed25519
	bundle := base64.StdEncoding.EncodeToString(pqSign(attacker, pqIDBundleMessage(pub, apub, enc, ek)))
	err := checkPQIdentity(pub, base64.StdEncoding.EncodeToString(apub), bind, bundle, enc, ek)
	if !errors.Is(err, errPQIdentityChanged) {
		t.Fatalf("replacement ML-DSA key: %v", err)
	}
	// Pins survive a restart.
	pqIDMu.Lock()
	pqIDs = nil
	pqIDMu.Unlock()
	if !pqRequired(edHex) {
		t.Fatal("pin not kept")
	}
	// On a server that doesn't carry ML-DSA, nothing's required…
	serverPQSigs.Store(false)
	if !pqCheckMember(edHex, nil, nil, nil, enc, ek) {
		t.Fatal("required on a server that can't carry it")
	}
}

func TestPQServerNoDowngrade(t *testing.T) {
	resetPQ(t, false)
	notePQServer("https://a.example:7070", false)
	if serverPQSigs.Load() {
		t.Fatal("required on a server that never carried it")
	}
	notePQServer("https://a.example:7070", true)
	notePQServer("https://a.example:7070", false) // …until it claims otherwise
	if !serverPQSigs.Load() {
		t.Fatal("a server switched the requirement off")
	}
}

func TestPQBoxSignature(t *testing.T) {
	resetPQ(t, true)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sender := hex.EncodeToString(pub)
	sig := pqSign64(priv, boxSigMessage("b1", 3, sender, "r1", "pq1:BOX"))
	pk, _, _ := pqSigKeyFromSeed(priv.Seed())
	if !pqVerify64(pk, boxSigMessage("b1", 3, sender, "r1", "pq1:BOX"), sig) {
		t.Fatal("box signature didn't verify")
	}
	for _, m := range [][]byte{
		boxSigMessage("b2", 3, sender, "r1", "pq1:BOX"),
		boxSigMessage("b1", 4, sender, "r1", "pq1:BOX"),
		boxSigMessage("b1", 3, sender, "r2", "pq1:BOX"),
		boxSigMessage("b1", 3, sender, "r1", "pq1:BOY"),
	} {
		if pqVerify64(pk, m, sig) {
			t.Fatal("box signature moved to another box")
		}
	}
}

// pinFor pins k's ML-DSA key, as seeing its published keys would.
func pinFor(t *testing.T, k rk) {
	t.Helper()
	sk, err := pqSigKey(k.priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := pinPQIdentity(k.hex, sk.Public().(*mldsa65.PublicKey).Bytes()); err != nil {
		t.Fatal(err)
	}
}

func stripPQ(e RosterEntry) RosterEntry {
	e.Sigs = append([]RosterSig(nil), e.Sigs...)
	for i := range e.Sigs {
		e.Sigs[i].PQ = ""
	}
	return e
}

func TestRosterPQ(t *testing.T) {
	resetPQ(t, true)
	owner, m1, m2, m3 := newRK(), newRK(), newRK(), newRK()
	policy := RosterPolicy{Approvers: "owner", Need: "1"}

	// Entries signed before ML-DSA existed (Ed25519 only), then the app
	// with this in place sees the list for the first time.
	l := startLog(t, owner, policy, nil, nil, nil)
	old := l.propose(addOp(owner, m1), true, owner)
	l.entries[len(l.entries)-1] = stripPQ(old) // as an older app made it
	r, err := BuildRoster(append([]RosterEntry{stripPQ(l.entries[0])}, l.entries[1:]...))
	if err != nil || len(r.Rejected) != 0 {
		t.Fatalf("pre-ML-DSA list: %v %v", err, r.Rejected)
	}
	notePQRosterFrom(r.ID, r.Applied)
	pinFor(t, owner)

	// Old entries still check out with the owner pinned (grandfathered).
	r, err = BuildRoster(append([]RosterEntry{stripPQ(l.entries[0])}, l.entries[1:]...))
	if err != nil || len(r.Rejected) != 0 {
		t.Fatalf("old entries refused once pinned: %v %v", err, r.Rejected)
	}
	// A new entry from the pinned owner with both signatures: applies.
	op := addOp(owner, m2)
	op.Roster = r.ID
	good, _ := makeRosterEntry(op, owner.priv)
	if err := r.Apply(good); err != nil {
		t.Fatalf("signed both ways: %v", err)
	}
	// One with only Ed25519 (forged, or a downgrade): refused.
	op = addOp(owner, m3)
	op.Roster = r.ID
	bad, _ := makeRosterEntry(op, owner.priv)
	if err := r.Apply(stripPQ(bad)); err == nil {
		t.Fatal("Ed25519-only entry from a pinned signer accepted")
	}
	// A wrong ML-DSA signature: refused too.
	wrong := bad
	wrong.Sigs = append([]RosterSig(nil), bad.Sigs...)
	wrong.Sigs[0].PQ = good.Sigs[0].PQ
	if err := r.Apply(wrong); err == nil {
		t.Fatal("entry with someone else's ML-DSA signature accepted")
	}
	if err := r.Apply(bad); err != nil {
		t.Fatalf("the genuine one: %v", err)
	}

	// Another app, which has never seen this list (no point set), still
	// holds the owner to ML-DSA once they've used it in the list.
	pqIDMu.Lock()
	delete(pqRosterAt, r.ID)
	pqIDMu.Unlock()
	log := append([]RosterEntry{stripPQ(l.entries[0])}, l.entries[1:]...)
	log = append(log, good)
	op = addOp(owner, newRK())
	op.Roster = r.ID
	late, _ := makeRosterEntry(op, owner.priv)
	r2, _ := BuildRoster(append(log, stripPQ(late)))
	if len(r2.Rejected) != 1 {
		t.Fatalf("after an ML-DSA entry, an Ed25519-only one should be refused: %v", r2.Rejected)
	}

	// The same list on a server that doesn't carry ML-DSA: nothing is
	// required beyond what the list itself showed.
	serverPQSigs.Store(false)
	r3, _ := BuildRoster(append([]RosterEntry{stripPQ(l.entries[0])}, l.entries[1:]...))
	if len(r3.Rejected) != 0 {
		t.Fatal("refused on a server without ML-DSA")
	}
	_ = m1
}

// Two apps — the same account's phone and desktop, say — one of which has
// pinned a manager's ML-DSA key and one that hasn't yet, work the same log
// out the same way: an entry from that manager's older app (Ed25519 only)
// goes in on both or on neither. Under the old rules (pqRosterFrom) it went
// in on one only, and the two showed different list codes — the music bot
// taken off and put back, with every manager's app taking it off.
func TestRosterSameOnEveryApp(t *testing.T) {
	owner, friend, bot, extra := newRK(), newRK(), newRK(), newRK()
	policy := RosterPolicy{Approvers: "owner", Need: "1"}
	start := newRosterOp("", owner.hex, opStart)
	start.Policy = &policy
	start.Members = []RosterMember{rosterMemberOf(owner), rosterMemberOf(friend), rosterMemberOf(extra), {Key: bot.hex, Kind: kindPlugin}}
	start.Managers = []string{friend.hex}
	s0, _ := makeRosterEntry(start, owner.priv)
	id := start.ID
	entry := func(by rk, op string, key string, kind string) RosterEntry {
		o := newRosterOp(id, by.hex, op)
		o.Key, o.Kind = key, kind
		e, _ := makeRosterEntry(o, by.priv)
		return e
	}
	log := []RosterEntry{s0,
		stripPQ(entry(friend, opRemove, bot.hex, "")), // the friend's older app
		entry(owner, opRemove, bot.hex, ""),
		entry(owner, opAdd, bot.hex, kindPlugin),
	}

	heads := map[string]bool{}
	for _, pinned := range []bool{true, false} {
		resetPQ(t, true)
		notePQRosterFrom(id, 1) // where the old rules started requiring it
		pinFor(t, owner)
		if pinned {
			pinFor(t, friend)
		}
		r, err := BuildRoster(log)
		if err != nil {
			t.Fatal(err)
		}
		heads[headPrefix(r.Head)] = true
	}
	if len(heads) != 1 {
		t.Fatalf("the same log gave %d different list codes", len(heads))
	}

	// Once the friend has signed both ways in the list, an Ed25519-only
	// entry of theirs is refused — on every app, pinned or not.
	log = append(log, entry(friend, opRemove, bot.hex, ""), stripPQ(entry(friend, opRemove, extra.hex, "")))
	for _, pinned := range []bool{true, false} {
		resetPQ(t, true)
		if pinned {
			pinFor(t, friend)
		}
		r, _ := BuildRoster(log)
		if n := len(r.Rejected); n != 2 { // the second take-off, and this one
			t.Fatalf("pinned=%v: %d refused (%v)", pinned, n, r.Rejected)
		}
	}
}

// A quantum-safe-only list (opPQOnly): from that entry on, a signature
// counts only with an ML-DSA one checked against the key the list has for
// the signer — the same on every app, pinned or not.
func TestRosterQuantumSafeOnly(t *testing.T) {
	owner, friend, extra := newRK(), newRK(), newRK()
	policy := RosterPolicy{Approvers: "owner", Need: "1"}
	start := newRosterOp("", owner.hex, opStart)
	start.Policy = &policy
	start.Members = []RosterMember{rosterMemberOf(owner), rosterMemberOf(friend), rosterMemberOf(extra)}
	start.Managers = []string{friend.hex}
	start.Access = []RosterAccess{{Board: "g", All: true}}
	s0, _ := makeRosterEntry(start, owner.priv)
	id := start.ID
	mk := func(by rk, op string, board string, remove string) RosterEntry {
		o := newRosterOp(id, by.hex, op)
		if board != "" {
			o.Board, o.Remove = board, []string{remove}
		}
		e, _ := makeRosterEntry(o, by.priv)
		return e
	}
	noKey := func(e RosterEntry) RosterEntry { // an app from before pqk
		e.Sigs = append([]RosterSig(nil), e.Sigs...)
		for i := range e.Sigs {
			e.Sigs[i].PQKey, e.Sigs[i].PQBind = "", ""
		}
		return e
	}
	log := []RosterEntry{s0,
		stripPQ(noKey(mk(owner, opPQOnly, "", ""))),   // #1 Ed25519 only: can't turn it on
		mk(owner, opPQOnly, "", ""),                   // #2 on
		mk(owner, opPQOnly, "", ""),                   // #3 already on
		noKey(mk(friend, opAccess, "g", extra.hex)),   // #4 no key in the list for them yet
		mk(friend, opAccess, "g", extra.hex),          // #5 with their key: goes in
		noKey(mk(friend, opAccess, "g", owner.hex)),   // #6 the list has their key now: goes in
		stripPQ(mk(owner, opAccess, "g", friend.hex)), // #7 Ed25519 only: refused
	}
	want := map[int]bool{1: true, 3: true, 4: true, 7: true}
	heads := map[string]bool{}
	for _, pinned := range []bool{true, false} {
		resetPQ(t, true)
		if pinned {
			pinFor(t, owner)
			pinFor(t, friend)
		}
		r, err := BuildRoster(log)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Strict || len(r.Rejected) != len(want) {
			t.Fatalf("pinned=%v: strict=%v %v", pinned, r.Strict, r.Rejected)
		}
		for _, x := range r.Rejected {
			if !want[x.Index] {
				t.Fatalf("pinned=%v: #%d refused: %s", pinned, x.Index, x.Why)
			}
		}
		heads[headPrefix(r.Head)] = true
	}
	if len(heads) != 1 {
		t.Fatal("pinned and unpinned apps disagree")
	}

	// Someone else's ML-DSA key passed off as the owner's: refused.
	e := mk(owner, opAccess, "g", friend.hex)
	other := mk(extra, opAccess, "g", friend.hex)
	e.Sigs[0].PQKey = other.Sigs[0].PQKey
	r, _ := BuildRoster(append(log, e))
	if last := r.Rejected[len(r.Rejected)-1]; last.Index != len(log) {
		t.Fatalf("a swapped ML-DSA key went in: %v", r.Rejected)
	}
}

func addOp(by, who rk) RosterOp {
	op := newRosterOp("", by.hex, opAdd)
	op.Key, op.Kind = who.hex, kindMember
	return op
}

// Call hellos carry an ML-DSA signature; once someone's key is pinned, a
// hello without it (stripped, or forged with Ed25519 alone) is ignored.
func TestCallHelloPQ(t *testing.T) {
	for _, strip := range []bool{false, true} {
		alice, bob := newRK(), newRK()
		l := startLog(t, alice, RosterPolicy{Approvers: "owner", Need: "1"},
			[]RosterMember{rosterMemberOf(alice), rosterMemberOf(bob)}, nil,
			[]RosterAccess{{Board: "voice1", All: true}})
		r := &relay{peers: map[string]*Client{}}
		a := callPeer(t, "alice", alice.priv, r)
		b := callPeer(t, "bob", bob.priv, r)
		resetPQ(t, true) // after NewClient, which points the pins at its folder
		pinFor(t, alice)
		pinFor(t, bob)
		sawPQS := false
		r.drop = func(from string, msg map[string]interface{}) bool {
			if d, ok := msg["data"].(map[string]interface{}); ok && d["t"] == "hello" {
				if d["pqs"] != nil && d["pqs"] != "" {
					sawPQS = true
				}
				if strip && from == "alice" {
					delete(d, "pqs")
				}
			}
			return false
		}
		for _, c := range []*Client{a, b} {
			c.roster.r, c.roster.state = l.r, rosterActive
		}
		state := map[string][]string{"voice1": {"alice", "bob"}}
		a.callKeys.updateRoster(state)
		a.callKeys.begin("voice1")
		b.callKeys.updateRoster(state)
		b.callKeys.begin("voice1")
		for i := 0; i < 15; i++ {
			r.pump()
			time.Sleep(100 * time.Millisecond)
		}
		time.Sleep(switchDelay)
		if !sawPQS {
			t.Fatal("hellos went without an ML-DSA signature")
		}
		frame := b.callKeys.seal(kindAudio, []byte("hi alice"))
		_, heard := a.callKeys.open("bob", kindAudio, frame)
		if !strip && !heard {
			t.Fatal("alice couldn't hear bob with both signatures in place")
		}
		if strip && heard {
			t.Fatal("bob took alice's hello without its ML-DSA signature")
		}
		a.callKeys.end()
		b.callKeys.end()
	}
}

func TestClassicalBoxesOnlyForOldHistory(t *testing.T) {
	resetPQ(t, true)
	const srv = "https://a.example:7070"
	// First look at the channel: generation 7 is the newest, so 1–7 may
	// still come in X25519-only boxes…
	if !classicalAllowed(srv, "b1", 7, 7) || !classicalAllowed(srv, "b1", 7, 3) {
		t.Fatal("old history refused")
	}
	// …and later, when the channel is at 9, 8 and 9 may not (nothing makes
	// them any more), while old history still opens.
	if classicalAllowed(srv, "b1", 9, 8) || classicalAllowed(srv, "b1", 9, 9) {
		t.Fatal("an X25519-only box for a new generation was allowed")
	}
	if !classicalAllowed(srv, "b1", 9, 7) {
		t.Fatal("old history refused later on")
	}
	// The point is kept for good (a restart, or a server reporting a
	// higher "latest", doesn't move it).
	pqIDMu.Lock()
	pqIDs = nil
	pqIDMu.Unlock()
	if classicalAllowed(srv, "b1", 50, 8) {
		t.Fatal("the cut-off moved")
	}
	// Per channel and per server.
	if !classicalAllowed(srv, "b2", 3, 3) || !classicalAllowed("https://b.example:7070", "b1", 9, 9) {
		t.Fatal("cut-off leaked between channels or servers")
	}
}

// The app's ML-DSA signatures and bind message are what chriscord.app
// checks (cloudproto.go, shared with the accounts service).
func TestPQMatchesCloudProto(t *testing.T) {
	resetPQ(t, true)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sk, _ := pqSigKey(priv)
	raw := sk.Public().(*mldsa65.PublicKey).Bytes()
	if string(pqIDBindMessage(pub, raw)) != string(cloudproto.CloudPQBindMessage(pub, raw)) {
		t.Fatal("bind messages differ between the app and chriscord.app")
	}
	key := base64.StdEncoding.EncodeToString(raw)
	bind := hex.EncodeToString(ed25519.Sign(priv, pqIDBindMessage(pub, raw)))
	if !cloudproto.VerifyCloudPQBind(hex.EncodeToString(pub), key, bind) {
		t.Fatal("chriscord.app wouldn't take the app's bind")
	}
	msg := cloudproto.CloudSigMessage("login", "00ff", hex.EncodeToString(pub))
	if !cloudproto.VerifyCloudPQSig(key, pqSign64(priv, msg), msg) {
		t.Fatal("chriscord.app wouldn't take the app's ML-DSA signature")
	}
	if cloudproto.VerifyCloudPQSig(key, pqSign64(priv, msg), cloudproto.CloudSigMessage("delete", "00ff", hex.EncodeToString(pub))) {
		t.Fatal("an ML-DSA signature moved to another action")
	}
}
