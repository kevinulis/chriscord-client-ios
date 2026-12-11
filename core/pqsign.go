package chriscord

// pqsign.go — quantum-safe signatures (ML-DSA-65, FIPS 204) beside the
// account's Ed25519 identity key. The same file as pqsign.go in
// chriscord-client-go (desktop): keep them in step.
//
// Why: pqcrypt.go made the *encryption* quantum-safe, so nothing recorded
// now can be opened later. But who someone is still rests on Ed25519
// alone: their signature vouches for their encryption keys, their call
// keys and their entries in the signed member list. Whoever can forge it —
// a large enough quantum computer, at the time — could publish encryption
// keys of their own under someone's name (and be sent the next channel
// key), join a call as them, or approve themselves into a channel.
//
// What it does:
//
//   - Every account also has an ML-DSA-65 key, derived from its identity
//     seed like its X25519 and ML-KEM keys — the same on every device, and
//     it never changes. It's published with the encryption keys: Ed25519
//     signs "this ML-DSA key is mine" (pqIDBindMessage), and the ML-DSA key
//     signs itself, the identity key and the encryption keys
//     (pqIDBundleMessage).
//   - Apps pin it: identity key → ML-DSA key, the first time they see it
//     (pq_identities.json). From then on that account's encryption keys,
//     call hellos and member-list signatures must carry a valid ML-DSA
//     signature as well as the Ed25519 one. Forging them then takes
//     breaking both.
//   - The pin is what makes this work against a future quantum computer:
//     it has to be made while Ed25519 still can't be forged — now. A key
//     that's pinned can't be replaced later, whatever Ed25519 says; and as
//     the key is derived from the seed, a different one is never genuine.
//   - Only enforced on servers that can carry the bigger signatures (their
//     /api/info says pq_sigs), so an app on a server that hasn't been
//     updated still works there. Accounts no app has pinned yet (older
//     apps) are taken on Ed25519 alone, as before.
//
// Not covered yet: per-message signatures (msgsig.go — every message
// would grow by 3.3 KB, and a message is already sealed with the
// channel's key, so only a member could forge one), plugin lanes, bot
// certificates, invite keys in the member list, and chriscord.app account
// actions (that needs the accounts service).

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"crypto/mlkem"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// pqSigSuite is in everything signed below, so a later suite can't be
	// mistaken for this one.
	pqSigSuite = "ed25519+mldsa65"
	// pqSigCtx is ML-DSA's own context string: these signatures are
	// chriscord's and nothing else's.
	pqSigCtx = "chriscord-v1"
)

// serverPQSigs: the connected server carries ML-DSA signatures (set on
// connect from /api/info). Where it doesn't, none are required.
var serverPQSigs atomic.Bool

// ── Keys ──────────────────────────────────────────────────────────────────────

var (
	pqSignMu    sync.Mutex
	pqSignCache = map[string]*mldsa65.PrivateKey{} // identity key hex → ML-DSA key
)

// pqSigKeyFromSeed derives the account's ML-DSA-65 key from its identity
// seed (as pqKeyFromSeed does its ML-KEM key).
func pqSigKeyFromSeed(seed []byte) (*mldsa65.PublicKey, *mldsa65.PrivateKey, error) {
	s, err := hkdf.Key(sha256.New, seed, nil, "chriscord-pqsig-v1/mldsa65", mldsa65.SeedSize)
	if err != nil {
		return nil, nil, err
	}
	var a [mldsa65.SeedSize]byte
	copy(a[:], s)
	clear(s)
	pk, sk := mldsa65.NewKeyFromSeed(&a)
	clear(a[:])
	return pk, sk, nil
}

// pqSigKey is priv's ML-DSA key (worked out once).
func pqSigKey(priv ed25519.PrivateKey) (*mldsa65.PrivateKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("no identity key")
	}
	id := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	pqSignMu.Lock()
	defer pqSignMu.Unlock()
	if sk := pqSignCache[id]; sk != nil {
		return sk, nil
	}
	_, sk, err := pqSigKeyFromSeed(priv.Seed())
	if err != nil {
		return nil, err
	}
	pqSignCache[id] = sk
	return sk, nil
}

// pqSign signs msg with priv's ML-DSA key; nil if it can't.
func pqSign(priv ed25519.PrivateKey, msg []byte) []byte {
	sk, err := pqSigKey(priv)
	if err != nil {
		return nil
	}
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, []byte(pqSigCtx), true, sig); err != nil {
		return nil
	}
	return sig
}

func pqVerify(pk *mldsa65.PublicKey, msg, sig []byte) bool {
	return pk != nil && len(sig) == mldsa65.SignatureSize && mldsa65.Verify(pk, msg, []byte(pqSigCtx), sig)
}

// pqSign64 / pqVerify64: the same, base64 (how they travel).
func pqSign64(priv ed25519.PrivateKey, msg []byte) string {
	if sig := pqSign(priv, msg); sig != nil {
		return base64.StdEncoding.EncodeToString(sig)
	}
	return ""
}

func pqVerify64(pk *mldsa65.PublicKey, msg []byte, sig64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sig64)
	return err == nil && pqVerify(pk, msg, sig)
}

// ── Member list signatures ────────────────────────────────────────────────────

// pqSigFields is what a member list signature carries beside Ed25519
// (roster.go: RosterSig): priv's ML-DSA signature over msg, its ML-DSA
// public key and priv's signature over that key (pqIDBindMessage — the
// same binding the app publishes with its keys). Empty if it can't.
func pqSigFields(priv ed25519.PrivateKey, msg []byte) (sig, pub, bind string) {
	sk, err := pqSigKey(priv)
	if err != nil {
		return "", "", ""
	}
	sig = pqSign64(priv, msg)
	if sig == "" {
		return "", "", ""
	}
	pk := sk.Public().(*mldsa65.PublicKey).Bytes()
	edPub := priv.Public().(ed25519.PublicKey)
	return sig, base64.StdEncoding.EncodeToString(pk), hex.EncodeToString(ed25519.Sign(priv, pqIDBindMessage(edPub, pk)))
}

// pqKeyBound: whether pub64 is an ML-DSA key edHex's identity key signed
// as its own (bindHex).
func pqKeyBound(edHex, pub64, bindHex string) bool {
	edPub, err1 := hex.DecodeString(edHex)
	pk, err2 := base64.StdEncoding.DecodeString(pub64)
	bind, err3 := hex.DecodeString(bindHex)
	if err1 != nil || err2 != nil || err3 != nil || len(edPub) != ed25519.PublicKeySize || len(pk) != mldsa65.PublicKeySize {
		return false
	}
	var k mldsa65.PublicKey
	return k.UnmarshalBinary(pk) == nil && ed25519.Verify(edPub, pqIDBindMessage(edPub, pk), bind)
}

// pqPinnedIs: whether pub64 is the ML-DSA key pinned for edHex — true if
// none is pinned. A different one means someone's passing off a key of
// their own as edHex's.
func pqPinnedIs(edHex, pub64 string) bool {
	pqIDMu.Lock()
	loadPQIDsLocked()
	b, ok := pqIDs[strings.ToLower(edHex)]
	pqIDMu.Unlock()
	return !ok || base64.StdEncoding.EncodeToString(b) == pub64
}

// pqVerifyWith checks sig64 over msg against the ML-DSA key pub64.
func pqVerifyWith(pub64 string, msg []byte, sig64 string) bool {
	b, err := base64.StdEncoding.DecodeString(pub64)
	if err != nil {
		return false
	}
	var pk mldsa65.PublicKey
	if pk.UnmarshalBinary(b) != nil {
		return false
	}
	return pqVerify64(&pk, msg, sig64)
}

// ── What gets signed ──────────────────────────────────────────────────────────

// pqIDBindMessage is what the Ed25519 identity key signs to say "this
// ML-DSA key is mine".
func pqIDBindMessage(edPub, sigPub []byte) []byte {
	var b strings.Builder
	b.WriteString("chriscord-pqid-v1/bind\x00" + pqSigSuite + "\x00")
	b.Write(edPub)
	b.Write(sigPub)
	return []byte(b.String())
}

// pqIDBundleMessage is what the ML-DSA key signs when it's published: whose
// it is and which encryption keys go with it (so it proves it's held, and
// vouches for those keys in a way a quantum computer can't forge).
func pqIDBundleMessage(edPub, sigPub, x25519Pub, mlkemEK []byte) []byte {
	var b strings.Builder
	b.WriteString("chriscord-pqid-v1/bundle\x00" + pqSigSuite + "\x00")
	b.Write(edPub)
	b.Write(sigPub)
	b.Write(x25519Pub)
	b.Write(mlkemEK)
	return []byte(b.String())
}

// boxSigMessage is what whoever seals a channel-key box signs with ML-DSA:
// this box, of this channel's generation, from me to them. A box is
// otherwise vouched for only by the X25519 exchange inside it, which a
// quantum computer could forge — handing someone a channel key of its
// choosing.
func boxSigMessage(board string, gen int, sender, recipient, box string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "chriscord-e2ee-v2/box-sig\x00%s\x00%s\x00%d\x00%s\x00%s\x00", pqSigSuite, board, gen,
		strings.ToLower(sender), strings.ToLower(recipient))
	sum := sha256.Sum256([]byte(box))
	b.Write(sum[:])
	return []byte(b.String())
}

// pqIdentityFields is what an app publishes with its encryption keys.
func pqIdentityFields(priv ed25519.PrivateKey, x25519Pub, mlkemEK []byte) (map[string]string, error) {
	sk, err := pqSigKey(priv)
	if err != nil {
		return nil, err
	}
	edPub := priv.Public().(ed25519.PublicKey)
	sigPub := sk.Public().(*mldsa65.PublicKey).Bytes()
	bundle := pqSign(priv, pqIDBundleMessage(edPub, sigPub, x25519Pub, mlkemEK))
	if bundle == nil {
		return nil, errors.New("couldn't sign")
	}
	// Our own key is pinned too: an app never takes another for itself.
	pinPQIdentity(hex.EncodeToString(edPub), sigPub)
	return map[string]string{
		"pq_id":      base64.StdEncoding.EncodeToString(sigPub),
		"pq_id_bind": hex.EncodeToString(ed25519.Sign(priv, pqIDBindMessage(edPub, sigPub))),
		"pq_id_sig":  base64.StdEncoding.EncodeToString(bundle),
	}, nil
}

// ── Pins ──────────────────────────────────────────────────────────────────────

var (
	pqIDMu     sync.Mutex
	pqIDs      map[string][]byte // identity key hex → ML-DSA public key
	pqRosterAt map[string]int    // member list id → from which entry ML-DSA is required
	pqServers  map[string]bool   // "host:port" of servers that have carried ML-DSA signatures
	pqClassic  map[string]int    // "host:port|board" → newest generation an X25519-only box may open
	pqLanes    map[string]bool   // plugin identity keys seen with an ML-KEM key (lanePQKey)
)

type pqIDFile struct {
	Keys   map[string]string `json:"keys"`   // identity key hex → base64 ML-DSA key
	Roster map[string]int    `json:"roster"` // see pqRosterFrom
	// Servers that have said they carry ML-DSA signatures: one that later
	// says it doesn't is still held to them (no quiet downgrade).
	Servers map[string]bool `json:"servers"`
	// Classical: see classicalAllowed.
	Classical map[string]int `json:"classical"`
	// Lanes: plugins seen with an ML-KEM key (lanePQKey).
	Lanes map[string]bool `json:"lanes"`
}

// pqIDDir is the app's data folder (NewClient sets it).
var pqIDDir string

func pqIDPath() string { return filepath.Join(pqIDDir, "pq_identities.json") }

func loadPQIDsLocked() {
	if pqIDs != nil {
		return
	}
	pqIDs, pqRosterAt, pqServers, pqClassic, pqLanes = map[string][]byte{}, map[string]int{}, map[string]bool{}, map[string]int{}, map[string]bool{}
	var f pqIDFile
	if data, err := os.ReadFile(pqIDPath()); err == nil && json.Unmarshal(data, &f) == nil {
		for k, v := range f.Keys {
			if b, err := base64.StdEncoding.DecodeString(v); err == nil && len(b) == mldsa65.PublicKeySize {
				pqIDs[k] = b
			}
		}
		for k, v := range f.Roster {
			pqRosterAt[k] = v
		}
		for k, v := range f.Servers {
			pqServers[k] = v
		}
		for k, v := range f.Classical {
			pqClassic[k] = v
		}
		for k, v := range f.Lanes {
			pqLanes[k] = v
		}
	}
}

func savePQIDsLocked() {
	f := pqIDFile{Keys: map[string]string{}, Roster: pqRosterAt, Servers: pqServers, Classical: pqClassic, Lanes: pqLanes}
	for k, v := range pqIDs {
		f.Keys[k] = base64.StdEncoding.EncodeToString(v)
	}
	data, _ := json.MarshalIndent(f, "", "  ")
	os.MkdirAll(pqIDDir, 0700)
	tmp := pqIDPath() + ".tmp"
	if os.WriteFile(tmp, data, 0600) == nil && os.Rename(tmp, pqIDPath()) == nil {
	}
}

var errPQIdentityChanged = errors.New("their quantum-safe key isn't the one seen before — someone may be impersonating them")

// pinPQIdentity pins edHex's ML-DSA key, or says it differs from the pin.
func pinPQIdentity(edHex string, sigPub []byte) error {
	edHex = strings.ToLower(edHex)
	pqIDMu.Lock()
	defer pqIDMu.Unlock()
	loadPQIDsLocked()
	if old, ok := pqIDs[edHex]; ok {
		if string(old) != string(sigPub) {
			return errPQIdentityChanged
		}
		return nil
	}
	pqIDs[edHex] = append([]byte(nil), sigPub...)
	savePQIDsLocked()
	return nil
}

// pqIdentityOf is edHex's pinned ML-DSA key.
func pqIdentityOf(edHex string) (*mldsa65.PublicKey, bool) {
	pqIDMu.Lock()
	loadPQIDsLocked()
	b, ok := pqIDs[strings.ToLower(edHex)]
	pqIDMu.Unlock()
	if !ok {
		return nil, false
	}
	var pk mldsa65.PublicKey
	if pk.UnmarshalBinary(b) != nil {
		return nil, false
	}
	return &pk, true
}

// notePQServer sets serverPQSigs on connecting to domain, from what its
// /api/info says — and from whether it has said so before: once a server
// has carried ML-DSA signatures, it can't switch the requirement off by
// claiming otherwise.
func notePQServer(domain string, says bool) {
	hp := hostPortOf(domain)
	pqIDMu.Lock()
	loadPQIDsLocked()
	before := pqServers[hp]
	if says && !before {
		pqServers[hp] = true
		savePQIDsLocked()
	}
	pqIDMu.Unlock()
	if before && !says {
		log.Printf("pq: %s says it doesn't carry quantum-safe signatures any more — still requiring them", hp)
	}
	serverPQSigs.Store(says || before)
}

// pqRequired: whether what edHex signs must carry ML-DSA here.
func pqRequired(edHex string) bool {
	if !serverPQSigs.Load() {
		return false
	}
	_, ok := pqIdentityOf(edHex)
	return ok
}

// checkPQIdentity checks a published ML-DSA key against the identity key it
// claims (both signatures, and the encryption keys it vouches for), then
// pins it.
func checkPQIdentity(edPub ed25519.PublicKey, sigPub64, bindHex, bundle64 string, x25519Pub, mlkemEK []byte) error {
	sigPub, err1 := base64.StdEncoding.DecodeString(sigPub64)
	bind, err2 := hex.DecodeString(bindHex)
	if err1 != nil || err2 != nil || len(sigPub) != mldsa65.PublicKeySize || len(edPub) != ed25519.PublicKeySize {
		return errors.New("malformed quantum-safe key")
	}
	var pk mldsa65.PublicKey
	if pk.UnmarshalBinary(sigPub) != nil {
		return errors.New("malformed quantum-safe key")
	}
	if !ed25519.Verify(edPub, pqIDBindMessage(edPub, sigPub), bind) {
		return errors.New("their identity key didn't sign their quantum-safe key")
	}
	if !pqVerify64(&pk, pqIDBundleMessage(edPub, sigPub, x25519Pub, mlkemEK), bundle64) {
		return errors.New("their quantum-safe key didn't sign their encryption keys")
	}
	return pinPQIdentity(hex.EncodeToString(edPub), sigPub)
}

// pqCheckMember is the ML-DSA half of checking a member's published keys:
// with them, they must hold up (and match the pin); without them, only an
// account no app here has pinned (an older app) passes.
func pqCheckMember(edHex string, pqID, pqBind, pqSig *string, x25519Pub, mlkemEK []byte) bool {
	edPub, err := hex.DecodeString(edHex)
	if err != nil {
		return false
	}
	if pqID != nil && pqBind != nil && pqSig != nil {
		if err := checkPQIdentity(edPub, *pqID, *pqBind, *pqSig, x25519Pub, mlkemEK); err != nil {
			log.Printf("e2ee: %s…'s keys: %v — not sealing anything for them", edHex[:min(16, len(edHex))], err)
			return false
		}
		return true
	}
	if pqRequired(edHex) {
		log.Printf("e2ee: %s…'s keys came without their quantum-safe signature (they had one before) — not sealing anything for them", edHex[:min(16, len(edHex))])
		return false
	}
	return true
}

// Not used by the member list's rules any more (roster.go: rosterRules 2 —
// it made apps that pinned keys at different times disagree on the list);
// kept so pq_identities.json files keep reading the same.
//
// pqRosterFrom is the entry (by position) of member list id from which a
// pinned signer's signatures must carry ML-DSA: the length of the list when
// this app first checked it with this in place. Entries before were signed
// before anyone could add ML-DSA, and the hash chain (Roster.Head) keeps a
// server from slipping a new one in among them unnoticed. -1: not set yet.
func pqRosterFrom(id string) int {
	pqIDMu.Lock()
	defer pqIDMu.Unlock()
	loadPQIDsLocked()
	if n, ok := pqRosterAt[id]; ok {
		return n
	}
	return -1
}

// notePQRosterFrom sets pqRosterFrom for id, once.
func notePQRosterFrom(id string, applied int) {
	if id == "" {
		return
	}
	pqIDMu.Lock()
	defer pqIDMu.Unlock()
	loadPQIDsLocked()
	if _, ok := pqRosterAt[id]; !ok {
		pqRosterAt[id] = applied
		savePQIDsLocked()
	}
}

// classicalAllowed says whether an X25519-only channel-key box (from before
// pqcrypt.go) may still be opened for generation gen of board on domain.
//
// No app has sealed one since quantum-safe boxes (pq1) arrived, so a new
// one can only be forged — by someone who can break X25519, which a
// quantum computer could, handing this app a channel key of their choosing
// (to read what it sends, or to slip in messages). So they open only for
// old history: generations up to the newest this channel had when this app
// first checked it with this in place (latest then, kept for good). Forging
// one then needed breaking X25519 already, which nobody could; anything
// newer must come in a pq1 box.
func classicalAllowed(domain, board string, latest, gen int) bool {
	k := hostPortOf(domain) + "|" + board
	pqIDMu.Lock()
	defer pqIDMu.Unlock()
	loadPQIDsLocked()
	upTo, ok := pqClassic[k]
	if !ok {
		upTo = latest
		pqClassic[k] = upTo
		savePQIDsLocked()
	}
	return gen <= upTo
}

// lanePQKey is a plugin's ML-KEM key for a quantum-safe lane (lane.go),
// from the plugin list: signed with its X25519 key by the plugin's identity
// key, as members' are. nil without one (a plugin on an older SDK), unless
// this app has seen one from it before: then a list without it is someone
// trying to get lanes down to X25519 alone, and it's refused.
func lanePQKey(pluginHex string, enc []byte, pqKeyHex, pqSigHex *string) (*mlkem.EncapsulationKey768, error) {
	pluginHex = strings.ToLower(pluginHex)
	pqIDMu.Lock()
	loadPQIDsLocked()
	seen := pqLanes[pluginHex]
	pqIDMu.Unlock()
	if pqKeyHex == nil || pqSigHex == nil {
		if seen {
			return nil, errors.New("its quantum-safe key is missing (it had one before) — not opening a lane")
		}
		return nil, nil
	}
	id, err1 := hex.DecodeString(pluginHex)
	ek, err2 := hex.DecodeString(*pqKeyHex)
	sig, err3 := hex.DecodeString(*pqSigHex)
	if err1 != nil || err2 != nil || err3 != nil || len(id) != ed25519.PublicKeySize ||
		len(ek) != mlkem.EncapsulationKeySize768 || !ed25519.Verify(id, encBundleMessage(enc, ek), sig) {
		return nil, errors.New("its quantum-safe key isn't signed by it — not opening a lane")
	}
	k, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		return nil, errors.New("its quantum-safe key doesn't read")
	}
	if !seen {
		pqIDMu.Lock()
		pqLanes[pluginHex] = true
		savePQIDsLocked()
		pqIDMu.Unlock()
	}
	return k, nil
}
