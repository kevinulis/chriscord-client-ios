package chriscord

// crypto.go — the message-encryption primitives, copied byte-for-byte in
// behaviour from chriscord-client-go (pqcrypt.go, textcrypt.go, msgsig.go).
// Anything that changes the wire format there has to change here too —
// crypto_test.go pins the formats so a drift shows up as a failing test.
//
// TODO(shared-core): once the desktop client's crypto moves into its own Go
// package, delete this file and import that instead.

import (
	"bytes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	xhkdf "golang.org/x/crypto/hkdf"
)

const (
	textPrefix  = "e2ee:1:" // content = textPrefix + generation + ":" + base64(nonce|ciphertext)
	pqSuite     = "x25519+mlkem768+hkdf-sha256+chacha20poly1305"
	pqBoxPrefix = "pq1:"

	msgSigContext = "chriscord-e2ee-v1/msg-sig\x00"

	textLockedMsg = "\U0001F512 Encrypted message — waiting for someone in this channel to share its key with you"
	textBrokenMsg = "\U0001F512 This message couldn’t be decrypted"
)

// identity is the unlocked account's keys, all derived from one Ed25519 seed.
type identity struct {
	idHex   string
	idPub   ed25519.PublicKey
	idPriv  ed25519.PrivateKey
	encPriv [32]byte
	encPub  [32]byte
	pqDK    *mlkem.DecapsulationKey768
}

func newIdentity(priv ed25519.PrivateKey) (*identity, error) {
	id := &identity{idPriv: priv, idPub: priv.Public().(ed25519.PublicKey)}
	id.idHex = hex.EncodeToString(id.idPub)
	id.encPriv, id.encPub = encKeyFromSeed(priv.Seed())
	dk, err := pqKeyFromSeed(priv.Seed())
	if err != nil {
		return nil, err
	}
	id.pqDK = dk
	return id, nil
}

// ── Key derivation (textcrypt.go / pqcrypt.go) ────────────────────────────

func encKeyFromSeed(seed []byte) (priv, pub [32]byte) {
	io.ReadFull(xhkdf.New(sha256.New, seed, nil, []byte("chriscord-e2ee-v1/x25519")), priv[:])
	p, _ := curve25519.X25519(priv[:], curve25519.Basepoint)
	copy(pub[:], p)
	return
}

func pqKeyFromSeed(seed []byte) (*mlkem.DecapsulationKey768, error) {
	s, err := hkdf.Key(sha256.New, seed, nil, "chriscord-e2ee-v2/mlkem768", mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(s)
	return mlkem.NewDecapsulationKey768(s)
}

func encKeyMessage(encPub []byte) []byte {
	return append([]byte("chriscord-e2ee-v1/enc-key\x00"), encPub...)
}

func encBundleMessage(x25519Pub, mlkemEK []byte) []byte {
	var b bytes.Buffer
	b.WriteString("chriscord-e2ee-v2/enc-bundle\x00" + pqSuite + "\x00")
	b.Write(x25519Pub)
	b.Write(mlkemEK)
	return b.Bytes()
}

// ── Channel-key boxes ─────────────────────────────────────────────────────

// member is someone the server lists for a board, with their published keys.
type member struct {
	Username  string  `json:"username"`
	PublicKey string  `json:"public_key"`
	EncKey    *string `json:"enc_key"`
	Sig       *string `json:"sig"`
	PQKey     *string `json:"pq_key,omitempty"`
	PQSig     *string `json:"pq_sig,omitempty"`
	// Their ML-DSA-65 key and its two signatures (pqsign.go); nil from
	// older apps.
	PQID     *string `json:"pq_id,omitempty"`
	PQIDBind *string `json:"pq_id_bind,omitempty"`
	PQIDSig  *string `json:"pq_id_sig,omitempty"`
}

// memberEncKey checks a member's X25519 key against their identity key.
func memberEncKey(m member) ([32]byte, bool) {
	var enc [32]byte
	if m.EncKey == nil || m.Sig == nil {
		return enc, false
	}
	id, err1 := hex.DecodeString(m.PublicKey)
	e, err2 := hex.DecodeString(*m.EncKey)
	sig, err3 := hex.DecodeString(*m.Sig)
	if err1 != nil || err2 != nil || err3 != nil || len(id) != ed25519.PublicKeySize || len(e) != 32 ||
		!ed25519.Verify(id, encKeyMessage(e), sig) {
		return enc, false
	}
	copy(enc[:], e)
	return enc, true
}

// memberPQKey: a member's X25519 key and their ML-KEM-768 key, both checked
// against their identity key. ok is false if they haven't published a
// quantum-safe key (an app from before it): they get channel keys once they
// have (never an X25519-only box, as on the desktop).
func memberPQKey(m member) ([32]byte, *mlkem.EncapsulationKey768, bool) {
	enc, ok := memberEncKey(m)
	if !ok || m.PQKey == nil || m.PQSig == nil {
		return enc, nil, false
	}
	id, err1 := hex.DecodeString(m.PublicKey)
	ek, err2 := hex.DecodeString(*m.PQKey)
	sig, err3 := hex.DecodeString(*m.PQSig)
	if err1 != nil || err2 != nil || err3 != nil || len(id) != ed25519.PublicKeySize ||
		len(ek) != mlkem.EncapsulationKeySize768 || !ed25519.Verify(id, encBundleMessage(enc[:], ek), sig) {
		return enc, nil, false
	}
	// The quantum-safe signature over the same keys (pqsign.go): required
	// once this account's ML-DSA key is pinned.
	if !pqCheckMember(strings.ToLower(m.PublicKey), m.PQID, m.PQIDBind, m.PQIDSig, enc[:], ek) {
		return enc, nil, false
	}
	k, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		return enc, nil, false
	}
	return enc, k, true
}

func boxContext(version, board string, gen int, senderID, recipientID string, senderEnc, recipientEnc [32]byte) []byte {
	var info bytes.Buffer
	fmt.Fprintf(&info, "chriscord-e2ee-%s/channel-key\x00%s\x00%d\x00%s\x00%s\x00", version, board, gen,
		strings.ToLower(senderID), strings.ToLower(recipientID))
	info.Write(senderEnc[:])
	info.Write(recipientEnc[:])
	return info.Bytes()
}

func pqDerive(dh, kemSS, recipientEK, kemCT, context []byte) (cipher.AEAD, error) {
	if len(dh) != 32 || len(kemSS) != mlkem.SharedKeySize {
		return nil, errors.New("pq: bad shared secret")
	}
	ikm := make([]byte, 0, len(dh)+len(kemSS))
	ikm = append(append(ikm, dh...), kemSS...)
	defer clear(ikm)
	ekH, ctH := sha256.Sum256(recipientEK), sha256.Sum256(kemCT)
	var info bytes.Buffer
	info.WriteString("chriscord-e2ee-v2/hybrid\x00" + pqSuite + "\x00")
	info.Write(ekH[:])
	info.Write(ctH[:])
	info.Write(context)
	k, err := hkdf.Key(sha256.New, ikm, nil, info.String(), chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return chacha20poly1305.New(k)
}

func pqSeal(dh []byte, ek *mlkem.EncapsulationKey768, context, plain []byte) ([]byte, error) {
	if ek == nil {
		return nil, errors.New("pq: no ML-KEM key")
	}
	ss, ct := ek.Encapsulate()
	defer clear(ss)
	aead, err := pqDerive(dh, ss, ek.Bytes(), ct, context)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(ct)+aead.NonceSize()+len(plain)+aead.Overhead())
	out = append(out, ct...)
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plain, nil), nil
}

func pqOpen(dh []byte, dk *mlkem.DecapsulationKey768, context, box []byte) ([]byte, error) {
	if dk == nil {
		return nil, errors.New("pq: no ML-KEM key")
	}
	n := chacha20poly1305.NonceSize
	if len(box) < mlkem.CiphertextSize768+n+chacha20poly1305.Overhead {
		return nil, errors.New("pq: short box")
	}
	ct := box[:mlkem.CiphertextSize768]
	ss, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	defer clear(ss)
	aead, err := pqDerive(dh, ss, dk.EncapsulationKey().Bytes(), ct, context)
	if err != nil {
		return nil, err
	}
	rest := box[mlkem.CiphertextSize768:]
	return aead.Open(nil, rest[:n], rest[n:], nil)
}

// sealBox seals a channel key for one recipient (used by tests, and later
// by key sharing from mobile).
func sealBox(id *identity, recipientID string, recipientEnc [32]byte, recipientEK *mlkem.EncapsulationKey768, board string, gen int, key []byte) (string, error) {
	dh, err := curve25519.X25519(id.encPriv[:], recipientEnc[:])
	if err != nil {
		return "", err
	}
	defer clear(dh)
	blob, err := pqSeal(dh, recipientEK, boxContext("v2", board, gen, id.idHex, recipientID, id.encPub, recipientEnc), key)
	if err != nil {
		return "", err
	}
	return pqBoxPrefix + base64.StdEncoding.EncodeToString(blob), nil
}

// openBox opens a channel key sealed for this account. classical is true for
// an older X25519-only box.
func openBox(id *identity, senderID string, senderEnc [32]byte, board string, gen int, box string) (key []byte, classical bool, err error) {
	if b64, ok := strings.CutPrefix(box, pqBoxPrefix); ok {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, false, err
		}
		dh, err := curve25519.X25519(id.encPriv[:], senderEnc[:])
		if err != nil {
			return nil, false, err
		}
		defer clear(dh)
		key, err = pqOpen(dh, id.pqDK, boxContext("v2", board, gen, senderID, id.idHex, senderEnc, id.encPub), raw)
		if err == nil && len(key) != chacha20poly1305.KeySize {
			err = errors.New("wrong key size")
		}
		return key, false, err
	}
	raw, err := base64.StdEncoding.DecodeString(box)
	if err != nil {
		return nil, true, err
	}
	shared, err := curve25519.X25519(id.encPriv[:], senderEnc[:])
	if err != nil {
		return nil, true, err
	}
	k := make([]byte, chacha20poly1305.KeySize)
	info := boxContext("v1", board, gen, senderID, id.idHex, senderEnc, id.encPub)
	if _, err := io.ReadFull(xhkdf.New(sha256.New, shared, nil, info), k); err != nil {
		return nil, true, err
	}
	c, err := chacha20poly1305.New(k)
	if err != nil {
		return nil, true, err
	}
	if len(raw) < c.NonceSize() {
		return nil, true, errors.New("short box")
	}
	key, err = c.Open(nil, raw[:c.NonceSize()], raw[c.NonceSize():], nil)
	if err == nil && len(key) != chacha20poly1305.KeySize {
		err = errors.New("wrong key size")
	}
	return key, true, err
}

// ── Messages ──────────────────────────────────────────────────────────────

type fileMeta struct {
	URL     string `json:"u"`
	Name    string `json:"n"`
	Mime    string `json:"m"`
	Size    int64  `json:"z"`
	Key     string `json:"k"`
	Spoiler bool   `json:"s,omitempty"`
	Missing bool   `json:"x,omitempty"`
	// The picture or video's width and height as shown (mediashape.go),
	// so other apps keep its space before downloading it. omitempty: apps
	// from before just don't see them.
	W int `json:"w,omitempty"`
	H int `json:"h,omitempty"`
}

type textImport struct {
	S  string `json:"s"`
	ID string `json:"id"`
	N  string `json:"n"`
}

type textLinkPreview struct {
	U string `json:"u"`
	T string `json:"t,omitempty"`
	D string `json:"d,omitempty"`
	S string `json:"s,omitempty"`
	K string `json:"k,omitempty"`
	V string `json:"v,omitempty"`
	I string `json:"i,omitempty"`
}

// textPlain is what's inside an encrypted message. Field order and tags
// must match the desktop client exactly.
type textPlain struct {
	U  string           `json:"u"`
	T  string           `json:"t"`
	A  []fileMeta       `json:"a,omitempty"`
	I  *textImport      `json:"i,omitempty"`
	RH string           `json:"rh,omitempty"`
	L  *textLinkPreview `json:"l,omitempty"`
	K  string           `json:"k,omitempty"`
	S  string           `json:"s,omitempty"`
}

func textAAD(board string, gen int) []byte {
	return []byte(fmt.Sprintf("chriscord-e2ee-v1/msg\x00%s\x00%d", board, gen))
}

func sealPlain(key []byte, board string, gen int, p textPlain) (string, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	pt, _ := json.Marshal(p)
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(pt)+aead.Overhead())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nonce, nonce, pt, textAAD(board, gen))
	return textPrefix + strconv.Itoa(gen) + ":" + base64.StdEncoding.EncodeToString(ct), nil
}

func parseText(content string) (gen int, blob []byte, ok bool) {
	rest, found := strings.CutPrefix(content, textPrefix)
	if !found {
		return 0, nil, false
	}
	g, b64, found := strings.Cut(rest, ":")
	if !found {
		return 0, nil, false
	}
	gen, err := strconv.Atoi(g)
	if err != nil || gen < 1 {
		return 0, nil, false
	}
	blob, err = base64.StdEncoding.DecodeString(b64)
	return gen, blob, err == nil
}

func openText(key []byte, board string, gen int, blob []byte) (textPlain, error) {
	var p textPlain
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return p, err
	}
	if len(blob) < aead.NonceSize() {
		return p, errors.New("short message")
	}
	pt, err := aead.Open(nil, blob[:aead.NonceSize()], blob[aead.NonceSize():], textAAD(board, gen))
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(pt, &p)
}

// ── Message signatures (msgsig.go) ────────────────────────────────────────

type msgSigFile struct {
	URL, Name, Mime string
	Size            int64
	Key             string
	Spoiler, Gone   bool
}

func msgSigMessage(board string, gen int, user, text string, files []msgSigFile, preview []string) []byte {
	var b strings.Builder
	b.WriteString(msgSigContext)
	for _, s := range []string{board, strconv.Itoa(gen), user, text, strconv.Itoa(len(files))} {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
	}
	for _, f := range files {
		for _, s := range []string{f.URL, f.Name, f.Mime, strconv.FormatInt(f.Size, 10), f.Key, strconv.FormatBool(f.Spoiler), strconv.FormatBool(f.Gone)} {
			b.WriteString(strconv.Itoa(len(s)))
			b.WriteByte(':')
			b.WriteString(s)
		}
	}
	b.WriteString(strconv.Itoa(len(preview)))
	for _, s := range preview {
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
	}
	return []byte(b.String())
}

func msgSigCheck(keyHex, sigHex string, msg []byte) bool {
	k, err1 := hex.DecodeString(keyHex)
	s, err2 := hex.DecodeString(sigHex)
	return err1 == nil && err2 == nil && len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, s)
}

func msgSigFiles(fs []fileMeta) []msgSigFile {
	out := make([]msgSigFile, len(fs))
	for i, f := range fs {
		out[i] = msgSigFile{URL: f.URL, Name: f.Name, Mime: f.Mime, Size: f.Size, Key: f.Key, Spoiler: f.Spoiler, Gone: f.Missing}
	}
	return out
}

func msgSigPreviewOf(l *textLinkPreview) []string {
	if l == nil {
		return nil
	}
	return []string{l.U, l.T, l.D, l.S, l.K, l.V, l.I}
}

func signPlain(p *textPlain, board string, gen int, id *identity) {
	p.K = id.idHex
	p.S = hex.EncodeToString(ed25519.Sign(id.idPriv, msgSigMessage(board, gen, p.U, p.T, msgSigFiles(p.A), msgSigPreviewOf(p.L))))
}
