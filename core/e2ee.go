package chriscord

// e2ee.go — reading and sending end-to-end encrypted messages.
//
// What this does, same as the desktop client:
//   - publishes this account's encryption keys (derived from the identity
//     seed, so they're the same keys the desktop already published),
//   - fetches each channel's sealed keys and opens the ones sealed for us,
//   - decrypts messages and checks the writer's signature,
//   - encrypts and signs outgoing messages with the channel's newest key,
//   - starts a channel's next key when it needs one (none yet, someone lost
//     access, or the newest never reached us), sealed only for who the
//     signed member list lets read the channel (roster_client.go),
//   - shares the keys it holds with members who need them (runPending).
// Without a signed member list that checks out, nobody gets keys from the
// phone (or the desktop): it says why instead of sending.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const noKeyNotice = "couldn't encrypt the message: "

type boardKeys struct {
	keys      map[int][]byte
	classical map[int]bool
	latest    int
	rotate    bool
	members   []member
}

type e2eState struct {
	c *Client

	mu        sync.Mutex
	scope     string
	published string
	boards    map[string]*boardKeys
	triedAt   map[string]time.Time
	locked    map[string]bool
	msgUser   map[string]string     // message id → author (for checking edits)
	msgBoard  map[string]string     // message id → board (for editing)
	msgFiles  map[string][]fileMeta // message id → its encrypted files (kept on edit)
	changeT   *time.Timer
	boardLock map[string]*sync.Mutex // one new key at a time per channel
}

func newE2E(c *Client) *e2eState {
	e := &e2eState{c: c}
	e.reset("")
	return e
}

func (e *e2eState) reset(scope string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.scope == scope && scope != "" {
		return // same server and account: keep the keys already opened
	}
	e.scope = scope
	e.boards = map[string]*boardKeys{}
	e.triedAt = map[string]time.Time{}
	e.locked = map[string]bool{}
	e.msgUser = map[string]string{}
	e.msgBoard = map[string]string{}
	e.msgFiles = map[string][]fileMeta{}
	if e.boardLock == nil {
		e.boardLock = map[string]*sync.Mutex{}
	}
}

func (e *e2eState) messageInfo(id string) (board string, files []fileMeta) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.msgBoard[id], e.msgFiles[id]
}

func (e *e2eState) identity() *identity {
	e.c.mu.Lock()
	defer e.c.mu.Unlock()
	return e.c.id
}

// ensurePublished puts this account's encryption keys on the server. The
// server ignores keys it already has, so this is harmless on a server the
// desktop already joined — and needed on one first joined from the phone,
// or nobody could share channel keys with us.
func (e *e2eState) ensurePublished() {
	id := e.identity()
	if id == nil {
		return
	}
	e.mu.Lock()
	if e.published == e.scope {
		e.mu.Unlock()
		return
	}
	scope := e.scope
	e.mu.Unlock()
	ek := id.pqDK.EncapsulationKey().Bytes()
	body := map[string]string{
		"enc_key": hex.EncodeToString(id.encPub[:]),
		"sig":     hex.EncodeToString(ed25519.Sign(id.idPriv, encKeyMessage(id.encPub[:]))),
		"pq_key":  hex.EncodeToString(ek),
		"pq_sig":  hex.EncodeToString(ed25519.Sign(id.idPriv, encBundleMessage(id.encPub[:], ek))),
	}
	// And the ML-DSA key vouching for them (pqsign.go).
	if f, err := pqIdentityFields(id.idPriv, id.encPub[:], ek); err == nil {
		for k, v := range f {
			body[k] = v
		}
	}
	err := e.c.call("PUT", "/api/e2ee/enc-key", body, nil)
	if err != nil {
		log.Printf("publishing encryption key: %v", err)
		return
	}
	e.mu.Lock()
	e.published = scope
	e.mu.Unlock()
}

type keysResp struct {
	Latest int  `json:"latest"`
	Rotate bool `json:"rotate"`
	Boxes  []struct {
		Generation int    `json:"generation"`
		Box        string `json:"box"`
		PQ         string `json:"pq"` // the sealer's ML-DSA signature (pqsign.go)
		Sender     member `json:"sender"`
	} `json:"boxes"`
	Members []member `json:"members"`
}

func (e *e2eState) fetch(boardID string) (*boardKeys, error) {
	id := e.identity()
	if id == nil {
		return nil, errors.New("not signed in")
	}
	var r keysResp
	if err := e.c.call("GET", "/api/boards/"+url.PathEscape(boardID)+"/keys", nil, &r); err != nil {
		return nil, err
	}
	bk := &boardKeys{keys: map[int][]byte{}, classical: map[int]bool{}, latest: r.Latest, rotate: r.Rotate, members: r.Members}
	domain := e.c.Domain()
	for _, b := range r.Boxes {
		senderEnc, ok := memberEncKey(b.Sender)
		if !ok {
			continue
		}
		if b.Sender.Username != "" {
			e.pin(domain, b.Sender.Username, b.Sender.PublicKey)
		}
		// The sealer's ML-DSA signature (pqsign.go): a bad one means someone
		// else made this box; none (an older app, an older box) leaves it
		// readable but not to send with (classical).
		sender := strings.ToLower(b.Sender.PublicKey)
		memberPQKey(b.Sender) // pins their ML-DSA key, if they've published one
		pqOK := false
		if b.PQ != "" {
			if pk, pinned := pqIdentityOf(sender); pinned {
				if pqOK = pqVerify64(pk, boxSigMessage(boardID, b.Generation, sender, id.idHex, b.Box), b.PQ); !pqOK {
					log.Printf("key for %s gen %d has a bad quantum-safe signature — ignored", boardID, b.Generation)
					continue
				}
			}
		}
		// An X25519-only box: only for old history (pqsign.go).
		if !strings.HasPrefix(b.Box, pqBoxPrefix) && !classicalAllowed(domain, boardID, r.Latest, b.Generation) {
			log.Printf("e2ee: an X25519-only key for %s (generation %d) is newer than any app makes them — refused", boardID, b.Generation)
			continue
		}
		key, classical, err := openBox(id, b.Sender.PublicKey, senderEnc, boardID, b.Generation, b.Box)
		if err != nil {
			log.Printf("key for %s gen %d didn't open: %v", boardID, b.Generation, err)
			continue
		}
		bk.keys[b.Generation] = key
		if classical || (!pqOK && sender != id.idHex && serverPQSigs.Load()) {
			bk.classical[b.Generation] = true
		}
	}
	e.mu.Lock()
	if old := e.boards[boardID]; old != nil {
		for g, k := range old.keys {
			if bk.keys[g] == nil {
				bk.keys[g] = k
				bk.classical[g] = old.classical[g]
			}
		}
	}
	e.boards[boardID] = bk
	e.mu.Unlock()
	return bk, nil
}

func (e *e2eState) key(boardID string, gen int) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	if bk := e.boards[boardID]; bk != nil {
		return bk.keys[gen]
	}
	return nil
}

func (e *e2eState) memberKey(boardID, user string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if bk := e.boards[boardID]; bk != nil {
		for _, m := range bk.members {
			if m.Username == user {
				return strings.ToLower(m.PublicKey)
			}
		}
	}
	return ""
}

// ── Opening ───────────────────────────────────────────────────────────────

// openContent decrypts one message's content. state: "" plain, "ok",
// "locked" (no key yet), "error", "forged".
func (e *e2eState) openContent(boardID, author, importedFrom, content string) (string, string, *textPlain) {
	gen, blob, ok := parseText(content)
	if !ok {
		return content, "", nil
	}
	key := e.key(boardID, gen)
	if key == nil {
		e.mu.Lock()
		newer := e.boards[boardID] == nil || gen > e.boards[boardID].latest
		try := newer || time.Since(e.triedAt[boardID]) > 5*time.Second
		if try {
			e.triedAt[boardID] = time.Now()
		}
		e.mu.Unlock()
		if try {
			if _, err := e.fetch(boardID); err != nil {
				log.Printf("fetching keys for %s: %v", boardID, err)
			}
			key = e.key(boardID, gen)
		}
	}
	if key == nil {
		e.mu.Lock()
		e.locked[boardID] = true
		e.mu.Unlock()
		return textLockedMsg, "locked", nil
	}
	p, err := openText(key, boardID, gen, blob)
	if err != nil {
		return textBrokenMsg, "error", nil
	}
	if p.I != nil {
		if !strings.EqualFold(importedFrom, p.I.S+":"+p.I.ID) {
			return fmt.Sprintf("⚠ Imported as %s's, but not shown as theirs: %s", p.I.N, p.T), "forged", &p
		}
		return p.T, "ok", &p
	}
	if author != "" && p.U != author {
		return fmt.Sprintf("⚠ Written by %s, not %s: %s", p.U, author, p.T), "forged", &p
	}
	if p.S != "" && p.K != "" {
		if !msgSigCheck(p.K, p.S, msgSigMessage(boardID, gen, p.U, p.T, msgSigFiles(p.A), msgSigPreviewOf(p.L))) {
			return fmt.Sprintf("⚠ Claims to be from %s, but its signature doesn't check out: %s", p.U, p.T), "forged", &p
		}
		if known := e.memberKey(boardID, p.U); known != "" && known != strings.ToLower(p.K) {
			return fmt.Sprintf("⚠ Claims to be from %s, but it was signed by someone else's key: %s", p.U, p.T), "forged", &p
		}
	}
	return p.T, "ok", &p
}

// wireMessage is a message as the server sends it.
type wireMessage struct {
	ID           string          `json:"id"`
	BoardID      string          `json:"board_id"`
	Username     string          `json:"username"`
	Content      string          `json:"content"`
	Attachments  []wireAttach    `json:"attachments"`
	Edited       bool            `json:"edited"`
	CreatedAt    string          `json:"created_at"`
	Pinned       bool            `json:"pinned"`
	Reactions    json.RawMessage `json:"reactions"`
	ReplyTo      string          `json:"reply_to,omitempty"`
	Reply        *wireReply      `json:"reply,omitempty"`
	Kind         string          `json:"kind,omitempty"`
	ImportedFrom string          `json:"imported_from,omitempty"`
}

type wireAttach struct {
	URL  string `json:"url"`
	Name string `json:"name"`
	Mime string `json:"mime"`
}

type wireReply struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	Content      string `json:"content"`
	Attachments  int    `json:"attachments"`
	Deleted      bool   `json:"deleted"`
	ImportedFrom string `json:"imported_from,omitempty"`
}

// message is what Swift gets: decrypted, with attachments described.
type message struct {
	ID          string          `json:"id"`
	BoardID     string          `json:"board_id"`
	Username    string          `json:"username"`
	DisplayName string          `json:"display_name"` // imported author's original name, else username
	Content     string          `json:"content"`
	E2EE        string          `json:"e2ee"`
	CreatedAt   string          `json:"created_at"`
	Edited      bool            `json:"edited"`
	Pinned      bool            `json:"pinned"`
	Kind        string          `json:"kind"`
	Attachments []attachment    `json:"attachments"`
	Reactions   json.RawMessage `json:"reactions,omitempty"`
	Reply       *replyPreview   `json:"reply,omitempty"`
	LinkTitle   string          `json:"link_title,omitempty"`
}

type attachment struct {
	ID        string `json:"id"` // for SaveFile; "" if it can't be opened
	Name      string `json:"name"`
	Mime      string `json:"mime"`
	Size      int64  `json:"size"`
	Encrypted bool   `json:"encrypted"`
	Missing   bool   `json:"missing"`
	Width     int    `json:"width,omitempty"` // as shown, if the sender said
	Height    int    `json:"height,omitempty"`
}

type replyPreview struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Content  string `json:"content"`
	Deleted  bool   `json:"deleted"`
}

func (e *e2eState) open(w wireMessage) message {
	text, state, p := e.openContent(w.BoardID, w.Username, w.ImportedFrom, w.Content)
	if w.ID != "" {
		e.mu.Lock()
		e.msgUser[w.ID] = w.Username
		e.msgBoard[w.ID] = w.BoardID
		if p != nil {
			e.msgFiles[w.ID] = p.A
		}
		e.mu.Unlock()
	}
	m := message{
		ID: w.ID, BoardID: w.BoardID, Username: w.Username, DisplayName: w.Username,
		Content: text, E2EE: state, CreatedAt: w.CreatedAt, Edited: w.Edited, Pinned: w.Pinned,
		Kind: w.Kind, Reactions: w.Reactions, Attachments: []attachment{},
	}
	if p != nil && p.I != nil && p.I.N != "" {
		m.DisplayName = p.I.N
	}
	if p != nil && p.L != nil {
		m.LinkTitle = p.L.T
	}
	if p != nil && len(p.A) > 0 {
		for _, f := range p.A {
			m.Attachments = append(m.Attachments, attachment{ID: e.c.registerFile(f), Name: f.Name, Mime: f.Mime, Size: f.Size, Encrypted: true, Missing: f.Missing, Width: f.W, Height: f.H})
		}
	} else {
		for _, a := range w.Attachments {
			if strings.HasPrefix(a.Name, "attachment.e2ee") || a.Name == "encrypted" {
				continue // an encrypted blob whose details are in a message we couldn't open
			}
			m.Attachments = append(m.Attachments, attachment{ID: e.c.registerPlainFile(a.URL), Name: a.Name, Mime: a.Mime})
		}
	}
	if w.Reply != nil {
		rc, _, _ := e.openContent(w.BoardID, w.Reply.Username, w.Reply.ImportedFrom, w.Reply.Content)
		if r := []rune(rc); len(r) > 200 {
			rc = string(r[:200])
		}
		m.Reply = &replyPreview{ID: w.Reply.ID, Username: w.Reply.Username, Content: rc, Deleted: w.Reply.Deleted}
	}
	return m
}

func (e *e2eState) openAll(ws []wireMessage) []message {
	out := make([]message, 0, len(ws))
	for _, w := range ws {
		out = append(out, e.open(w))
	}
	return out
}

func (e *e2eState) openEdit(id, boardID, content string) (string, string) {
	e.mu.Lock()
	author := e.msgUser[id]
	e.mu.Unlock()
	text, state, _ := e.openContent(boardID, author, "", content)
	return text, state
}

// changed: keys moved on the server. Shortly after, retry channels that had
// locked messages; if the one on screen opens now, ask for its history again.
func (e *e2eState) changed() {
	e.mu.Lock()
	if e.changeT != nil {
		e.changeT.Stop()
	}
	e.changeT = time.AfterFunc(1500*time.Millisecond, func() {
		e.runPending()
		e.retryLocked()
	})
	e.mu.Unlock()
}

func (e *e2eState) retryLocked() {
	e.mu.Lock()
	var boards []string
	for b := range e.locked {
		boards = append(boards, b)
	}
	e.mu.Unlock()
	cur := e.c.currentBoard()
	for _, b := range boards {
		before := 0
		e.mu.Lock()
		if bk := e.boards[b]; bk != nil {
			before = len(bk.keys)
		}
		e.mu.Unlock()
		bk, err := e.fetch(b)
		if err != nil || len(bk.keys) == before {
			continue
		}
		e.mu.Lock()
		delete(e.locked, b)
		e.mu.Unlock()
		if b == presenceKeyID {
			e.c.presenceKeysArrived() // statuses that couldn't be opened yet
			continue
		}
		e.c.emit("keys", map[string]string{"board_id": b})
		if b == cur {
			e.c.resubscribe()
		}
	}
}

// ── Sending ───────────────────────────────────────────────────────────────

func (e *e2eState) seal(boardID, text string) (string, error) {
	return e.sealFiles(boardID, text, nil)
}

func (e *e2eState) lockFor(board string) *sync.Mutex {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.boardLock[board]
	if l == nil {
		l = &sync.Mutex{}
		e.boardLock[board] = l
	}
	return l
}

func (e *e2eState) sealFiles(boardID, text string, files []fileMeta) (string, error) {
	id := e.identity()
	if id == nil {
		return "", errors.New("not signed in")
	}
	e.ensurePublished()
	if why := e.c.roster.whyNoKeys(); why != "" {
		return "", errors.New(noKeyNotice + why)
	}
	if !e.c.roster.allows(id.idHex, boardID) {
		return "", errors.New(noKeyNotice + "the server's signed member list doesn't (yet) say who may read this channel — " +
			"an approver has to approve it (Server info → Member list, on the desktop)")
	}
	l := e.lockFor(boardID)
	l.Lock()
	defer l.Unlock()
	for attempt := 0; ; attempt++ {
		bk, err := e.fetch(boardID) // fresh: whether someone just lost access matters
		if err != nil {
			return "", fmt.Errorf("%s%w", noKeyNotice, err)
		}
		if bk.latest == 0 || bk.rotate || e.key(boardID, bk.latest) == nil || bk.classical[bk.latest] || e.c.roster.needsNewKey(boardID) {
			// No key yet, someone lost access, the newest key hasn't been
			// shared with this account, or it only reached it in an
			// X25519-only box: start a new generation (as the desktop).
			err := e.newGeneration(boardID, bk)
			if isConflict(err) && attempt < 2 {
				continue // someone else just made it: use theirs
			}
			if err != nil {
				return "", fmt.Errorf("%s%w", noKeyNotice, err)
			}
		}
		e.mu.Lock()
		gen := e.boards[boardID].latest
		key := e.boards[boardID].keys[gen]
		e.mu.Unlock()
		p := textPlain{U: e.c.Username(), T: text, A: files, RH: e.c.roster.head()}
		signPlain(&p, boardID, gen, id)
		return sealPlain(key, boardID, gen, p)
	}
}

func isConflict(err error) bool {
	var h *httpError
	return errors.As(err, &h) && h.code == 409
}

// newGeneration makes the channel's next key and seals it for everyone the
// signed member list lets read the channel (this account included) — the
// desktop's newGeneration.
func (e *e2eState) newGeneration(boardID string, bk *boardKeys) error {
	id := e.identity()
	if id == nil {
		return errors.New("not signed in")
	}
	gen := bk.latest + 1
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return err
	}
	boxes := []map[string]string{}
	haveSelf := false
	for _, m := range bk.members {
		if !e.c.roster.allows(m.PublicKey, boardID) {
			continue // the signed member list doesn't let them read it
		}
		enc, ek, ok := memberPQKey(m)
		if !ok {
			continue // no quantum-safe key from them yet: runPending, once they have
		}
		box, err := sealBox(id, m.PublicKey, enc, ek, boardID, gen, key)
		if err != nil {
			continue
		}
		haveSelf = haveSelf || strings.EqualFold(m.PublicKey, id.idHex)
		rcpt := strings.ToLower(m.PublicKey)
		boxes = append(boxes, map[string]string{"recipient": rcpt, "box": box,
			"pq": pqSign64(id.idPriv, boxSigMessage(boardID, gen, id.idHex, rcpt, box))})
	}
	if !haveSelf {
		box, err := sealBox(id, id.idHex, id.encPub, id.pqDK.EncapsulationKey(), boardID, gen, key)
		if err != nil {
			return err
		}
		boxes = append(boxes, map[string]string{"recipient": id.idHex, "box": box,
			"pq": pqSign64(id.idPriv, boxSigMessage(boardID, gen, id.idHex, id.idHex, box))})
	}
	if err := e.c.call("POST", "/api/boards/"+url.PathEscape(boardID)+"/keys", map[string]interface{}{
		"generation": gen, "boxes": boxes,
	}, nil); err != nil {
		return err
	}
	e.mu.Lock()
	if cur := e.boards[boardID]; cur != nil {
		cur.keys[gen] = key
		delete(cur.classical, gen)
		cur.latest, cur.rotate = gen, false
	}
	e.mu.Unlock()
	e.c.roster.madeNewKey(boardID)
	log.Printf("e2ee: new key (generation %d) for %s, for %d member(s)", gen, boardID, len(boxes))
	return nil
}

type pendingResp struct {
	Pending []struct {
		BoardID    string `json:"board_id"`
		Generation int    `json:"generation"`
		Recipient  member `json:"recipient"`
	} `json:"pending"`
}

// runPending seals keys this phone holds for members who can see a channel
// but don't have them yet — newcomers, or people who've just updated — so
// they can read its history (the desktop's runPending).
func (e *e2eState) runPending() {
	id := e.identity()
	if id == nil || e.c.roster.whyNoKeys() != "" {
		return
	}
	var r pendingResp
	if err := e.c.call("GET", "/api/e2ee/pending", nil, &r); err != nil {
		return
	}
	fetched := map[string]bool{}
	var boxes []map[string]interface{}
	for _, p := range r.Pending {
		if !e.c.roster.allows(p.Recipient.PublicKey, p.BoardID) {
			continue
		}
		enc, ek, ok := memberPQKey(p.Recipient)
		if !ok {
			continue
		}
		key := e.key(p.BoardID, p.Generation)
		if key == nil && !fetched[p.BoardID] {
			fetched[p.BoardID] = true
			e.fetch(p.BoardID)
			key = e.key(p.BoardID, p.Generation)
		}
		if key == nil {
			continue
		}
		box, err := sealBox(id, p.Recipient.PublicKey, enc, ek, p.BoardID, p.Generation, key)
		if err != nil {
			continue
		}
		rcpt := strings.ToLower(p.Recipient.PublicKey)
		boxes = append(boxes, map[string]interface{}{
			"board_id": p.BoardID, "generation": p.Generation, "recipient": rcpt, "box": box,
			"pq": pqSign64(id.idPriv, boxSigMessage(p.BoardID, p.Generation, id.idHex, rcpt, box)),
		})
	}
	if len(boxes) == 0 {
		return
	}
	if err := e.c.call("POST", "/api/e2ee/boxes", map[string]interface{}{"boxes": boxes}, nil); err != nil {
		log.Printf("e2ee: sharing keys: %v", err)
		return
	}
	log.Printf("e2ee: shared %d channel key(s) with members who needed them", len(boxes))
}

// ── Identity pins (trust on first use, per server) ────────────────────────

var pinsMu sync.Mutex

func (e *e2eState) pin(domain, user, idHex string) {
	pinsMu.Lock()
	defer pinsMu.Unlock()
	path := filepath.Join(e.c.dataDir, "identity_pins.json")
	pins := map[string]map[string]string{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &pins)
	}
	if pins[domain] == nil {
		pins[domain] = map[string]string{}
	}
	idHex = strings.ToLower(idHex)
	old, seen := pins[domain][user]
	if seen && old == idHex {
		return
	}
	if seen {
		log.Printf("WARNING: %s's identity key on %s changed", user, domain)
		keyChanges.Store(domain+"\x00"+user, idHex) // shown on their profile card
		e.c.emit("identity_changed", map[string]string{"username": user})
	}
	pins[domain][user] = idHex
	if b, err := json.MarshalIndent(pins, "", "  "); err == nil {
		os.WriteFile(path, b, 0600)
	}
}
