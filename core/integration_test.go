//go:build integration

package chriscord

// Runs the core against a real chriscord-server:
//
//	CHRISCORD_TEST_SERVER=http://127.0.0.1:7070 CHRISCORD_TEST_KEY=<server key> \
//	  go test -tags integration -run Integration -v ./...
//
// The server needs at least one text channel. "alice" stands in for the
// desktop app (she makes the channel's key, which the phone can't yet).

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	pngenc "image/png"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type recorder struct{ ch chan [2]string }

func (r *recorder) OnEvent(kind, payload string) { r.ch <- [2]string{kind, payload} }

func (r *recorder) wait(t *testing.T, kind string, match func(string) bool) string {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev := <-r.ch:
			if ev[0] == kind && (match == nil || match(ev[1])) {
				return ev[1]
			}
		case <-deadline:
			t.Fatalf("no %q event", kind)
		}
	}
}

func newUser(t *testing.T, name string) (*Client, *recorder) {
	c := NewClient(t.TempDir())
	rec := &recorder{ch: make(chan [2]string, 256)}
	c.SetHandler(rec)
	if _, err := c.CreateAccount(name, "pw"); err != nil {
		t.Fatal(err)
	}
	return c, rec
}

// desktopNewGeneration does what the desktop's newGeneration does (minus the
// roster check): a fresh key, sealed for every member with published keys.
func desktopNewGeneration(t *testing.T, c *Client, boardID string) {
	bk, err := c.e2.fetch(boardID)
	if err != nil {
		t.Fatal(err)
	}
	gen := bk.latest + 1
	key := make([]byte, 32)
	rand.Read(key)
	var boxes []map[string]string
	for _, m := range bk.members {
		enc, ok := memberEncKey(m)
		if !ok || m.PQKey == nil {
			continue
		}
		ek := mustEK(t, *m.PQKey)
		box, err := sealBox(c.id, m.PublicKey, enc, ek, boardID, gen, key)
		if err != nil {
			t.Fatal(err)
		}
		rcpt := strings.ToLower(m.PublicKey)
		boxes = append(boxes, map[string]string{"recipient": rcpt, "box": box,
			"pq": pqSign64(c.id.idPriv, boxSigMessage(boardID, gen, c.id.idHex, rcpt, box))})
	}
	if err := c.call("POST", "/api/boards/"+boardID+"/keys", map[string]interface{}{"generation": gen, "boxes": boxes}, nil); err != nil {
		t.Fatal(err)
	}
}

// desktopSharePending is the desktop's runPending: seal keys we hold for
// members who are waiting on them.
func desktopSharePending(t *testing.T, c *Client) int {
	var r struct {
		Pending []struct {
			BoardID    string `json:"board_id"`
			Generation int    `json:"generation"`
			Recipient  member `json:"recipient"`
		} `json:"pending"`
	}
	if err := c.call("GET", "/api/e2ee/pending", nil, &r); err != nil {
		t.Fatal(err)
	}
	var boxes []map[string]interface{}
	for _, p := range r.Pending {
		enc, ok := memberEncKey(p.Recipient)
		if !ok || p.Recipient.PQKey == nil {
			continue
		}
		c.e2.fetch(p.BoardID)
		key := c.e2.key(p.BoardID, p.Generation)
		if key == nil {
			continue
		}
		box, _ := sealBox(c.id, p.Recipient.PublicKey, enc, mustEK(t, *p.Recipient.PQKey), p.BoardID, p.Generation, key)
		rcpt := strings.ToLower(p.Recipient.PublicKey)
		boxes = append(boxes, map[string]interface{}{"board_id": p.BoardID, "generation": p.Generation,
			"recipient": rcpt, "box": box,
			"pq": pqSign64(c.id.idPriv, boxSigMessage(p.BoardID, p.Generation, c.id.idHex, rcpt, box))})
	}
	if len(boxes) > 0 {
		if err := c.call("POST", "/api/e2ee/boxes", map[string]interface{}{"boxes": boxes}, nil); err != nil {
			t.Fatal(err)
		}
	}
	return len(boxes)
}

func TestIntegration(t *testing.T) {
	server, skey := os.Getenv("CHRISCORD_TEST_SERVER"), os.Getenv("CHRISCORD_TEST_KEY")
	if server == "" {
		t.Skip("CHRISCORD_TEST_SERVER not set")
	}
	suffix := time.Now().Format("150405")
	alice, aliceEv := newUser(t, "alice"+suffix)
	phone, phoneEv := newUser(t, "phone"+suffix)

	if err := alice.Connect(server, skey); err != nil {
		t.Fatalf("alice connect: %v", err)
	}
	if err := phone.Connect(strings.TrimPrefix(server, "http://"), skey); err != nil { // bare address: resolved
		t.Fatalf("phone connect: %v", err)
	}
	if !strings.Contains(phone.Servers(), skey) {
		t.Fatal("server not saved with its key")
	}

	roomsJSON, err := phone.Rooms()
	if err != nil {
		t.Fatal(err)
	}
	var rooms []room
	json.Unmarshal([]byte(roomsJSON), &rooms)
	boardID := ""
	for _, r := range rooms {
		if r.RoomType == "text" && len(r.Boards) > 0 {
			boardID = r.Boards[0].ID
		}
	}
	if boardID == "" {
		t.Fatal("no text channel on the test server")
	}
	t.Logf("rooms: %s", roomsJSON)

	// Members: the users event carries statuses and names; a channel's
	// own member list includes everyone in it.
	users := phoneEv.wait(t, "users", func(p string) bool { return strings.Contains(p, alice.Username()) })
	for _, want := range []string{`"statuses":`, `"owner":`, `"all":`} {
		if !strings.Contains(users, want) {
			t.Fatalf("users event lacks %s: %.300s", want, users)
		}
	}

	time.Sleep(500 * time.Millisecond) // both have published their keys
	phone.e2.ensurePublished()
	alice.e2.ensurePublished()

	// Sending needs the server's signed member list (as on the desktop):
	// alice owns the server and starts one with the two of them.
	ownerKey := os.Getenv("CHRISCORD_TEST_OWNER_KEY")
	if ownerKey == "" {
		t.Skip("CHRISCORD_TEST_OWNER_KEY not set (sending needs a signed member list)")
	}
	makeOwner(t, server, ownerKey, alice)
	startMemberList(t, alice, []*Client{alice, phone}, boardID)

	desktopNewGeneration(t, alice, boardID)
	if err := alice.Subscribe(boardID); err != nil {
		t.Fatal(err)
	}
	aliceEv.wait(t, "history", nil)
	if err := alice.Send(boardID, "hello from the desktop "+suffix, ""); err != nil {
		t.Fatal(err)
	}
	aliceEv.wait(t, "message", nil)

	// The phone opens the channel: history arrives decrypted and verified.
	if err := phone.Subscribe(boardID); err != nil {
		t.Fatal(err)
	}
	hist := phoneEv.wait(t, "history", nil)
	var h struct {
		Messages []message `json:"messages"`
	}
	json.Unmarshal([]byte(hist), &h)
	last := h.Messages[len(h.Messages)-1]
	if last.Content != "hello from the desktop "+suffix || last.E2EE != "ok" {
		t.Fatalf("history last message: %+v", last)
	}

	// The phone sends; the desktop side gets it decrypted, signature checked.
	if err := phone.Send(boardID, "hi back from iOS "+suffix, last.ID); err != nil {
		t.Fatal(err)
	}
	got := aliceEv.wait(t, "message", func(p string) bool { return strings.Contains(p, "iOS "+suffix) })
	var m message
	json.Unmarshal([]byte(got), &m)
	if m.E2EE != "ok" || m.Username != phone.Username() || m.Reply == nil || !strings.Contains(m.Reply.Content, "desktop") {
		t.Fatalf("alice received: %s", got)
	}

	// Profile picture set on the phone reaches the other side.
	var png bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	pngenc.Encode(&png, img)
	if err := phone.SetProfilePicture(png.Bytes()); err != nil {
		t.Fatal(err)
	}
	aliceEv.wait(t, "pfp_updated", func(p string) bool { return strings.Contains(p, phone.Username()) })
	if got, err := alice.Avatar(phone.Username()); err != nil || !bytes.Equal(got, png.Bytes()) {
		t.Fatalf("alice sees phone's pfp: %d bytes, %v", len(got), err)
	}

	// Sending a picture (no text) from the phone: alice gets it and it
	// decrypts to the same bytes.
	pic := make([]byte, 200_000)
	rand.Read(pic)
	picPath := t.TempDir() + "/IMG_0001.jpg"
	os.WriteFile(picPath, pic, 0600)
	up, err := phone.UploadFile("up1", picPath, "IMG_0001.jpg")
	if err != nil || !strings.Contains(up, `"mime":"image/jpeg"`) {
		t.Fatalf("upload: %s %v", up, err)
	}
	phoneEv.wait(t, "upload_progress", func(p string) bool { return strings.Contains(p, "up1") })
	if err := phone.SendMessage(boardID, "", "", `["up1"]`); err != nil {
		t.Fatal(err)
	}
	got = aliceEv.wait(t, "message", func(p string) bool { return strings.Contains(p, "IMG_0001.jpg") })
	var pm message
	json.Unmarshal([]byte(got), &pm)
	if pm.E2EE != "ok" || len(pm.Attachments) != 1 || pm.Attachments[0].ID == "" || pm.Attachments[0].Size != int64(len(pic)) {
		t.Fatalf("alice got: %s", got)
	}
	dl := t.TempDir() + "/got.jpg"
	if err := alice.SaveFile(pm.Attachments[0].ID, dl); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dl); !bytes.Equal(b, pic) {
		t.Fatal("downloaded attachment differs")
	}
	if err := phone.SendMessage(boardID, "", "", `["up1"]`); err == nil {
		t.Fatal("an upload was sent twice")
	}

	// A video sent from the phone, big enough to span many chunks, played
	// back through the streaming server the way AVPlayer asks for it (a
	// probe, then scattered and open-ended ranges), on both ends.
	vid := make([]byte, 30<<20+12345)
	rand.Read(vid)
	vidPath := t.TempDir() + "/clip.mp4"
	os.WriteFile(vidPath, vid, 0600)
	if _, err := phone.UploadFile("vid1", vidPath, "clip.mp4"); err != nil {
		t.Fatalf("video upload: %v", err)
	}
	if err := phone.SendMessage(boardID, "", "", `["vid1"]`); err != nil {
		t.Fatal(err)
	}
	for who, ev := range map[string]*recorder{"alice": aliceEv, "phone": phoneEv} {
		c := alice
		if who == "phone" {
			c = phone
		}
		got := ev.wait(t, "message", func(p string) bool { return strings.Contains(p, "clip.mp4") })
		var vm message
		json.Unmarshal([]byte(got), &vm)
		if len(vm.Attachments) != 1 || vm.Attachments[0].Size != int64(len(vid)) || vm.Attachments[0].Mime != "video/mp4" {
			t.Fatalf("%s got video message: %.300s", who, got)
		}
		u, err := c.StreamURL(vm.Attachments[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		n := int64(len(vid))
		ranges := [][2]int64{{0, 1}, {0, -1}, {n - 8, n - 1}, {1 << 20, 9<<20 + 7}, {65535, 65537},
			{12 << 20, -1}, {n - 70000, -1}, {3<<20 + 1, 3<<20 + 1}}
		for _, r := range ranges {
			req, _ := http.NewRequest("GET", u, nil)
			want := vid[r[0]:]
			if r[1] >= 0 {
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", r[0], r[1]))
				want = vid[r[0] : r[1]+1]
			} else {
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-", r[0]))
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s stream %v: %v", who, r, err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != 206 || !bytes.Equal(body, want) {
				t.Fatalf("%s stream %v: HTTP %d, %d bytes (want %d), err %v, same=%v",
					who, r, resp.StatusCode, len(body), len(want), err, bytes.Equal(body, want))
			}
		}
	}

	// Custom emoji: listed, image fetched (then from the cache), usable as
	// a reaction. Needs the owner key to upload one.
	if ownerKey := os.Getenv("CHRISCORD_TEST_OWNER_KEY"); ownerKey != "" {
		var png bytes.Buffer
		pngenc.Encode(&png, image.NewRGBA(image.Rect(0, 0, 4, 4)))
		req, _ := http.NewRequest("POST", server+"/api/emojis?name=cc_test"+suffix, bytes.NewReader(png.Bytes()))
		req.Header.Set("X-Owner-Key", ownerKey)
		req.Header.Set("Content-Type", "image/png")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode >= 300 {
			t.Fatalf("emoji upload: %v %v", resp, err)
		}
		var em struct{ ID string }
		json.NewDecoder(resp.Body).Decode(&em)
		resp.Body.Close()
		phoneEv.wait(t, "emojis", nil)
		if list, err := phone.Emojis(); err != nil || !strings.Contains(list, em.ID) {
			t.Fatalf("emojis: %s %v", list, err)
		}
		for i := 0; i < 2; i++ { // second time: from the disk cache
			if img, err := phone.EmojiImage(em.ID); err != nil || !bytes.Equal(img, png.Bytes()) {
				t.Fatalf("emoji image (try %d): %d bytes %v", i, len(img), err)
			}
		}
		if err := phone.React(m.ID, "c:"+em.ID, true); err != nil {
			t.Fatal(err)
		}
		aliceEv.wait(t, "reaction", func(p string) bool { return strings.Contains(p, "c:"+em.ID) })
	}

	// Search: decrypted and matched on the phone.
	if err := phone.Send(boardID, "Searchable Crème brûlée "+suffix, ""); err != nil {
		t.Fatal(err)
	}
	phoneEv.wait(t, "message", func(p string) bool { return strings.Contains(p, "brûlée "+suffix) })
	searchAll := func(text, has string) string {
		id, err := phone.StartSearch(text, "", has, boardID)
		if err != nil {
			t.Fatal(err)
		}
		all := ""
		for i := 0; i < 50; i++ {
			page, err := phone.SearchMore(id, 25)
			if err != nil {
				t.Fatal(err)
			}
			all += page
			if strings.Contains(page, `"done":true`) {
				return all
			}
		}
		t.Fatal("search never finished")
		return ""
	}
	if got := searchAll("creme brulee "+suffix, ""); !strings.Contains(got, "Crème brûlée "+suffix) {
		t.Fatalf("search didn't find it: %.400s", got)
	}
	if got := searchAll(`"brulee creme" `+suffix, ""); strings.Contains(got, "Crème brûlée "+suffix) {
		t.Fatal("a phrase in the wrong order matched")
	}
	if got := searchAll("", "image"); !strings.Contains(got, "IMG_0001.jpg") {
		t.Fatalf("has:image didn't find the picture: %.300s", got)
	}

	// Everyone who's written (for from:), including the phone.
	if authors, err := phone.SearchAuthors(); err != nil || !strings.Contains(authors, phone.Username()) || !strings.Contains(authors, `"messages"`) {
		t.Fatalf("authors: %.300s %v", authors, err)
	}

	// Encrypted statuses: alice (a desktop) says she's playing something,
	// then goes invisible. The phone opens both and shows them.
	desktopNewGeneration(t, alice, presenceKeyID)
	bk, err := alice.e2.fetch(presenceKeyID)
	if err != nil || bk.keys[bk.latest] == nil {
		t.Fatalf("presence key: %v", err)
	}
	sendStatus := func(status, game string) {
		inner, _ := json.Marshal(presencePlain{S: status, G: game, T: time.Now().UTC().Format(time.RFC3339)})
		blob, err := sealPlain(bk.keys[bk.latest], presenceKeyID, bk.latest, textPlain{U: alice.Username(), T: string(inner)})
		if err != nil {
			t.Fatal(err)
		}
		if err := alice.writeJSON(map[string]string{"type": "presence", "blob": blob}); err != nil {
			t.Fatal(err)
		}
	}
	onlineIn := func(payload, user string) bool {
		var u struct{ Online []string }
		json.Unmarshal([]byte(payload), &u)
		for _, o := range u.Online {
			if o == user {
				return true
			}
		}
		return false
	}
	sendStatus("idle", "Minecraft "+suffix)
	status := phoneEv.wait(t, "users", func(p string) bool { return strings.Contains(p, "Minecraft "+suffix) })
	if !onlineIn(status, alice.Username()) || !strings.Contains(status, `"`+alice.Username()+`":"idle"`) {
		t.Fatalf("status not applied: %.400s", status)
	}
	sendStatus("invisible", "")
	phoneEv.wait(t, "users", func(p string) bool { return !onlineIn(p, alice.Username()) && strings.Contains(p, phone.Username()) })
	sendStatus("online", "")
	phoneEv.wait(t, "users", func(p string) bool { return onlineIn(p, alice.Username()) })

	// Profile cards: alice's card, and her key (the phone has seen her
	// signed messages, so it knows it) matching what she'd see as her own.
	if p, err := phone.UserProfile(alice.Username()); err != nil || !strings.Contains(p, `"member_since"`) {
		t.Fatalf("profile: %s %v", p, err)
	}
	theirs, err := phone.MemberIdentity(alice.Username())
	mine, err2 := alice.MemberIdentity(alice.Username())
	if err != nil || err2 != nil || !strings.Contains(theirs, `"known":true`) || !strings.Contains(mine, `"self":true`) {
		t.Fatalf("identity: %s / %s %v %v", theirs, mine, err, err2)
	}
	var a, b struct{ Fingerprint string }
	json.Unmarshal([]byte(theirs), &a)
	json.Unmarshal([]byte(mine), &b)
	if a.Fingerprint == "" || a.Fingerprint != b.Fingerprint {
		t.Fatalf("fingerprints differ: %q vs %q", a.Fingerprint, b.Fingerprint)
	}
	if banner, err := phone.UserBanner(alice.Username()); err != nil || banner != nil {
		t.Fatalf("banner: %d bytes %v", len(banner), err)
	}

	// Jumping to a message: the stretch around it, decrypted.
	if around, err := phone.MessagesAround(boardID, last.ID); err != nil || !strings.Contains(around, last.ID) || !strings.Contains(around, `"e2ee":"ok"`) {
		t.Fatalf("around: %.300s %v", around, err)
	}

	// A channel's own member list includes everyone in it.
	if mem, err := phone.BoardMembers(boardID); err != nil || !strings.Contains(mem, phone.Username()) || !strings.Contains(mem, alice.Username()) {
		t.Fatalf("board members: %s %v", mem, err)
	}

	// The long-press actions on the phone's own message.
	if err := phone.EditMessage(m.ID, "edited on iOS "+suffix); err != nil {
		t.Fatal(err)
	}
	ed := aliceEv.wait(t, "edit", func(p string) bool { return strings.Contains(p, m.ID) })
	if !strings.Contains(ed, "edited on iOS "+suffix) || !strings.Contains(ed, `"e2ee":"ok"`) {
		t.Fatalf("edit as alice sees it: %s", ed)
	}
	if err := phone.React(m.ID, "🔥", true); err != nil {
		t.Fatal(err)
	}
	aliceEv.wait(t, "reaction", func(p string) bool { return strings.Contains(p, "🔥") && strings.Contains(p, `"on":true`) })
	if err := phone.SetPinned(m.ID, true); err != nil {
		t.Fatal(err)
	}
	aliceEv.wait(t, "pin", func(p string) bool { return strings.Contains(p, m.ID) && strings.Contains(p, `"pinned":true`) })
	// The channel's pinned messages list it, decrypted.
	if pins, err := phone.PinnedMessages(boardID); err != nil || !strings.Contains(pins, m.ID) || !strings.Contains(pins, `"e2ee":"ok"`) {
		t.Fatalf("pins: %.300s %v", pins, err)
	}
	if roles, err := phone.Roles(); err != nil || !strings.Contains(roles, "my_permissions") {
		t.Fatalf("roles: %.200s %v", roles, err)
	}

	// Older pages.
	if _, err := phone.OlderMessages(boardID, h.Messages[0].ID); err != nil {
		t.Fatal(err)
	}

	// Joining by invite link: locked at first, opens once keys are shared.
	var inv struct {
		Code string `json:"code"`
	}
	if err := alice.call("POST", "/api/invites", nil, &inv); err != nil {
		t.Logf("invite skipped (alice can't create invites here: %v)", err)
		return
	}
	carol, carolEv := newUser(t, "carol"+suffix)
	if err := carol.JoinInvite(server + "/invite/" + inv.Code); err != nil {
		t.Fatalf("join with invite: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	carol.e2.ensurePublished()
	carol.Subscribe(boardID)
	hist = carolEv.wait(t, "history", nil)
	if !strings.Contains(hist, `"e2ee":"locked"`) {
		t.Fatalf("expected locked history before keys are shared: %.300s", hist)
	}
	if n := desktopSharePending(t, alice); n == 0 {
		t.Fatal("nothing pending for carol")
	}
	carolEv.wait(t, "keys", nil)
	hist = carolEv.wait(t, "history", nil)
	if !strings.Contains(hist, "edited on iOS "+suffix) {
		t.Fatalf("history after keys: %.300s", hist)
	}

	// Deleting: your own message, from the phone.
	if err := phone.DeleteMessage(m.ID); err != nil {
		t.Fatal(err)
	}
	carolEv.wait(t, "delete", func(p string) bool { return strings.Contains(p, m.ID) })
	if err := alice.DeleteMessage(last.ID); err != nil { // alice's own: fine
		t.Fatal(err)
	}

}

func mustEK(t *testing.T, hexKey string) *mlkem.EncapsulationKey768 {
	b, err := hex.DecodeString(hexKey)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := mlkem.NewEncapsulationKey768(b)
	if err != nil {
		t.Fatal(err)
	}
	return ek

}
