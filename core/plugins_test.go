package chriscord

// plugins_test.go — a plugin command from the phone, end to end over a
// stand-in server: the lane's hello and the command are sealed for the
// plugin (which opens them with lane.go's plugin side), and its sealed
// answer comes back as a "plugin" event. Also: no lane to a key the signed
// member list doesn't have as a plugin, and no commands in the clear to a
// plugin seen taking lanes.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type pluginRec struct{ ch chan [2]string }

func (r *pluginRec) OnEvent(kind, payload string) { r.ch <- [2]string{kind, payload} }

func (r *pluginRec) wait(t *testing.T, kind string, match func(string) bool) string {
	t.Helper()
	deadline := time.After(5 * time.Second)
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

// fakePluginServer serves /api/plugins (with lanes as given) and a websocket
// whose messages from the phone arrive on got.
type fakePluginServer struct {
	srv   *httptest.Server
	mu    sync.Mutex
	lanes bool
	got   chan map[string]interface{}
	conn  *websocket.Conn
}

func newFakePluginServer(t *testing.T, plugin ed25519.PrivateKey, encPub [32]byte) *fakePluginServer {
	f := &fakePluginServer{lanes: true, got: make(chan map[string]interface{}, 16)}
	idHex := hex.EncodeToString(plugin.Public().(ed25519.PublicKey))
	encHex := hex.EncodeToString(encPub[:])
	sigHex := hex.EncodeToString(ed25519.Sign(plugin, encKeyMessage(encPub[:])))
	up := websocket.Upgrader{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/plugins", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		lanes := f.lanes
		f.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]interface{}{"plugins": []interface{}{map[string]interface{}{
			"id": "music", "name": "Music", "lanes": lanes, "connected": true,
			"public_key": idHex, "enc_key": encHex, "enc_sig": sigHex,
			"commands": []interface{}{map[string]interface{}{"name": "play", "args": []interface{}{
				map[string]interface{}{"name": "query", "type": "text", "required": true}}}},
		}}})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.conn = c
		f.mu.Unlock()
		for {
			var m map[string]interface{}
			if c.ReadJSON(&m) != nil {
				return
			}
			f.got <- m
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakePluginServer) next(t *testing.T) map[string]interface{} {
	t.Helper()
	select {
	case m := <-f.got:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("the phone sent nothing")
		return nil
	}
}

// phoneOn makes a phone account connected to f, with a signed member list
// that has pluginKey as kind.
func phoneOn(t *testing.T, f *fakePluginServer, pluginKey, kind string) (*Client, *pluginRec) {
	c := NewClient(t.TempDir())
	rec := &pluginRec{ch: make(chan [2]string, 64)}
	c.SetHandler(rec)
	if _, err := c.CreateAccount("phone", "pw"); err != nil {
		t.Fatal(err)
	}
	owner := rk{c.id.idPriv, c.id.idHex}
	l := startLog(t, owner, RosterPolicy{Approvers: "owner", Need: "1"}, nil, nil,
		[]RosterAccess{{Board: "b1", All: true}})
	add := opOf(owner, opAdd)
	add.Key, add.Kind, add.Name = pluginKey, kind, "Music"
	l.propose(add, true, owner)
	c.roster.mu.Lock()
	c.roster.r, c.roster.state = l.r, rosterActive
	c.roster.mu.Unlock()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(f.srv.URL, "http")+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.domain, c.token, c.username, c.ws = f.srv.URL, "t", "phone", conn
	c.mu.Unlock()
	go c.reader(conn, nil)
	t.Cleanup(c.Disconnect)
	return c, rec
}

func TestPluginCommandOnALane(t *testing.T) {
	_, plugin, _ := ed25519.GenerateKey(rand.Reader)
	pluginHex := hex.EncodeToString(plugin.Public().(ed25519.PublicKey))
	encPriv, encPub := encKeyFromSeed(plugin.Seed())
	f := newFakePluginServer(t, plugin, encPub)
	c, rec := phoneOn(t, f, pluginHex, kindPlugin)

	list, err := c.Plugins()
	if err != nil || !strings.Contains(list, `"lanes_ok":true`) || !strings.Contains(list, `"play"`) {
		t.Fatalf("plugin list: %v %s", err, list)
	}
	// Listing it opens a lane: the hello is sealed for the plugin, signed by
	// the phone's identity.
	hello := f.next(t)
	if hello["type"] != "plugin_lane" || hello["plugin"] != "music" {
		t.Fatalf("expected a lane hello, got %v", hello)
	}
	k, h, err := laneAcceptAtPlugin(pluginHex, encPriv, nil, hello["eph"].(string), "", hello["data"].(string), time.Now())
	if err != nil {
		t.Fatalf("the plugin couldn't accept the lane: %v", err)
	}
	if h.Key != c.id.idHex || h.Name != "phone" {
		t.Fatalf("hello from %s (%s)", h.Key, h.Name)
	}

	if err := c.PluginCommand("music", "play", `{"query":"lofi beats"}`, "b1"); err != nil {
		t.Fatal(err)
	}
	m := f.next(t)
	if m["type"] != "plugin_lane" || m["sid"] != k.SID {
		t.Fatalf("expected the command on the lane, got %v", m)
	}
	if strings.Contains(m["data"].(string), "lofi") {
		t.Fatal("the command went in the clear")
	}
	plain, err := k.open(laneToPlugin, uint64(m["n"].(float64)), m["data"].(string))
	if err != nil {
		t.Fatalf("the plugin couldn't open the command: %v", err)
	}
	var cmd struct {
		T, ID, Command, Board string
		Args                  map[string]string
	}
	json.Unmarshal(plain, &cmd)
	if cmd.T != "command" || cmd.Command != "play" || cmd.Args["query"] != "lofi beats" || cmd.Board != "b1" {
		t.Fatalf("command: %s", plain)
	}

	// Its answer, sealed back.
	ans, _ := json.Marshal(map[string]interface{}{"t": "reply", "to": cmd.ID, "content": "Playing lofi beats"})
	n, data := k.seal(laneFromPlugin, ans)
	f.mu.Lock()
	f.conn.WriteJSON(map[string]interface{}{"type": "plugin_lane", "plugin": "music", "sid": k.SID, "n": n, "data": data})
	f.mu.Unlock()
	got := rec.wait(t, "plugin", func(p string) bool { return strings.Contains(p, "plugin_reply") })
	var r map[string]interface{}
	json.Unmarshal([]byte(got), &r)
	if r["plugin"] != "music" || r["content"] != "Playing lofi beats" || r["board_id"] != "b1" || r["error"] != false {
		t.Fatalf("reply event: %s", got)
	}

	// Its panel, on the lane: passed on, and in the list from then on.
	pn, pdata := k.seal(laneFromPlugin, []byte(`{"t":"panel","board":"","panel":{"blocks":[{"type":"title","text":"Now playing"}]}}`))
	f.mu.Lock()
	f.conn.WriteJSON(map[string]interface{}{"type": "plugin_lane", "plugin": "music", "sid": k.SID, "n": pn, "data": pdata})
	f.mu.Unlock()
	rec.wait(t, "plugin", func(p string) bool { return strings.Contains(p, "plugin_panel") && strings.Contains(p, "Now playing") })
	if list, _ := c.Plugins(); !strings.Contains(list, "Now playing") {
		t.Fatalf("the lane's panel isn't in the list: %s", list)
	}
	// A click in it goes on the lane too.
	if err := c.PluginAction("music", "skip", "", ""); err != nil {
		t.Fatal(err)
	}
	am := f.next(t)
	aplain, err := k.open(laneToPlugin, uint64(am["n"].(float64)), am["data"].(string))
	if err != nil || !strings.Contains(string(aplain), `"action":"skip"`) {
		t.Fatalf("action: %s %v", aplain, err)
	}

	// A replayed answer is dropped.
	f.mu.Lock()
	f.conn.WriteJSON(map[string]interface{}{"type": "plugin_lane", "plugin": "music", "sid": k.SID, "n": n, "data": data})
	f.mu.Unlock()
	select {
	case ev := <-rec.ch:
		if ev[0] == "plugin" {
			t.Fatalf("a replayed answer came through: %s", ev[1])
		}
	case <-time.After(300 * time.Millisecond):
	}

	// The server now says it doesn't take lanes: nothing goes in the clear.
	f.mu.Lock()
	f.lanes = false
	f.mu.Unlock()
	if _, err := c.Plugins(); err != nil {
		t.Fatal(err)
	}
	if err := c.PluginCommand("music", "play", `{"query":"x"}`, "b1"); err == nil || !strings.Contains(err.Error(), "in the clear") {
		t.Fatalf("expected a refusal to downgrade, got %v", err)
	}
}

func TestPluginLaneNeedsTheMemberList(t *testing.T) {
	_, plugin, _ := ed25519.GenerateKey(rand.Reader)
	pluginHex := hex.EncodeToString(plugin.Public().(ed25519.PublicKey))
	_, encPub := encKeyFromSeed(plugin.Seed())
	f := newFakePluginServer(t, plugin, encPub)
	// The list has the key as an ordinary member, not a plugin: the server
	// could be passing off its own key as the plugin's.
	c, _ := phoneOn(t, f, pluginHex, kindMember)
	if _, err := c.Plugins(); err != nil {
		t.Fatal(err)
	}
	err := c.PluginCommand("music", "play", `{"query":"x"}`, "b1")
	if err == nil || !strings.Contains(err.Error(), "as a plugin") {
		t.Fatalf("expected a refusal, got %v", err)
	}
	select {
	case m := <-f.got:
		t.Fatalf("something was sent: %v", m)
	case <-time.After(300 * time.Millisecond):
	}
}
