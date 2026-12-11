package chriscord

// plugins.go — server plugins on the phone (the desktop's plugins.go and
// lanes_app.go): their commands, typed in the message box ("/music play
// lofi"), sent to the plugin, and its answers back.
//
// A plugin that takes lanes (lane.go) gets them sealed for it alone: the
// server only passes them along. Which key a lane is sealed for comes from
// the server's plugin list (the plugin's identity key, and its encryption
// key signed by it), and the identity key has to be a plugin on the
// server's signed member list — otherwise the server could put its own key
// there and read everything. A plugin this phone has seen take lanes never
// gets anything in the clear afterwards (refuseClear), so a server can't
// just say it stopped taking them.
//
// Events for Swift, kind "plugin", payload as the desktop page gets them:
//
//	{"type":"plugin_reply","plugin","id","content","error","board_id"?}
//	{"type":"plugin_notice","plugin","board_id","id","text","at"}
//	{"type":"plugin_panel","plugin","board_id"?,"panel"}  its panel for a
//	                                  channel ("" for everyone); null: gone
//	{"type":"plugins_updated"}        reload Plugins()
//
// A panel (the music player's now playing, its buttons and queue) is a
// list of blocks the plugin describes: plugins never run code in the app.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	lanePingEvery = 15 * time.Minute
	// A command sent just before the plugin forgot its lane is sent again on
	// the new one, if it's this recent.
	laneResendWithin = 30 * time.Second
	// At most one new lane per plugin this often after a refusal.
	laneReopenWithin = 30 * time.Second
	lanePinsFile     = "lane_plugins.json"
)

// lanePlugin is what the server's plugin list says about one plugin.
type lanePlugin struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Lanes     bool    `json:"lanes"`
	Connected bool    `json:"connected"`
	PublicKey string  `json:"public_key"`
	EncKey    *string `json:"enc_key"`
	EncSig    *string `json:"enc_sig"`
	PQKey     *string `json:"pq_key"` // its ML-KEM key, for quantum-safe lanes (lanePQKey)
	PQSig     *string `json:"pq_sig"`
}

// appLane is one open lane, to one plugin.
type appLane struct {
	plugin string
	key    string // the plugin's identity key it was opened for
	k      *laneKeys
	last   []byte // the last command sent, for a resend
	lastAt time.Time
}

type laneClient struct {
	c  *Client
	mu sync.Mutex
	// What the server's list said, by plugin id.
	plugins map[string]lanePlugin
	lanes   map[string]*appLane // by plugin id
	bySID   map[string]*appLane
	// Panels that came on lanes: plugin id → channel ("" everyone) → panel.
	panels map[string]map[string]json.RawMessage
	// Which channel each command was sent from (for its answer).
	asked  map[string]string
	pinger bool
	// Identity keys of plugins seen taking lanes on this server.
	pinned map[string]bool
	domain string
	// When each plugin's lane was last opened again after it said it didn't
	// know one (plugin_lane_gone): only once in laneReopenWithin, so a
	// plugin that refuses every lane can't set off a loop of new ones (each
	// counted against the server's limit on plugin commands).
	reopened map[string]time.Time
}

func newLaneClient(c *Client) *laneClient {
	lc := &laneClient{c: c}
	lc.resetLocked()
	return lc
}

func (lc *laneClient) resetLocked() {
	lc.plugins = map[string]lanePlugin{}
	lc.lanes = map[string]*appLane{}
	lc.bySID = map[string]*appLane{}
	lc.panels = map[string]map[string]json.RawMessage{}
	lc.asked = map[string]string{}
}

// begin: just connected (lanes are per connection) — load the list and
// open lanes to the plugins that take them.
func (lc *laneClient) begin(domain string) {
	pinned := lc.loadPins(domain)
	lc.mu.Lock()
	// Back on the same server (the network changed, say): the lanes from
	// before are dropped for new ones, so tell their plugins to forget
	// them. Otherwise each plugin kept sending every panel update down
	// lanes nobody was reading, until the server's limit on how much a bot
	// may send started dropping messages to the live ones.
	var old []*appLane
	if serverKeyOf(lc.domain) == serverKeyOf(domain) {
		for _, l := range lc.lanes {
			old = append(old, l)
		}
	}
	lc.resetLocked()
	lc.pinned = pinned
	lc.domain = domain
	start := !lc.pinger
	lc.pinger = true
	lc.mu.Unlock()
	if start {
		go lc.pingLoop()
	}
	for _, l := range old {
		_ = lc.sendOn(l, []byte(`{"t":"bye"}`), false)
	}
	if data, err := lc.fetchList(); err == nil {
		lc.listed(data)
	}
}

func (lc *laneClient) fetchList() ([]byte, error) {
	var raw json.RawMessage
	if err := lc.c.call("GET", "/api/plugins", nil, &raw); err != nil {
		var h *httpError
		if errors.As(err, &h) && h.code == 404 {
			return []byte(`{"plugins":[]}`), nil // a server from before plugins
		}
		return nil, err
	}
	return raw, nil
}

// Plugins is the server's plugins (JSON {"plugins":[…]}, as the server sends
// it): each one's id, name, description, commands (name, description, args:
// name, description, type text|number|choice, required, choices) and
// whether it's connected; "lanes_ok" true when commands go to it end-to-end
// encrypted.
func (c *Client) Plugins() (string, error) {
	data, err := c.lanes.fetchList()
	if err != nil {
		return "", err
	}
	return string(c.lanes.listed(data)), nil
}

// listed: the server's plugin list — noted, lanes opened to the plugins
// that take them and are running. Returns the list to show.
func (lc *laneClient) listed(data []byte) []byte {
	var d struct {
		Plugins []map[string]json.RawMessage `json:"plugins"`
	}
	if json.Unmarshal(data, &d) != nil {
		return data
	}
	var open []string
	lc.mu.Lock()
	seen := map[string]bool{}
	newPin := false
	for _, raw := range d.Plugins {
		b, _ := json.Marshal(raw)
		var p lanePlugin
		if json.Unmarshal(b, &p) != nil || p.ID == "" {
			continue
		}
		seen[p.ID] = true
		old, had := lc.plugins[p.ID]
		lc.plugins[p.ID] = p
		if !p.Lanes {
			lc.dropLocked(p.ID)
			continue
		}
		if lc.pinLocked(p.PublicKey) {
			newPin = true
		}
		// It restarted, or its keys changed: its lane is gone.
		if had && (!old.Connected && p.Connected || !strings.EqualFold(old.PublicKey, p.PublicKey) || encOf(old) != encOf(p)) {
			lc.dropLocked(p.ID)
		}
		if p.Connected && lc.lanes[p.ID] == nil {
			open = append(open, p.ID)
		}
		// Its panels come on its lane, not from the server.
		panels := []map[string]interface{}{}
		for board, panel := range lc.panels[p.ID] {
			panels = append(panels, map[string]interface{}{"board_id": board, "panel": panel})
		}
		pj, _ := json.Marshal(panels)
		raw["panels"] = pj
		raw["lanes_ok"] = json.RawMessage("true")
	}
	for id := range lc.plugins {
		if !seen[id] {
			delete(lc.plugins, id)
			lc.dropLocked(id)
		}
	}
	lc.mu.Unlock()
	if newPin {
		lc.savePins()
	}
	for _, id := range open {
		go func(id string) {
			if _, err := lc.lane(id); err != nil {
				log.Printf("lanes: %s: %v", id, err)
			}
		}(id)
	}
	out, err := json.Marshal(d)
	if err != nil {
		return data
	}
	return out
}

func encOf(p lanePlugin) string {
	if p.EncKey == nil {
		return ""
	}
	return *p.EncKey
}

func (lc *laneClient) dropLocked(id string) {
	if l := lc.lanes[id]; l != nil {
		delete(lc.bySID, l.k.SID)
	}
	delete(lc.lanes, id)
	delete(lc.panels, id)
}

// ── Remembering which plugins take lanes (no downgrade) ─────────────────────

var lanePinsMu sync.Mutex

func (lc *laneClient) pinsPath() string { return filepath.Join(lc.c.dataDir, lanePinsFile) }

func (lc *laneClient) loadPins(domain string) map[string]bool {
	lanePinsMu.Lock()
	defer lanePinsMu.Unlock()
	all := map[string][]string{}
	if data, err := os.ReadFile(lc.pinsPath()); err == nil {
		_ = json.Unmarshal(data, &all)
	}
	out := map[string]bool{}
	for _, k := range all[serverKeyOf(domain)] {
		out[strings.ToLower(k)] = true
	}
	return out
}

func (lc *laneClient) savePins() {
	lc.mu.Lock()
	domain := lc.domain
	var keys []string
	for k := range lc.pinned {
		keys = append(keys, k)
	}
	lc.mu.Unlock()
	if domain == "" {
		return
	}
	sort.Strings(keys)
	lanePinsMu.Lock()
	defer lanePinsMu.Unlock()
	all := map[string][]string{}
	if data, err := os.ReadFile(lc.pinsPath()); err == nil {
		_ = json.Unmarshal(data, &all)
	}
	all[serverKeyOf(domain)] = keys
	if data, err := json.MarshalIndent(all, "", "  "); err == nil {
		os.WriteFile(lc.pinsPath(), data, 0600)
	}
}

func (lc *laneClient) pinLocked(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" || lc.pinned[key] {
		return false
	}
	if lc.pinned == nil {
		lc.pinned = map[string]bool{}
	}
	lc.pinned[key] = true
	return true
}

// refuseClear: nil if a command may go to this plugin in the clear — it has
// never been seen taking lanes — else why not.
func (lc *laneClient) refuseClear(id string) error {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	p, ok := lc.plugins[id]
	if !ok || p.Lanes || !lc.pinned[strings.ToLower(strings.TrimSpace(p.PublicKey))] {
		return nil
	}
	name := p.Name
	if name == "" {
		name = id
	}
	return errors.New(name + " takes encrypted lanes, but this server now says it doesn't — nothing is sent to it in the clear. The server may be downgrading it.")
}

func (lc *laneClient) uses(id string) bool {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	return lc.plugins[id].Lanes
}

// lane: the open lane to a plugin, opening one if there isn't one.
func (lc *laneClient) lane(id string) (*appLane, error) {
	lc.mu.Lock()
	if l := lc.lanes[id]; l != nil {
		lc.mu.Unlock()
		return l, nil
	}
	p, ok := lc.plugins[id]
	lc.mu.Unlock()
	if !ok || !p.Lanes {
		return nil, errors.New("that plugin doesn't take encrypted lanes")
	}
	if p.EncKey == nil || p.EncSig == nil {
		// The list was loaded before it published its key (it does just
		// after it starts): look again.
		if fresh, ok := lc.refreshPlugin(id); ok {
			p = fresh
		}
	}
	enc, err := lc.keyFor(p)
	if err != nil {
		return nil, err
	}
	me := lc.c.e2.identity()
	if me == nil {
		return nil, errors.New("not signed in")
	}
	ek, err := lanePQKey(p.PublicKey, enc[:], p.PQKey, p.PQSig)
	if err != nil {
		return nil, errors.New(p.Name + ": " + err.Error())
	}
	k, eph, kem, hello, err := laneOpenFromApp(p.PublicKey, enc, ek, me.idPriv, lc.c.Username())
	if err != nil {
		return nil, err
	}
	l := &appLane{plugin: id, key: strings.ToLower(p.PublicKey), k: k}
	lc.mu.Lock()
	if o := lc.lanes[id]; o != nil { // opened meanwhile
		lc.mu.Unlock()
		return o, nil
	}
	lc.lanes[id] = l
	lc.bySID[k.SID] = l
	lc.mu.Unlock()
	open := map[string]interface{}{"type": "plugin_lane", "plugin": id, "sid": k.SID, "n": 0, "eph": eph, "data": hello}
	if kem != "" {
		open["kem"] = kem
	}
	if err := lc.c.writeJSON(open); err != nil {
		lc.mu.Lock()
		if lc.lanes[id] == l {
			lc.dropLocked(id)
		}
		lc.mu.Unlock()
		return nil, err
	}
	return l, nil
}

// refreshPlugin loads the server's plugin list again and notes what it says
// about every plugin, without opening anything. Returns plugin id's entry.
func (lc *laneClient) refreshPlugin(id string) (lanePlugin, bool) {
	data, err := lc.fetchList()
	if err != nil {
		return lanePlugin{}, false
	}
	var d struct {
		Plugins []lanePlugin `json:"plugins"`
	}
	if json.Unmarshal(data, &d) != nil {
		return lanePlugin{}, false
	}
	var out lanePlugin
	found, newPin := false, false
	lc.mu.Lock()
	for _, p := range d.Plugins {
		if p.ID == "" {
			continue
		}
		if old, had := lc.plugins[p.ID]; had && (!strings.EqualFold(old.PublicKey, p.PublicKey) || (encOf(old) != "" && encOf(old) != encOf(p))) {
			lc.dropLocked(p.ID)
		}
		lc.plugins[p.ID] = p
		if p.Lanes && lc.pinLocked(p.PublicKey) {
			newPin = true
		}
		if p.ID == id {
			out, found = p, true
		}
	}
	lc.mu.Unlock()
	if newPin {
		lc.savePins()
	}
	return out, found
}

// keysChanged: someone published an encryption key — perhaps a plugin that
// had just started. Lanes to running plugins that still lack one open now.
func (lc *laneClient) keysChanged() {
	lc.mu.Lock()
	waiting := false
	for id, p := range lc.plugins {
		if p.Lanes && p.Connected && lc.lanes[id] == nil {
			waiting = true
		}
	}
	lc.mu.Unlock()
	if !waiting {
		return
	}
	lc.refreshPlugin("")
	lc.mu.Lock()
	var open []string
	for id, p := range lc.plugins {
		if p.Lanes && p.Connected && p.EncKey != nil && lc.lanes[id] == nil {
			open = append(open, id)
		}
	}
	lc.mu.Unlock()
	for _, id := range open {
		if _, err := lc.lane(id); err != nil {
			log.Printf("lanes: %s: %v", id, err)
		}
	}
}

// keyFor checks a plugin's keys: its encryption key signed by its identity
// key, and that key a plugin on the server's signed member list.
func (lc *laneClient) keyFor(p lanePlugin) ([32]byte, error) {
	var enc [32]byte
	if p.EncKey == nil || p.EncSig == nil {
		return enc, errors.New(p.Name + " hasn't published its encryption key yet — try again in a moment")
	}
	m := member{PublicKey: p.PublicKey, EncKey: p.EncKey, Sig: p.EncSig}
	e, ok := memberEncKey(m)
	if !ok {
		return enc, errors.New(p.Name + "'s encryption key isn't signed by it — not sending it anything")
	}
	kind, state := lc.c.roster.kindOf(p.PublicKey)
	for wait := 0; state == rosterLoading && wait < 40; wait++ { // just connected: give it a moment
		time.Sleep(250 * time.Millisecond)
		kind, state = lc.c.roster.kindOf(p.PublicKey)
	}
	switch state {
	case rosterActive:
		if kind != kindPlugin {
			return enc, errors.New(p.Name + " isn't on this server's signed member list as a plugin — not sending it anything")
		}
	case rosterNone:
		return enc, errors.New("this server doesn't have its signed member list yet — nothing goes to plugins until the owner sets it up")
	case rosterLoading:
		return enc, errors.New("still checking this server's signed member list — try again in a moment")
	default:
		return enc, errors.New("this server's signed member list doesn't check out — not sending plugins anything")
	}
	return e, nil
}

// send seals v on the plugin's lane (opening one if needed) and sends it.
func (lc *laneClient) send(id string, v interface{}) error {
	plain, err := json.Marshal(v)
	if err != nil {
		return err
	}
	l, err := lc.lane(id)
	if err != nil {
		return err
	}
	return lc.sendOn(l, plain, true)
}

func (lc *laneClient) sendOn(l *appLane, plain []byte, keep bool) error {
	lc.mu.Lock()
	n, data := l.k.seal(laneToPlugin, plain)
	if keep {
		l.last, l.lastAt = plain, time.Now()
	}
	lc.mu.Unlock()
	return lc.c.writeJSON(map[string]interface{}{"type": "plugin_lane", "plugin": l.plugin, "sid": l.k.SID, "n": n, "data": data})
}

// pingLoop keeps lanes from being forgotten while nothing's sent on them
// (the plugin forgets ones it hasn't heard from for 40 minutes).
func (lc *laneClient) pingLoop() {
	t := time.NewTicker(lanePingEvery)
	defer t.Stop()
	for range t.C {
		lc.mu.Lock()
		var open []*appLane
		for _, l := range lc.lanes {
			open = append(open, l)
		}
		lc.mu.Unlock()
		for _, l := range open {
			_ = lc.sendOn(l, []byte(`{"t":"ping"}`), false)
		}
	}
}

// ── Commands ─────────────────────────────────────────────────────────────────

// PluginCommand sends a command to a plugin: argsJSON is an object of each
// argument's name to what was typed. Its answer arrives as a "plugin" event
// (plugin_reply).
func (c *Client) PluginCommand(plugin, command, argsJSON, boardID string) error {
	if plugin == "" || command == "" {
		return errors.New("which plugin and command?")
	}
	args := map[string]string{}
	if argsJSON != "" {
		if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
			return fmt.Errorf("bad arguments: %w", err)
		}
	}
	lc := c.lanes
	if lc.uses(plugin) {
		id := randomLaneID()
		lc.mu.Lock()
		if len(lc.asked) > 500 {
			lc.asked = map[string]string{}
		}
		lc.asked[id] = boardID
		lc.mu.Unlock()
		return lc.send(plugin, map[string]interface{}{"t": "command", "id": id, "command": command, "args": args, "board": boardID})
	}
	if err := lc.refuseClear(plugin); err != nil {
		return err
	}
	return c.writeJSON(map[string]interface{}{"type": "plugin_command", "plugin": plugin, "command": command,
		"data": args, "board_id": boardID})
}

// PluginAction sends a click in a plugin's panel (with what was typed in its
// box, for an input). boardID is the channel the panel is about ("" for one
// shown to everyone). Its answer arrives as a "plugin" event.
func (c *Client) PluginAction(plugin, action, value, boardID string) error {
	if plugin == "" || action == "" {
		return errors.New("which plugin and action?")
	}
	lc := c.lanes
	if lc.uses(plugin) {
		id := randomLaneID()
		lc.mu.Lock()
		if len(lc.asked) > 500 {
			lc.asked = map[string]string{}
		}
		lc.asked[id] = boardID
		lc.mu.Unlock()
		return lc.send(plugin, map[string]interface{}{"t": "action", "id": id, "action": action, "value": value, "board": boardID})
	}
	if err := lc.refuseClear(plugin); err != nil {
		return err
	}
	m := map[string]interface{}{"type": "plugin_action", "plugin": plugin, "action": action}
	if value != "" {
		m["value"] = value
	}
	if boardID != "" {
		m["board_id"] = boardID
	}
	return c.writeJSON(m)
}

func randomLaneID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ── From the server ──────────────────────────────────────────────────────────

// pluginEvent handles a plugin message from the server. Reports whether
// raw was one.
func (c *Client) pluginEvent(kind string, raw []byte) bool {
	if !strings.HasPrefix(kind, "plugin") {
		return false
	}
	switch kind {
	case "plugin_reply", "plugin_panel", "plugins_updated":
		c.emit("plugin", json.RawMessage(raw))
	case "plugin_lane", "plugin_lane_gone":
		c.lanes.incoming(raw)
	}
	return true
}

type laneMessage struct {
	Type   string `json:"type"`
	Plugin string `json:"plugin"`
	SID    string `json:"sid"`
	N      uint64 `json:"n"`
	Data   string `json:"data"`
}

type laneFromPluginMsg struct {
	T       string          `json:"t"`
	To      string          `json:"to"`
	Content string          `json:"content"`
	Text    string          `json:"text"`
	Error   bool            `json:"error"`
	Board   string          `json:"board"`
	Panel   json.RawMessage `json:"panel"`
	Public  bool            `json:"public"`
	ID      string          `json:"id"`
	At      int64           `json:"at"`
}

// incoming: plugin_lane / plugin_lane_gone from the server.
func (lc *laneClient) incoming(raw []byte) {
	var m laneMessage
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	lc.mu.Lock()
	l := lc.bySID[m.SID]
	if l == nil || l.plugin != m.Plugin {
		lc.mu.Unlock()
		return
	}
	if m.Type == "plugin_lane_gone" {
		// It forgot (restarted, say) or refused it: open another, and send
		// the last thing again if it was only just sent.
		resend := l.last
		if time.Since(l.lastAt) > laneResendWithin {
			resend = nil
		}
		boards := lc.panels[l.plugin]
		lc.dropLocked(l.plugin)
		if lc.reopened == nil {
			lc.reopened = map[string]time.Time{}
		}
		again := time.Since(lc.reopened[l.plugin]) < laneReopenWithin
		if !again {
			lc.reopened[l.plugin] = time.Now()
		}
		name := lc.plugins[l.plugin].Name
		lc.mu.Unlock()
		for b := range boards {
			lc.emitPanel(l.plugin, b, nil)
		}
		if again {
			// It refused the new one too: it isn't going to take one from
			// this account right now. Say so, rather than trying forever.
			if name == "" {
				name = "The plugin"
			}
			lc.emitReply(l.plugin, "", name+" refused this app's encrypted connection. Its log says why (look for \"a lane from … refused\").", true, "")
			return
		}
		go func() {
			nl, err := lc.lane(l.plugin)
			if err != nil {
				lc.emitReply(l.plugin, "", err.Error(), true, "")
				return
			}
			if resend != nil {
				_ = lc.sendOn(nl, resend, true)
			}
		}()
		return
	}
	missedBefore := l.k.missed
	plain, err := l.k.open(laneFromPlugin, m.N, m.Data)
	missed := l.k.missed - missedBefore
	lc.mu.Unlock()
	if err != nil {
		log.Printf("lanes: from %s: %v", m.Plugin, err)
		return
	}
	if missed > 0 {
		lc.emitReply(l.plugin, "", fmt.Sprintf("%d message%s from this plugin didn’t arrive — the server may be holding some back.", missed, map[bool]string{true: "", false: "s"}[missed == 1]), true, "")
	}
	var v laneFromPluginMsg
	if json.Unmarshal(plain, &v) != nil {
		return
	}
	switch v.T {
	case "reply":
		lc.mu.Lock()
		board := lc.asked[v.To]
		lc.mu.Unlock()
		lc.emitReply(l.plugin, v.To, v.Content, v.Error, board)
	case "notice":
		text := v.Text
		if text == "" {
			text = v.Content
		}
		if r := []rune(text); len(r) > 2000 {
			text = string(r[:2000])
		}
		if v.Public && v.Board != "" && v.ID != "" && len(v.ID) <= 64 && len(v.Board) <= 200 {
			lc.c.emit("plugin", map[string]interface{}{"type": "plugin_notice", "plugin": l.plugin, "board_id": v.Board, "id": v.ID, "text": text, "at": v.At})
			return
		}
		lc.emitReply(l.plugin, "", text, v.Error, v.Board)
	case "panel":
		if len(v.Board) > 200 || len(v.Panel) > 64<<10 {
			return
		}
		var panel json.RawMessage
		if len(v.Panel) > 0 && string(v.Panel) != "null" && v.Panel[0] == '{' {
			panel = v.Panel
		}
		lc.mu.Lock()
		if lc.lanes[l.plugin] != l {
			lc.mu.Unlock()
			return
		}
		if lc.panels[l.plugin] == nil {
			lc.panels[l.plugin] = map[string]json.RawMessage{}
		}
		if panel == nil {
			delete(lc.panels[l.plugin], v.Board)
		} else {
			lc.panels[l.plugin][v.Board] = panel
		}
		lc.mu.Unlock()
		lc.emitPanel(l.plugin, v.Board, panel)
	}
}

func (lc *laneClient) emitPanel(plugin, board string, panel json.RawMessage) {
	m := map[string]interface{}{"type": "plugin_panel", "plugin": plugin, "lane": true, "panel": nil}
	if board != "" {
		m["board_id"] = board
	}
	if panel != nil {
		m["panel"] = panel
	}
	lc.c.emit("plugin", m)
}

func (lc *laneClient) emitReply(plugin, id, text string, isErr bool, board string) {
	if r := []rune(text); len(r) > 2000 {
		text = string(r[:2000])
	}
	m := map[string]interface{}{"type": "plugin_reply", "plugin": plugin, "id": id, "content": text, "error": isErr, "lane": true}
	if board != "" {
		m["board_id"] = board
	}
	lc.c.emit("plugin", m)
}
