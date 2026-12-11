package chriscord

// actions.go — what the long-press menu does (the desktop's right-click
// menu): edit, delete, pin, react. Plus roles (for permissions and name
// colours) and the look: your own theme settings, and the server's theme
// background and banner.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// EditMessage replaces one of your messages. Like the desktop, it's
// encrypted again with the channel's newest key, attachments carried over.
func (c *Client) EditMessage(msgID, text string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return errors.New("a message can't be empty — delete it instead")
	}
	board, files := c.e2.messageInfo(msgID)
	if board == "" {
		return errors.New("that message isn't loaded — reopen the channel")
	}
	sealed, err := c.e2.sealFiles(board, text, files)
	if err != nil {
		return err
	}
	return c.call("PATCH", "/api/messages/"+url.PathEscape(msgID), map[string]string{"content": sealed}, nil)
}

// DeleteMessage deletes a message (yours, or anyone's with Manage).
func (c *Client) DeleteMessage(msgID string) error {
	return c.call("DELETE", "/api/messages/"+url.PathEscape(msgID), nil, nil)
}

// SetPinned pins or unpins a message.
func (c *Client) SetPinned(msgID string, pinned bool) error {
	method := "PUT"
	if !pinned {
		method = "DELETE"
	}
	return c.call(method, "/api/messages/"+url.PathEscape(msgID)+"/pin", nil, nil)
}

// React adds (on) or removes your reaction.
func (c *Client) React(msgID, emoji string, on bool) error {
	return c.call("POST", "/api/messages/"+url.PathEscape(msgID)+"/reactions",
		map[string]interface{}{"emoji": emoji, "on": on}, nil)
}

// Roles is GET /api/roles as JSON: roles (with colours), each member's
// roles, and my_permissions.
func (c *Client) Roles() (string, error) {
	var raw json.RawMessage
	if err := c.call("GET", "/api/roles", nil, &raw); err != nil {
		return "", err
	}
	return string(raw), nil
}

// ClientSettings is your desktop settings file (client-settings.json, with
// the theme under "appearance"), as it came with your account; "" if none.
func (c *Client) ClientSettings() string {
	b, err := os.ReadFile(filepath.Join(c.accountDir(), "client-settings.json"))
	if err != nil {
		return ""
	}
	return string(b)
}

// ServerThemeBackground is the connected server's theme background image
// (nil if it has none).
func (c *Client) ServerThemeBackground() ([]byte, error) {
	return c.fetchBytes("/api/server/theme/background", 16<<20)
}

// ServerBanner is the connected server's banner image (nil if none).
func (c *Client) ServerBanner() ([]byte, error) {
	return c.fetchBytes("/api/server/banner", 16<<20)
}

// fetchBytes GETs an authenticated file; nil (no error) when there isn't one.
func (c *Client) fetchBytes(path string, limit int64) ([]byte, error) {
	c.mu.Lock()
	domain, token := c.domain, c.token
	c.mu.Unlock()
	if domain == "" {
		return nil, errors.New("not connected")
	}
	req, err := http.NewRequest("GET", normaliseHTTP(domain)+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Session-Token", token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if len(b) == 0 {
		return nil, err
	}
	return b, err
}

// ServerIcon is a saved server's icon (nil if it has none). It doesn't
// need you to be connected: icons are public, like on the desktop's
// server list.
func (c *Client) ServerIcon(domain string) ([]byte, error) {
	if !strings.Contains(domain, "://") {
		domain = "https://" + domain
	}
	resp, err := httpClient.Get(normaliseHTTP(domain) + "/api/server/icon")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// BoardMembers lists who can see a channel (JSON array of usernames) — for
// a private channel's member list. Comes from the channel's key list,
// which the server limits to people with access.
func (c *Client) BoardMembers(boardID string) (string, error) {
	bk, err := c.e2.fetch(boardID)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(bk.members))
	for _, m := range bk.members {
		names = append(names, m.Username)
	}
	b, _ := json.Marshal(names)
	return string(b), nil
}

// MessagesAround loads the stretch of a channel around one message (about
// 25 either side) — for jumping to a search result, and for loading newer
// messages while looking at older ones (pass the newest one you have).
// JSON [message], oldest first.
// PinnedMessages is a channel's pinned messages, most recently pinned
// first, decrypted: a JSON array like history's.
func (c *Client) PinnedMessages(boardID string) (string, error) {
	var msgs []wireMessage
	if err := c.call("GET", "/api/boards/"+url.PathEscape(boardID)+"/pins", nil, &msgs); err != nil {
		return "", err
	}
	b, _ := json.Marshal(c.e2.openAll(msgs))
	return string(b), nil
}

func (c *Client) MessagesAround(boardID, messageID string) (string, error) {
	var msgs []wireMessage
	if err := c.call("GET", "/api/boards/"+url.PathEscape(boardID)+"/messages/around/"+url.PathEscape(messageID), nil, &msgs); err != nil {
		return "", err
	}
	c.hist.storeAround(boardID, msgs) // a stretch with nothing missing: kept (historycache.go)
	b, _ := json.Marshal(c.e2.openAll(msgs))
	return string(b), nil
}
