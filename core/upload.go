package chriscord

// upload.go — sending attachments, the desktop's way (uploadEncrypted):
// each file gets its own random key and is encrypted on the phone as it
// uploads (64 KB ChaCha20-Poly1305 chunks + random Padmé padding), so the
// server stores only a nameless "attachment.e2ee" blob of a roughly-known
// size. The real name, type, size and key go inside the (encrypted)
// message.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	fileBlobName   = "attachment.e2ee"
	fileOpaqueName = "encrypted"
	fileOpaqueMime = "application/octet-stream"
	filePadMin     = 4 << 10

	uploadStall      = 2 * time.Minute
	uploadAnswerWait = 10 * time.Minute
)

var fileTypes = map[string]string{
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
	".webp": "image/webp", ".avif": "image/avif", ".bmp": "image/bmp", ".heic": "image/heic",
	".mp4": "video/mp4", ".m4v": "video/mp4", ".webm": "video/webm", ".mov": "video/quicktime",
	".mkv": "video/x-matroska",
	".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".opus": "audio/ogg", ".wav": "audio/wav",
	".flac": "audio/flac", ".m4a": "audio/mp4", ".aac": "audio/aac",
	".pdf": "application/pdf", ".txt": "text/plain", ".zip": "application/zip",
}

func mimeOf(name string) string {
	if m, ok := fileTypes[strings.ToLower(filepath.Ext(name))]; ok {
		return m
	}
	return fileOpaqueMime
}

// ── The format (encryptFile and padding, as on the desktop) ───────────────

func padmeLen(l int64) int64 {
	if l <= filePadMin {
		return filePadMin
	}
	e := bits.Len64(uint64(l)) - 1
	s := bits.Len64(uint64(e))
	mask := int64(1)<<(e-s) - 1
	return (l + mask) &^ mask
}

func paddedCipherSize(size, maxLen int64) int64 {
	have := fileCipherSize(size)
	want := padmeLen(have)
	if maxLen > 0 && want > maxLen {
		want = max(have, maxLen)
	}
	return want
}

func encryptFile(dst io.Writer, src io.Reader, aead interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
}, maxLen int64) (int64, error) {
	if _, err := dst.Write(fileMagic[:]); err != nil {
		return 0, err
	}
	cur, next := make([]byte, fileChunk), make([]byte, fileChunk)
	n, err := io.ReadFull(src, cur)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return 0, err
	}
	out := make([]byte, 0, fileChunk+chacha20poly1305.Overhead)
	var total int64
	for i := int64(0); ; i++ {
		m := 0
		if n == fileChunk {
			m, err = io.ReadFull(src, next)
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return 0, err
			}
		}
		last := m == 0
		out = aead.Seal(out[:0], chunkNonce(i, last), cur[:n], nil)
		if _, err := dst.Write(out); err != nil {
			return 0, err
		}
		total += int64(n)
		if last {
			if pad := paddedCipherSize(total, maxLen) - fileCipherSize(total); pad > 0 {
				if _, err := io.CopyN(dst, rand.Reader, pad); err != nil {
					return 0, err
				}
			}
			return total, nil
		}
		cur, next, n = next, cur, m
	}
}

// ── Uploading ─────────────────────────────────────────────────────────────

type pendingUploads struct {
	mu      sync.Mutex
	files   map[string]fileMeta           // upload id → the uploaded file (until sent)
	cancels map[string]context.CancelFunc // upload id → stop it
}

// progressReader counts bytes as they go out, for upload_progress events.
type progressReader struct {
	r    io.Reader
	sent atomic.Int64
	last atomic.Int64 // unix nanos of the last read (for the stall watchdog)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.sent.Add(int64(n))
	p.last.Store(time.Now().UnixNano())
	return n, err
}

// UploadLimit is the connected server's biggest upload in bytes (0 = none
// set). Read from /api/info.
func (c *Client) UploadLimit() int64 {
	var info struct {
		MaxUploadMB *int64 `json:"max_upload_mb"`
	}
	if err := c.call("GET", "/api/info", nil, &info); err != nil || info.MaxUploadMB == nil {
		return 0
	}
	return *info.MaxUploadMB << 20
}

// UploadFile encrypts the file at path and uploads it, under the name
// given. uploadID is the app's own handle for it: progress arrives as
// "upload_progress" {"upload_id","sent","total"} events, CancelUpload
// stops it, and SendMessage attaches it. Blocks until done — call it off
// the main thread. Returns JSON {"upload_id","name","mime","size"}.
//
// UploadMedia is UploadFile with a picture or video's shape as shown
// (0, 0 if the app doesn't know — a picture's is then read from the file
// here). It goes along with it, so every app keeps its space before
// downloading it.
func (c *Client) UploadMedia(uploadID, path, name string, width, height int) (string, error) {
	w, h := fitShape(width, height)
	if w == 0 && strings.HasPrefix(mimeOf(name), "image/") {
		w, h = imageShapeOf(path)
	}
	return c.upload(uploadID, path, name, w, h)
}

// UploadFile is UploadMedia without a shape.
func (c *Client) UploadFile(uploadID, path, name string) (string, error) {
	return c.UploadMedia(uploadID, path, name, 0, 0)
}

func (c *Client) upload(uploadID, path, name string, w, h int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if name == "" {
		name = filepath.Base(path)
	}
	limit := c.UploadLimit()
	if limit > 0 && fileCipherSize(st.Size()) > limit {
		return "", fmt.Errorf("%s is too big for this server (%d MB max)", name, limit>>20)
	}
	c.mu.Lock()
	domain, token := c.domain, c.token
	c.mu.Unlock()
	if domain == "" {
		return "", errors.New("not connected")
	}

	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return "", err
	}
	total := paddedCipherSize(st.Size(), limit)

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	sizeCh := make(chan int64, 1)
	go func() {
		fw, err := mw.CreateFormFile("file", fileBlobName)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		n, err := encryptFile(fw, f, aead, limit)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		sizeCh <- n
		mw.Close()
		pw.Close()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.uploads.mu.Lock()
	if c.uploads.cancels == nil {
		c.uploads.cancels = map[string]context.CancelFunc{}
		c.uploads.files = map[string]fileMeta{}
	}
	c.uploads.cancels[uploadID] = cancel
	c.uploads.mu.Unlock()
	defer func() {
		c.uploads.mu.Lock()
		delete(c.uploads.cancels, uploadID)
		c.uploads.mu.Unlock()
	}()

	body := &progressReader{r: pr}
	body.last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	var stalled atomic.Value
	go func() { // progress, and giving up on a stalled upload
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				sent := body.sent.Load()
				c.emit("upload_progress", map[string]interface{}{"upload_id": uploadID, "sent": sent, "total": total})
				idle := time.Since(time.Unix(0, body.last.Load()))
				if sent < total && idle > uploadStall || sent >= total && idle > uploadAnswerWait {
					stalled.Store("the connection stopped sending")
					cancel()
					return
				}
			}
		}
	}()
	defer close(done)

	req, err := http.NewRequestWithContext(ctx, "POST", normaliseHTTP(domain)+"/api/upload", body)
	if err != nil {
		pr.CloseWithError(err)
		return "", err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Session-Token", token)
	resp, err := fileHTTP.Do(req)
	if err != nil {
		pr.CloseWithError(err)
		if why, ok := stalled.Load().(string); ok {
			return "", fmt.Errorf("upload failed: %s", why)
		}
		if ctx.Err() != nil {
			return "", errors.New("upload cancelled")
		}
		return "", fmt.Errorf("upload failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		var e map[string]string
		json.NewDecoder(resp.Body).Decode(&e)
		if m, ok := e["error"]; ok {
			return "", errors.New(m)
		}
		return "", fmt.Errorf("upload failed (HTTP %d)", resp.StatusCode)
	}
	var result struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || !strings.HasPrefix(result.URL, "/api/files/") {
		return "", errors.New("the server's answer to the upload didn't make sense")
	}
	var size int64
	select {
	case size = <-sizeCh:
	case <-time.After(5 * time.Second):
		return "", errors.New("upload finished before the file was read")
	}
	m := fileMeta{URL: result.URL, Name: name, Mime: mimeOf(name), Size: size, Key: base64.StdEncoding.EncodeToString(key)}
	m.W, m.H = w, h
	c.uploads.mu.Lock()
	c.uploads.files[uploadID] = m
	c.uploads.mu.Unlock()
	c.emit("upload_progress", map[string]interface{}{"upload_id": uploadID, "sent": total, "total": total})
	out, _ := json.Marshal(map[string]interface{}{"upload_id": uploadID, "name": m.Name, "mime": m.Mime, "size": m.Size})
	return string(out), nil
}

// CancelUpload stops an upload in progress, or forgets a finished one
// that won't be sent.
func (c *Client) CancelUpload(uploadID string) {
	c.uploads.mu.Lock()
	defer c.uploads.mu.Unlock()
	if cancel := c.uploads.cancels[uploadID]; cancel != nil {
		cancel()
	}
	delete(c.uploads.files, uploadID)
}

// SendMessage sends a message with attachments uploaded by UploadFile.
// uploadIDsJSON is a JSON array of their upload ids ("[]" for none); text
// may be empty when there are attachments.
func (c *Client) SendMessage(boardID, text, replyTo, uploadIDsJSON string) error {
	var ids []string
	if uploadIDsJSON != "" {
		if err := json.Unmarshal([]byte(uploadIDsJSON), &ids); err != nil {
			return errors.New("bad attachment list")
		}
	}
	text = strings.TrimSpace(text)
	var files []fileMeta
	c.uploads.mu.Lock()
	for _, id := range ids {
		m, ok := c.uploads.files[id]
		if !ok {
			c.uploads.mu.Unlock()
			return errors.New("an attachment didn't finish uploading — attach it again")
		}
		files = append(files, m)
	}
	c.uploads.mu.Unlock()
	if text == "" && len(files) == 0 {
		return nil
	}
	sealed, err := c.e2.sealFiles(boardID, text, files)
	if err != nil {
		return err
	}
	atts := make([]map[string]string, 0, len(files))
	for _, f := range files {
		atts = append(atts, map[string]string{"url": f.URL, "name": fileOpaqueName, "mime": fileOpaqueMime})
	}
	msg := map[string]interface{}{"type": "message", "board_id": boardID, "content": sealed, "attachments": atts}
	if replyTo != "" {
		msg["reply_to"] = replyTo
	}
	if err := c.writeJSON(msg); err != nil {
		return err
	}
	c.uploads.mu.Lock()
	for _, id := range ids {
		delete(c.uploads.files, id)
	}
	c.uploads.mu.Unlock()
	return nil
}
