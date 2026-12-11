package chriscord

// servertls.go — how this app checks the servers it connects to (HTTPS and
// WSS), and what it signs to join one. The same file as servertls.go in
// chriscord-client-go (desktop): keep them in step.
//
// Servers now speak TLS on their own port (chriscord-server tls.rs). Most
// use a certificate they made themselves, which no certificate authority
// vouches for, so — like SSH — this app pins it:
//
//   - A certificate a CA vouches for (a server behind Caddy, Let's
//     Encrypt…) is checked the normal way, by name.
//   - Otherwise its fingerprint (SHA-256 of the certificate) must be the one
//     pinned for that host and port. The first connection to a server pins
//     it — or checks it against the fingerprint in the invite link, when
//     there is one — and a different certificate afterwards is refused.
//   - Pins are kept in server_certs.json in the app's data folder. Only an
//     explicit connect (Connect / JoinInvite) may pin a new one; any
//     other request to an unknown self-made certificate fails.
//   - Once a host has been reached over HTTPS, this app won't talk to it
//     over plain HTTP again (a downgrade would undo all of this).
//
// The key exchange is Go's default for TLS 1.3, which from Go 1.24 includes
// the hybrid X25519MLKEM768: traffic recorded now can't be decrypted later
// by a quantum computer.
//
// Joining signs joinMessage — "chriscord-join-v2", which server (the
// binding), the server's nonce and our key — never bytes a server chose.
// Signing the bare nonce let a server get anything at all signed by the
// identity key: an encryption-key bundle, a member-list entry, an account
// action at chriscord.app.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const joinContext = "chriscord-join-v2"

// caPin marks a host whose certificate a CA vouched for: no fingerprint to
// pin, but it's still a host that's been reached over HTTPS.
const caPin = "ca"

var (
	certPinsMu     sync.Mutex
	certPins       map[string]string // "host:port" → fingerprint, or caPin
	tofuHosts  = map[string]int{}    // hosts an explicit connect may pin now
	expectPins = map[string]string{} // from invite links: "host:port" → fingerprint
	verdicts   = map[string]string{} // the last check per host: fingerprint, or caPin
)

// certFingerprint is how a certificate is named in pins and invite links.
func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// pinsDir is the app's data folder (NewClient sets it).
var certPinsDir string

func certPinsPath() string { return filepath.Join(certPinsDir, "server_certs.json") }

func loadCertPinsLocked() {
	if certPins != nil {
		return
	}
	certPins = map[string]string{}
	if data, err := os.ReadFile(certPinsPath()); err == nil {
		json.Unmarshal(data, &certPins)
	}
}

func saveCertPinsLocked() {
	data, _ := json.MarshalIndent(certPins, "", "  ")
	os.MkdirAll(certPinsDir, 0700)
	tmp := certPinsPath() + ".tmp"
	if os.WriteFile(tmp, data, 0600) == nil {
		os.Rename(tmp, certPinsPath())
	}
}

// hostPortOf is the "host:port" key for a server address (any form: bare,
// http:// or https://), with the port https would use.
func hostPortOf(domain string) string {
	d := strings.TrimSpace(domain)
	if !strings.Contains(d, "://") {
		d = "https://" + d
	}
	u, err := url.Parse(d)
	if err != nil || u.Host == "" {
		return strings.ToLower(d)
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "443" // a port-less http:// address's https twin
	}
	return strings.ToLower(net.JoinHostPort(host, port))
}

// pinnedFor says whether host:port has been reached over HTTPS before.
func pinnedFor(hostPort string) (string, bool) {
	certPinsMu.Lock()
	defer certPinsMu.Unlock()
	loadCertPinsLocked()
	fp, ok := certPins[hostPort]
	return fp, ok
}

// allowPinning lets requests to hostPort pin its certificate until the
// returned func is called (an explicit connect).
func allowPinning(hostPort string) func() {
	certPinsMu.Lock()
	tofuHosts[hostPort]++
	certPinsMu.Unlock()
	return func() {
		certPinsMu.Lock()
		if tofuHosts[hostPort]--; tofuHosts[hostPort] <= 0 {
			delete(tofuHosts, hostPort)
		}
		certPinsMu.Unlock()
	}
}

// ── Errors ────────────────────────────────────────────────────────────────────

type certUnknownError struct{ Host, Fingerprint string }

func (e *certUnknownError) Error() string {
	return fmt.Sprintf("%s uses a certificate this app hasn't seen before (fingerprint %s) — connect to it from the server list or an invite link", e.Host, e.Fingerprint)
}

type certChangedError struct{ Host, Pinned, Got string }

func (e *certChangedError) Error() string {
	if e.Pinned == caPin {
		return fmt.Sprintf("%s used to have a certificate a certificate authority vouched for, and now has a self-made one (%s). Someone may be intercepting the connection — not connecting", e.Host, e.Got)
	}
	return fmt.Sprintf("%s's certificate has changed (it was %s, now %s). If the server's owner made a new one, remove the saved certificate in the server's settings and connect again; otherwise someone may be intercepting the connection — not connecting", e.Host, e.Pinned, e.Got)
}

type certInviteMismatchError struct{ Host, Want, Got string }

func (e *certInviteMismatchError) Error() string {
	return fmt.Sprintf("%s's certificate (%s) isn't the one in the invite link (%s). Someone may be intercepting the connection — not connecting", e.Host, e.Got, e.Want)
}

// errPlainServer: an https:// request got a plain HTTP answer — a server
// that hasn't been updated for TLS yet.
var errPlainServer = errors.New("this server doesn't take encrypted connections yet: ask its owner to update it, or put http:// in front of the address to connect without encryption")

func isPlainServer(err error) bool {
	var rh tls.RecordHeaderError
	return errors.As(err, &rh) || errors.Is(err, errPlainServer) ||
		(err != nil && strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"))
}

// friendlyNetError turns a TLS failure into something a person can act on.
func friendlyNetError(err error) error {
	if err == nil {
		return nil
	}
	var cu *certUnknownError
	var cc *certChangedError
	var ci *certInviteMismatchError
	switch {
	case errors.As(err, &cc):
		return cc
	case errors.As(err, &ci):
		return ci
	case errors.As(err, &cu):
		return cu
	case isPlainServer(err):
		return errPlainServer
	}
	return err
}

// ── Checking a certificate ────────────────────────────────────────────────────

func verifyServerCert(hostPort, host string, cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("the server sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	fp := certFingerprint(leaf.Raw)

	// A certificate a CA vouches for, for this name: fine as it is.
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err == nil {
		// Remembered (so http:// to it is never used again) only for a
		// server: one being connected to, or pinned before — not every
		// site a link preview or update check reaches.
		certPinsMu.Lock()
		loadCertPinsLocked()
		verdicts[hostPort] = caPin
		_, known := certPins[hostPort]
		if (known || tofuHosts[hostPort] > 0) && certPins[hostPort] != caPin {
			certPins[hostPort] = caPin
			saveCertPinsLocked()
		}
		certPinsMu.Unlock()
		return nil
	}

	certPinsMu.Lock()
	defer certPinsMu.Unlock()
	loadCertPinsLocked()
	if pinned, ok := certPins[hostPort]; ok {
		if pinned != fp {
			return &certChangedError{Host: hostPort, Pinned: pinned, Got: fp}
		}
		verdicts[hostPort] = fp
		return nil
	}
	if want, ok := expectPins[hostPort]; ok {
		if want != fp {
			return &certInviteMismatchError{Host: hostPort, Want: want, Got: fp}
		}
	} else if tofuHosts[hostPort] == 0 {
		return &certUnknownError{Host: hostPort, Fingerprint: fp}
	}
	certPins[hostPort] = fp
	delete(expectPins, hostPort)
	saveCertPinsLocked()
	verdicts[hostPort] = fp
	log.Printf("tls: pinned %s's certificate %s", hostPort, fp)
	return nil
}

var baseDialer = &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}

// dialServerTLS is every HTTPS and WSS connection's TLS: the default
// quantum-safe key exchange, and verifyServerCert instead of the usual
// check (which it includes).
func dialServerTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	hostPort := strings.ToLower(addr)
	raw, err := baseDialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// The normal check is done in VerifyConnection, with pinning.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyServerCert(hostPort, host, cs)
		},
	}
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

func init() {
	for _, t := range []*http.Transport{apiTransport, downloadTransport, uploadTransport} {
		t.DialTLSContext = dialServerTLS
	}
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		t.DialTLSContext = dialServerTLS
	}
	wsDialer.NetDialTLSContext = dialServerTLS
}

// ── Joining ───────────────────────────────────────────────────────────────────

// joinBinding is which server a join is for: "cert:<fingerprint>" for a
// pinned certificate, "host:<name>" for one a CA vouched for, "" over plain
// HTTP. It comes from the check of the connection just made to base.
func joinBinding(base string) (string, error) {
	if strings.HasPrefix(strings.ToLower(base), "http://") {
		return "", nil
	}
	hp := hostPortOf(base)
	certPinsMu.Lock()
	v := verdicts[hp]
	certPinsMu.Unlock()
	switch v {
	case "":
		return "", errors.New("the server's certificate wasn't checked")
	case caPin:
		h, _, _ := net.SplitHostPort(hp)
		return "host:" + h, nil
	}
	return "cert:" + v, nil
}

// joinMessage is what the identity key signs to join a server (v2).
func joinMessage(binding, nonceHex, pubHex string) []byte {
	var b strings.Builder
	b.WriteString(joinContext)
	b.WriteByte(0)
	b.WriteString(binding)
	b.WriteByte(0)
	b.WriteString(strings.ToLower(nonceHex))
	b.WriteByte(0)
	b.WriteString(strings.ToLower(pubHex))
	return []byte(b.String())
}

// secureBase decides the address an explicit connect uses: https:// for
// anything without a scheme, and https:// for an http:// address when the
// server now speaks TLS (the saved address is then updated by the caller).
// Plain HTTP only when asked for with http:// and the server has never been
// reached over HTTPS.
//
// A server takes TLS on the same port it took plain HTTP on (tls.rs), so
// http://host:7070 becomes https://host:7070 — and http://host (port 80,
// often a port-forward) is tried as https://host:80 first, then as
// https://host (443, a proxy in front).
func secureBase(ctx context.Context, domain string) (string, error) {
	base := normaliseHTTP(domain)
	if !strings.HasPrefix(strings.ToLower(base), "http://") {
		return base, nil
	}
	rest := base[len("http://"):]
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return base, nil
	}
	tries := []string{"https://" + rest}
	if u.Port() == "" {
		tries = []string{"https://" + net.JoinHostPort(u.Hostname(), "80") + strings.TrimPrefix(rest, u.Host), "https://" + rest}
	}
	for _, try := range tries {
		if _, ok := pinnedFor(hostPortOf(try)); ok {
			return try, nil // never back to plain
		}
	}
	var lastErr error
	for _, try := range tries {
		req, err := http.NewRequestWithContext(ctx, "GET", try+"/api/info", nil)
		if err != nil {
			continue
		}
		resp, err := httpClient.Do(req)
		if err == nil {
			resp.Body.Close()
			return try, nil
		}
		var cu *certUnknownError
		if errors.As(err, &cu) {
			return try, nil // speaks TLS; the connect pins it
		}
		if isPlainServer(err) {
			lastErr = nil // not updated yet, here at least
			continue
		}
		if f := friendlyNetError(err); f != err {
			return "", f // a changed or mismatched certificate: stop here
		}
		lastErr = err
	}
	if lastErr != nil {
		log.Printf("tls: %s didn't answer over https (%v) — trying plain http, as the address says", domain, lastErr)
		httpsProbeFailed.Store(hostPortOf(domain), lastErr)
	}
	return base, nil // plain, as asked
}

// httpsProbeFailed: why secureBase couldn't reach a server over https, for
// explaining a plain-HTTP refusal (explainHTTPSRequired).
var httpsProbeFailed sync.Map

// explainHTTPSRequired turns a server's "use https" refusal of a plain
// request into what went wrong: it wants https, and https didn't work.
func explainHTTPSRequired(domain string, err error) error {
	if err == nil || !strings.Contains(err.Error(), "only takes encrypted connections") {
		return err
	}
	if strings.HasPrefix(strings.ToLower(normaliseHTTP(domain)), "https://") {
		// Asked over https, answered as if plain: a proxy in front (Caddy,
		// nginx, a Cloudflare tunnel) did the TLS and passed plain HTTP on.
		return fmt.Errorf("%s reached the server through something that passes on plain HTTP (a proxy or tunnel in front of it) — on the server set CHRISCORD_TLS=off and CHRISCORD_PUBLIC_HOSTS to this name", domain)
	}
	why := "check the address and port"
	if v, ok := httpsProbeFailed.Load(hostPortOf(domain)); ok {
		why = fmt.Sprintf("it didn't answer over https: %v", v)
	}
	return fmt.Errorf("this server only takes encrypted connections, but %s — %s", domain, why)
}

// ── Exposed to the app ────────────────────────────────────────────────────────

// expectServerCertificate records the certificate fingerprint an invite
// link carries, for the connect that follows: the server must have that
// one (rather than whatever it shows the first time).
func expectServerCertificate(domain, fingerprint string) {
	fp := strings.TrimSpace(fingerprint)
	if fp == "" {
		return
	}
	certPinsMu.Lock()
	expectPins[hostPortOf(domain)] = fp
	certPinsMu.Unlock()
}

// ServerCertFingerprint is the connected server's pinned certificate, for
// invite links; "" when a CA vouches for it (or over plain HTTP).
func (c *Client) ServerCertFingerprint() string {
	c.mu.Lock()
	domain := c.domain
	c.mu.Unlock()
	if domain == "" || strings.HasPrefix(strings.ToLower(normaliseHTTP(domain)), "http://") {
		return ""
	}
	fp, _ := pinnedFor(hostPortOf(domain))
	if fp == caPin {
		return ""
	}
	return fp
}

// ForgetServerCertificate removes a server's pinned certificate, for when
// its owner has made a new one. The next connect pins whatever it shows.
func (c *Client) ForgetServerCertificate(domain string) {
	hp := hostPortOf(domain)
	certPinsMu.Lock()
	loadCertPinsLocked()
	delete(certPins, hp)
	delete(verdicts, hp)
	saveCertPinsLocked()
	certPinsMu.Unlock()
}
