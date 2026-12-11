package chriscord

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The same bytes as chriscord-server's tls.rs test (join_message_vector):
// if either side changes the message, both tests fail.
func TestJoinMessageVector(t *testing.T) {
	m := joinMessage("cert:AAAA", "00FF", "ABCD")
	const want = "636872697363 6f72642d6a6f696e2d7632 00 636572743a41414141 00 30306666 00 61626364"
	if got := hex.EncodeToString(m); got != strings.ReplaceAll(want, " ", "") {
		t.Fatalf("join message %s", got)
	}
}

func TestParseInviteLink(t *testing.T) {
	k := strings.Repeat("k", 43)
	c := strings.Repeat("c", 43)
	for _, tc := range []struct {
		link, k, c string
		ok         bool
	}{
		{"https://h:7070/invite/abcdef", "", "", true},
		{"https://h:7070/invite/abcdef#k=" + k, k, "", true},
		{"https://h:7070/invite/abcdef#k=" + k + "&c=" + c, k, c, true},
		{"https://h:7070/invite/abcdef#c=" + c + "&k=" + k, k, c, true},
		{"https://h:7070/invite/abcdef#c=" + c, "", c, true},
		{"https://h:7070/invite/abcdef#c=short", "", "", false},
		{"https://h:7070/invite/abc", "", "", false},
	} {
		p, ok := parseInviteLink(tc.link)
		if ok != tc.ok || p.k != tc.k || p.cert != tc.c {
			t.Errorf("%s: got %+v %v", tc.link, p, ok)
		}
	}
}

func resetCertPins(t *testing.T) {
	certPinsMu.Lock()
	certPinsDir, certPins = t.TempDir(), nil
	expectPins = map[string]string{}
	verdicts = map[string]string{}
	certPinsMu.Unlock()
	apiTransport.CloseIdleConnections()
}

func get(url string) error {
	resp, err := httpClient.Get(url)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func TestServerCertPinning(t *testing.T) {
	resetCertPins(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer srv.Close()
	hp := hostPortOf(srv.URL)
	fp := certFingerprint(srv.Certificate().Raw)

	// Unknown and not being connected to: refused.
	var cu *certUnknownError
	if err := get(srv.URL); !errors.As(err, &cu) || cu.Fingerprint != fp {
		t.Fatalf("unknown certificate: %v", err)
	}
	// An explicit connect pins it.
	release := allowPinning(hp)
	if err := get(srv.URL); err != nil {
		t.Fatal(err)
	}
	release()
	if got, _ := pinnedFor(hp); got != fp {
		t.Fatalf("pinned %q", got)
	}
	if b, err := joinBinding(srv.URL); err != nil || b != "cert:"+fp {
		t.Fatalf("binding %q %v", b, err)
	}
	// Afterwards it works without permission…
	apiTransport.CloseIdleConnections()
	if err := get(srv.URL); err != nil {
		t.Fatal(err)
	}
	// …and a different certificate is refused, even while connecting.
	certPinsMu.Lock()
	certPins[hp] = "something-else"
	certPinsMu.Unlock()
	apiTransport.CloseIdleConnections()
	release = allowPinning(hp)
	var cc *certChangedError
	if err := get(srv.URL); !errors.As(err, &cc) {
		t.Fatalf("changed certificate: %v", err)
	}
	release()

	// An invite link's fingerprint has to match.
	resetCertPins(t)
	expectServerCertificate(srv.URL, "not-the-fingerprint")
	release = allowPinning(hp)
	var ci *certInviteMismatchError
	if err := get(srv.URL); !errors.As(err, &ci) {
		t.Fatalf("invite mismatch: %v", err)
	}
	release()
	resetCertPins(t)
	expectServerCertificate(srv.URL, fp)
	if err := get(srv.URL); err != nil { // the link vouches: no connect needed
		t.Fatal(err)
	}
}

func TestSecureBase(t *testing.T) {
	resetCertPins(t)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer tlsSrv.Close()
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) }))
	defer plain.Close()
	ctx := context.Background()

	// http:// to a server that now speaks TLS: moved to https://.
	asHTTP := "http://" + strings.TrimPrefix(tlsSrv.URL, "https://")
	if got, err := secureBase(ctx, asHTTP); err != nil || got != tlsSrv.URL {
		t.Fatalf("upgrade: %q %v", got, err)
	}
	// http:// to a server that doesn't (not updated yet): stays, as asked.
	if got, err := secureBase(ctx, plain.URL); err != nil || got != plain.URL {
		t.Fatalf("plain: %q %v", got, err)
	}
	// No scheme: https://, never http://.
	if got := normaliseHTTP("example.com:7070"); got != "https://example.com:7070" {
		t.Fatal(got)
	}
	// A plain server asked for over https: a clear error.
	if err := get("https://" + strings.TrimPrefix(plain.URL, "http://")); !isPlainServer(err) {
		t.Fatalf("plain over https: %v", err)
	}
	// Once a host has been reached over HTTPS, http:// to it is upgraded
	// without asking.
	hp := hostPortOf(plain.URL)
	certPinsMu.Lock()
	loadCertPinsLocked()
	certPins[hp] = "x"
	certPinsMu.Unlock()
	if got, _ := secureBase(ctx, plain.URL); !strings.HasPrefix(got, "https://") {
		t.Fatalf("downgrade allowed: %q", got)
	}
}
