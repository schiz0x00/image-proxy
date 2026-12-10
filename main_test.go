package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	disableSSRFCheck = true // origin servers in these tests are on localhost
	m.Run()
}

func doReq(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	proxyHandler(w, httptest.NewRequest("GET", target, nil))
	return w
}

func TestValidation(t *testing.T) {
	if w := doReq(t, "/image"); w.Code != 400 || !strings.Contains(w.Body.String(), "Missing 'url'") {
		t.Errorf("missing url: got %d %q", w.Code, w.Body.String())
	}
	for _, bad := range []string{"notaurl", "ftp://x/y.png", "file:///etc/passwd", "http://"} {
		if w := doReq(t, "/image?url="+url.QueryEscape(bad)); w.Code != 400 {
			t.Errorf("%s: expected 400, got %d", bad, w.Code)
		}
	}
	// CORS must be present even on errors
	if w := doReq(t, "/image"); w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("missing CORS header on 400")
	}
}

func TestProxyStreamsAndSetsHeaders(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "image/*,*/*;q=0.8" {
			t.Error("origin headers not forwarded")
		}
		if _, ok := r.Header["Referer"]; ok {
			t.Errorf("unexpected default Referer %q", r.Header.Get("Referer"))
		}
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(200)
		w.Write([]byte("pngbytes"))
	}))
	defer origin.Close()

	w := doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/a.png"))
	body, _ := io.ReadAll(w.Body)
	if w.Code != 200 || string(body) != "pngbytes" || w.Header().Get("Content-Type") != "image/png" {
		t.Errorf("got %d %q ct=%q", w.Code, body, w.Header().Get("Content-Type"))
	}
}

// A full Chrome-on-Windows UA is what sweetcare, revolutionparts, and similar
// CDNs require; a bare "Mozilla/5.0" was the cause of their 403s.
func TestOriginUserAgentIsFullBrowserUA(t *testing.T) {
	got := ""
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.UserAgent()
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(200)
	}))
	defer origin.Close()

	w := doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/a.png"))
	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !strings.Contains(got, "Chrome/") || !strings.Contains(got, "Windows NT 10.0; Win64; x64") {
		t.Errorf("user agent %q is not a full Chrome/Windows UA", got)
	}
	if got == "Mozilla/5.0" {
		t.Error("bare UA sent — the sweetcare 403 regression")
	}
}

func TestOriginHeadersConfigurable(t *testing.T) {
	old := originHeaders
	originHeaders = map[string]string{
		"User-Agent": "TestAgent/1.0",
		"Accept":     "image/png",
		"Referer":    "https://example.com/",
	}
	t.Cleanup(func() { originHeaders = old })

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range originHeaders {
			if r.Header.Get(k) != v {
				t.Errorf("header %s = %q, want %q", k, r.Header.Get(k), v)
			}
		}
		w.Header().Set("Content-Type", "image/png")
		w.WriteHeader(200)
	}))
	defer origin.Close()

	if w := doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/a.png")); w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestNormalizeVertbaudetFstrz(t *testing.T) {
	cases := map[string]string{
		// Frisbii reverse-proxied path → direct CDN (fixes the 403).
		"https://www.vertbaudet.fr/fstrz/r/s/media.vertbaudet.fr/Pictures/vertbaudet/1459868/jean-large-fille.jpg": "https://media.vertbaudet.fr/Pictures/vertbaudet/1459868/jean-large-fille.jpg",
		"https://www.vertbaudet.fr/fstrz/r/s/media.vertbaudet.fr/Pictures/vertbaudet/1402886/x.jpg?w=100":          "https://media.vertbaudet.fr/Pictures/vertbaudet/1402886/x.jpg?w=100",
		// Already-direct and unrelated URLs are untouched.
		"https://media.vertbaudet.fr/Pictures/vertbaudet/1450502/sweat.jpg": "https://media.vertbaudet.fr/Pictures/vertbaudet/1450502/sweat.jpg",
		"https://www.vertbaudet.fr/Pictures/vertbaudet/999/x.jpg":           "https://www.vertbaudet.fr/Pictures/vertbaudet/999/x.jpg",
		"https://www.sephora.com/img/x.jpg":                                 "https://www.sephora.com/img/x.jpg",
	}
	for in, want := range cases {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatalf("parse %s: %v", in, err)
		}
		normalizeOriginURL(u)
		if got := u.String(); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeFirebaseAltMedia(t *testing.T) {
	cases := map[string]string{
		"https://firebasestorage.googleapis.com/v0/b/x.appspot.com/o/img":         "https://firebasestorage.googleapis.com/v0/b/x.appspot.com/o/img?alt=media",
		"https://firebasestorage.googleapis.com/v0/b/x/o/img?token=abc&alt=media": "https://firebasestorage.googleapis.com/v0/b/x/o/img?token=abc&alt=media",
		"https://firebasestorage.googleapis.com/v0/b/x/o/img?alt=media":           "https://firebasestorage.googleapis.com/v0/b/x/o/img?alt=media",
		"https://www.google.com/img/x.jpg":                                        "https://www.google.com/img/x.jpg",
	}
	for in, want := range cases {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatalf("parse %s: %v", in, err)
		}
		normalizeOriginURL(u)
		if got := u.String(); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestOriginStatusPassthrough(t *testing.T) {
	origin := httptest.NewServer(http.NotFoundHandler())
	defer origin.Close()
	if w := doReq(t, "/image?url="+url.QueryEscape(origin.URL)); w.Code != 404 {
		t.Errorf("expected 404 passthrough, got %d", w.Code)
	}
}

func TestOriginUnreachable(t *testing.T) {
	if w := doReq(t, "/image?url="+url.QueryEscape("http://127.0.0.1:1/x.png")); w.Code != 502 {
		t.Errorf("expected 502, got %d", w.Code)
	}
}

func TestRedirectBlocking(t *testing.T) {
	// Origin that redirects to a private IP — redirect should be blocked
	// even though the initial request to localhost is allowed (SSRF bypass).
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer origin.Close()

	w := doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/redirect"))
	if w.Code != 502 {
		t.Errorf("expected 502 from blocked redirect, got %d", w.Code)
	}
}

func TestRedirectLimit(t *testing.T) {
	// Redirect loop — should be stopped at 5 hops.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.String(), http.StatusFound)
	}))
	defer origin.Close()

	w := doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/loop"))
	if w.Code != 502 {
		t.Errorf("expected 502 from redirect loop, got %d", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	want := map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
		"Referrer-Policy":         "no-referrer",
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
	}))
	defer origin.Close()

	recs := map[string]*httptest.ResponseRecorder{
		"svg passthrough": doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/x.svg")),
		"error response":  doReq(t, "/image"),
	}
	health := httptest.NewRecorder()
	healthHandler(health, httptest.NewRequest("GET", "/health", nil))
	recs["health"] = health

	for label, w := range recs {
		for h, v := range want {
			if got := w.Header().Get(h); got != v {
				t.Errorf("%s: %s = %q, want %q", label, h, got, v)
			}
		}
	}
}

func TestInFlightLimit(t *testing.T) {
	// Saturate the semaphore, then confirm the next request sheds load.
	for range maxInFlight {
		inFlight <- struct{}{}
	}
	t.Cleanup(func() {
		for range maxInFlight {
			<-inFlight
		}
	})

	w := doReq(t, "/image?url="+url.QueryEscape("http://example.com/x.png"))
	if w.Code != 503 {
		t.Errorf("expected 503 when saturated, got %d", w.Code)
	}
}

func TestRateLimiterTableCap(t *testing.T) {
	rl := newRateLimiter(20, 40)
	for i := range maxTrackedClients {
		rl.clients[strconv.Itoa(i)] = &clientBucket{tokens: 1, last: time.Now()}
	}
	if rl.Allow("new-client") {
		t.Error("expected a full table to refuse an unknown client")
	}
	if !rl.Allow("42") { // already tracked, still served
		t.Error("expected a tracked client to still be allowed")
	}
}

func TestHostAllowlist(t *testing.T) {
	// Empty allowlist allows everything, so the proxy keeps working unconfigured.
	if !hostAllowed("evil.example") {
		t.Error("empty allowlist should allow any host")
	}

	allowedHosts = []string{"sephora.com", "cdn.example.net"}
	t.Cleanup(func() { allowedHosts = nil })

	for _, h := range []string{"sephora.com", "www.sephora.com", "SEPHORA.COM", "cdn.example.net:8443"} {
		if !hostAllowed(h) {
			t.Errorf("%s: expected allowed", h)
		}
	}
	for _, h := range []string{"evil.example", "sephora.com.evil.example", "notsephora.com", "example.net"} {
		if hostAllowed(h) {
			t.Errorf("%s: expected blocked", h)
		}
	}

	if w := doReq(t, "/image?url="+url.QueryEscape("http://evil.example/x.png")); w.Code != 403 {
		t.Errorf("expected 403 for disallowed host, got %d", w.Code)
	}
}

func TestClientIP(t *testing.T) {
	req := func(xff string) *http.Request {
		r := httptest.NewRequest("GET", "/image", nil)
		r.RemoteAddr = "203.0.113.9:1234"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}

	// No trusted proxies: the header is untrusted and must be ignored.
	if got := clientIP(req("1.2.3.4")); got != "203.0.113.9" {
		t.Errorf("hops=0: got %q, want RemoteAddr", got)
	}

	trustedProxyHops = 1
	t.Cleanup(func() { trustedProxyHops = 0 })

	if got := clientIP(req("198.51.100.7")); got != "198.51.100.7" {
		t.Errorf("hops=1: got %q", got)
	}
	// A client prepending a forged entry must not shift the choice.
	if got := clientIP(req("1.2.3.4, 198.51.100.7")); got != "198.51.100.7" {
		t.Errorf("hops=1 spoofed: got %q, want the proxy-appended entry", got)
	}
	if got := clientIP(req("")); got != "203.0.113.9" {
		t.Errorf("hops=1 no header: got %q, want RemoteAddr", got)
	}
}

func TestOversizedContentLengthRejected(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Content-Length", "999999999") // ~1 GB, past the 50 MB cap
		w.WriteHeader(200)
	}))
	defer origin.Close()

	if w := doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/big.png")); w.Code != 502 {
		t.Errorf("expected 502 for oversized Content-Length, got %d", w.Code)
	}
}

func TestRedactURL(t *testing.T) {
	// Query strings hold tokens and must never reach the log.
	if got := redactURL("https://cdn.example/a.png?sig=secret"); got != "https://cdn.example/a.png?redacted" {
		t.Errorf("query not redacted: %q", got)
	}
	// A newline would let a caller forge log lines.
	if got := redactURL("https://cdn.example/a.png\n2026-01-01 forged entry"); strings.ContainsAny(got, "\r\n") {
		t.Errorf("control characters survived: %q", got)
	}
	// Unparseable input still gets scrubbed rather than returned as-is.
	if got := redactURL("::not a url::\x00\n"); strings.ContainsAny(got, "\r\n\x00") {
		t.Errorf("control characters survived the error branch: %q", got)
	}
}

func TestIsPrivateIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::1", "0.0.0.0", "::",
		"10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "fe80::1",
		"100.64.0.1", "198.18.0.1", "198.19.0.1", "192.0.0.1",
		"224.0.0.1", "239.255.255.250", "ff02::1", // multicast beyond link-local
		"240.0.0.1", "255.255.255.255", "0.1.2.3", // reserved / broadcast / this-network
		"fc00::1", "fd12:3456::1", // unique-local
		"2002:7f00:0001::",               // 6to4 wrapping 127.0.0.1
		"2001:0:5d58:d802:0:0:f5ff:fffe", // Teredo, public server, 10.0.0.1 client
		"::ffff:169.254.169.254",         // v4-mapped metadata
	}
	for _, s := range blocked {
		if !isPrivateIP(net.ParseIP(s)) {
			t.Errorf("%s: expected blocked", s)
		}
	}
	allowed := []string{"93.184.216.34", "1.1.1.1", "172.32.0.1", "192.169.0.1", "2606:4700::1111"}
	for _, s := range allowed {
		if isPrivateIP(net.ParseIP(s)) {
			t.Errorf("%s: expected allowed", s)
		}
	}
}

// ssrfControl is the real boundary — it sees the resolved IP, so it holds even
// when DNS rebinding makes the pre-flight hostname check pass.
func TestSSRFControl(t *testing.T) {
	disableSSRFCheck = false
	t.Cleanup(func() { disableSSRFCheck = true })

	for _, addr := range []string{
		"169.254.169.254:80", // cloud metadata — the rebinding target
		"127.0.0.1:8080",
		"10.0.0.1:443",
		"[::1]:80",
		"metadata.google.internal:80", // unresolved name must never reach connect
	} {
		if err := ssrfControl("tcp", addr, nil); err == nil {
			t.Errorf("%s: expected block, got nil", addr)
		}
	}
	if err := ssrfControl("tcp", "93.184.216.34:443", nil); err != nil {
		t.Errorf("public IP blocked: %v", err)
	}
}

func TestSSRFBlocking(t *testing.T) {
	disableSSRFCheck = false
	t.Cleanup(func() { disableSSRFCheck = true })

	tests := []struct {
		label string
		url   string
	}{
		{"loopback IPv4", "http://127.0.0.1:9999/img.png"},
		{"loopback IPv6", "http://[::1]:9999/img.png"},
		{"loopback IPv6 no port", "http://[::1]/img.png"},
		{"unique-local IPv6 no port", "http://[fd00::1]/img.png"},
		{"v4-mapped metadata", "http://[::ffff:169.254.169.254]/img.png"},
		{"private 10.x", "http://10.0.0.1/img.png"},
		{"private 172.16", "http://172.16.0.1/img.png"},
		{"private 192.168", "http://192.168.1.1/img.png"},
		{"link-local", "http://169.254.169.254/img.png"},
		{"unspecified", "http://0.0.0.0/img.png"},
		{"hostname localhost", "http://localhost:9999/img.png"},
		{"hostname .local", "http://myhost.local/img.png"},
		{"hostname .internal", "http://myhost.internal/img.png"},
	}
	for _, tt := range tests {
		w := doReq(t, "/image?url="+url.QueryEscape(tt.url))
		if w.Code != 403 {
			t.Errorf("%s: expected 403, got %d", tt.label, w.Code)
		}
	}
}

// ── Video ───────────────────────────────────────────────────────────

func doVideoReq(t *testing.T, method, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	videoHandler(w, req)
	return w
}

func TestParseRangeHeader(t *testing.T) {
	valid := map[string]string{
		"bytes=0-99":      "bytes=0-99",
		"bytes=100-":      "bytes=100-",
		"bytes=-500":      "bytes=-500",
		"bytes=0-0":       "bytes=0-0",
		" bytes=005-010 ": "bytes=5-10", // canonicalized from parsed integers
		"BYTES=0-1":       "bytes=0-1",
	}
	for in, want := range valid {
		if got, ok := parseRangeHeader(in); !ok || got != want {
			t.Errorf("parseRangeHeader(%q) = %q, %v; want %q, true", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", "bytes=", "bytes=-", "bytes=-0", "bytes=10-5",
		"bytes=0-10,20-30", // multi-range unsupported
		"bytes=abc-def", "bytes=+1-5", "bytes=1 -5", "items=0-5",
		"bytes=99999999999999999999999-", // overflows int64
		"bytes=0-1-2",
	} {
		if got, ok := parseRangeHeader(in); ok {
			t.Errorf("parseRangeHeader(%q) = %q, true; want rejection", in, got)
		}
	}
}

func TestValidIfRange(t *testing.T) {
	if !validIfRange(`"abc123"`) || !validIfRange("Wed, 21 Oct 2015 07:28:00 GMT") {
		t.Error("legitimate ETag/date rejected")
	}
	for _, bad := range []string{"", "a\nb", strings.Repeat("x", 257)} {
		if validIfRange(bad) {
			t.Errorf("validIfRange(%q) = true; want false", bad)
		}
	}
}

// A seek: the validated Range and a sane If-Range reach the origin in
// canonical form, and the 206 metadata a player needs comes back.
func TestVideoRangePassthrough(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Range"); got != "bytes=2-5" {
			t.Errorf("origin Range = %q, want canonical bytes=2-5", got)
		}
		if got := r.Header.Get("If-Range"); got != `"v1"` {
			t.Errorf("origin If-Range = %q, want forwarded ETag", got)
		}
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Content-Range", "bytes 2-5/11")
		w.Header().Set("ETag", `"v1"`)
		w.WriteHeader(http.StatusPartialContent)
		w.Write([]byte("cdef"))
	}))
	defer origin.Close()

	w := doVideoReq(t, http.MethodGet, "/video?url="+url.QueryEscape(origin.URL+"/v.mp4"), map[string]string{
		"Range":    "bytes=002-005",
		"If-Range": `"v1"`,
	})
	if w.Code != http.StatusPartialContent || w.Body.String() != "cdef" {
		t.Errorf("got %d %q, want 206 slice", w.Code, w.Body.String())
	}
	if w.Header().Get("Content-Range") != "bytes 2-5/11" {
		t.Errorf("Content-Range = %q", w.Header().Get("Content-Range"))
	}
	if w.Header().Get("Accept-Ranges") != "bytes" {
		t.Errorf("Accept-Ranges = %q, want bytes advertised", w.Header().Get("Accept-Ranges"))
	}
	if !strings.Contains(w.Header().Get("Access-Control-Expose-Headers"), "Content-Range") {
		t.Error("Content-Range not exposed to cross-origin fetch players")
	}
}

func TestVideoInvalidRangeRejected(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("origin contacted for a malformed Range")
	}))
	defer origin.Close()

	for _, rng := range []string{"bytes=abc", "bytes=0-10,20-30", "bytes=10-5", "items=0-5"} {
		w := doVideoReq(t, http.MethodGet, "/video?url="+url.QueryEscape(origin.URL+"/v.mp4"), map[string]string{"Range": rng})
		if w.Code != http.StatusBadRequest {
			t.Errorf("Range %q: got %d, want 400", rng, w.Code)
		}
	}
}

func TestVideoContentTypeEnforcement(t *testing.T) {
	cases := map[string]string{
		"video/webm": "video/webm",
		"VIDEO/MP4":  "VIDEO/MP4", // MIME types are case-insensitive
		"text/html":  defaultVideoContentType,
		"image/png":  defaultVideoContentType, // a still image is not a video
		"":           defaultVideoContentType,
	}
	for originCT, want := range cases {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if originCT != "" {
				w.Header().Set("Content-Type", originCT)
			}
			w.Write([]byte("data"))
		}))
		w := doVideoReq(t, http.MethodGet, "/video?url="+url.QueryEscape(origin.URL+"/v"), nil)
		origin.Close()
		if got := w.Header().Get("Content-Type"); got != want {
			t.Errorf("origin Content-Type %q: got %q, want %q", originCT, got, want)
		}
	}

	// The mirror image: a video served through /image is demoted to a still.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "video/mp4")
		w.Write([]byte("data"))
	}))
	defer origin.Close()
	if w := doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/v.mp4")); w.Header().Get("Content-Type") != defaultContentType {
		t.Errorf("/image with video origin: Content-Type = %q, want %q", w.Header().Get("Content-Type"), defaultContentType)
	}
}

func TestVideoOversizedContentLengthRejected(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Content-Length", strconv.FormatInt(maxVideoResponseBytes+1, 10))
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	w := doVideoReq(t, http.MethodGet, "/video?url="+url.QueryEscape(origin.URL+"/big.mp4"), nil)
	if w.Code != http.StatusBadGateway {
		t.Errorf("expected 502 for oversized Content-Length, got %d", w.Code)
	}
}

func TestVideoHeadReturnsHeadersOnly(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Content-Length", "11")
		w.Write([]byte("0123456789a"))
	}))
	defer origin.Close()

	w := doVideoReq(t, http.MethodHead, "/video?url="+url.QueryEscape(origin.URL+"/v.mp4"), nil)
	if w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Errorf("HEAD: got %d with %d body bytes, want 200 headers only", w.Code, w.Body.Len())
	}
	if w.Header().Get("Content-Length") != "11" || w.Header().Get("Accept-Ranges") != "bytes" {
		t.Errorf("HEAD headers wrong: CL=%q Accept-Ranges=%q", w.Header().Get("Content-Length"), w.Header().Get("Accept-Ranges"))
	}
}

func TestVideoRangeNotSatisfiablePassthrough(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", "bytes */11")
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
	}))
	defer origin.Close()

	w := doVideoReq(t, http.MethodGet, "/video?url="+url.QueryEscape(origin.URL+"/v.mp4"), map[string]string{"Range": "bytes=99-"})
	if w.Code != http.StatusRequestedRangeNotSatisfiable || w.Header().Get("Content-Range") != "bytes */11" {
		t.Errorf("got %d Content-Range=%q, want 416 passthrough", w.Code, w.Header().Get("Content-Range"))
	}
}

func TestVideoInFlightLimit(t *testing.T) {
	for i := 0; i < maxVideoInFlight; i++ {
		videoInFlight <- struct{}{}
	}
	t.Cleanup(func() {
		for i := 0; i < maxVideoInFlight; i++ {
			<-videoInFlight
		}
	})

	w := doVideoReq(t, http.MethodGet, "/video?url="+url.QueryEscape("http://example.com/v.mp4"), nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when video pool saturated, got %d", w.Code)
	}
	// The image pool is a separate budget and stays available.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write([]byte("x"))
	}))
	defer origin.Close()
	if w := doReq(t, "/image?url="+url.QueryEscape(origin.URL+"/a.png")); w.Code != http.StatusOK {
		t.Errorf("image pool starved by saturated video pool: got %d", w.Code)
	}
}

func TestVideoOptionsCORS(t *testing.T) {
	w := httptest.NewRecorder()
	optionsHandler(w, httptest.NewRequest(http.MethodOptions, "/video", nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("got %d, want 204", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Range") {
		t.Errorf("preflight does not allow Range header: %q", got)
	}
}
