package plugin

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fake WAF: 403 when URI or body contains "attack"; records what it received
type fakeWAF struct {
	srv      *httptest.Server
	calls    int
	lastHdr  http.Header
	lastHost string
	lastBody string
}

func newFakeWAF(delay time.Duration) *fakeWAF {
	f := &fakeWAF{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls++
		b, _ := io.ReadAll(r.Body)
		f.lastHdr, f.lastHost, f.lastBody = r.Header.Clone(), r.Host, string(b)
		time.Sleep(delay)
		if strings.Contains(r.URL.RequestURI(), "attack") || strings.Contains(string(b), "attack") {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(403)
			io.WriteString(w, "blocked by waf")
			return
		}
		w.WriteHeader(200)
	}))
	return f
}

type app struct {
	called bool
	body   string
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.called = true
	b, _ := io.ReadAll(r.Body)
	a.body = string(b)
	w.WriteHeader(200)
	io.WriteString(w, "app")
}

func mw(t *testing.T, cfg *Config, next http.Handler) http.Handler {
	h, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestAllowedRequestReachesAppWithBody(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	a := &app{}
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	r := httptest.NewRequest("POST", "http://site.test/contact?x=1", strings.NewReader("name=John"))
	r.Host = "site.test"
	rec := do(mw(t, cfg, a), r)
	if rec.Code != 200 || !a.called || a.body != "name=John" {
		t.Fatalf("code=%d called=%v body=%q", rec.Code, a.called, a.body)
	}
	if f.lastBody != "name=John" || f.lastHost != "site.test" {
		t.Fatalf("waf got body=%q host=%q", f.lastBody, f.lastHost)
	}
}

func TestAttackInQueryAndBodyBlocked(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	for _, r := range []*http.Request{
		httptest.NewRequest("GET", "http://site.test/?q=attack", nil),
		httptest.NewRequest("POST", "http://site.test/login", strings.NewReader("user=attack")),
	} {
		a := &app{}
		rec := do(mw(t, cfg, a), r)
		if rec.Code != 403 || a.called || !strings.Contains(rec.Body.String(), "blocked by waf") {
			t.Fatalf("%s %s: code=%d called=%v", r.Method, r.URL, rec.Code, a.called)
		}
	}
}

// regression for the madebymode/acouvreur bypass: an Upgrade header must not skip inspection
func TestUpgradeHeaderDoesNotBypass(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	for _, r := range []*http.Request{
		httptest.NewRequest("GET", "http://site.test/?q=attack", nil),
		httptest.NewRequest("POST", "http://site.test/login", strings.NewReader("user=attack")),
	} {
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Connection", "Upgrade")
		a := &app{}
		rec := do(mw(t, cfg, a), r)
		if rec.Code != 403 || a.called {
			t.Fatalf("bypass! %s: code=%d called=%v", r.URL, rec.Code, a.called)
		}
	}
	// a clean WebSocket handshake is inspected and then passed on with its Upgrade headers intact
	r := httptest.NewRequest("GET", "http://site.test/ws", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	var gotUpgrade string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { gotUpgrade = r.Header.Get("Upgrade"); w.WriteHeader(101) })
	calls := f.calls
	rec := do(mw(t, cfg, next), r)
	if rec.Code != 101 || gotUpgrade != "websocket" || f.calls != calls+1 {
		t.Fatalf("handshake: code=%d upgrade=%q wafCalls=%d", rec.Code, gotUpgrade, f.calls-calls)
	}
	if f.lastHdr.Get("Sec-Websocket-Key") == "" {
		t.Fatal("Sec-WebSocket-Key should reach the WAF")
	}
}

func TestHopByHopHeadersNotSentToWAF(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	r := httptest.NewRequest("POST", "http://site.test/upload", strings.NewReader("data"))
	for k, v := range map[string]string{"Expect": "100-continue", "Connection": "keep-alive, X-Private", "X-Private": "1",
		"Upgrade": "h2c", "Te": "trailers", "Keep-Alive": "timeout=5", "Proxy-Authorization": "x", "X-Keep": "yes"} {
		r.Header.Set(k, v)
	}
	do(mw(t, cfg, &app{}), r)
	for _, h := range []string{"Expect", "Connection", "X-Private", "Upgrade", "Te", "Keep-Alive", "Proxy-Authorization"} {
		if f.lastHdr.Get(h) != "" {
			t.Fatalf("%s reached the WAF", h)
		}
	}
	if f.lastHdr.Get("X-Keep") != "yes" {
		t.Fatal("normal header lost")
	}
}

func TestRealIPSetWhenMissing(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	r := httptest.NewRequest("GET", "http://site.test/", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	do(mw(t, cfg, &app{}), r)
	if f.lastHdr.Get("X-Real-Ip") != "203.0.113.9" {
		t.Fatalf("X-Real-Ip=%q", f.lastHdr.Get("X-Real-Ip"))
	}
	r.Header.Set("X-Real-Ip", "198.51.100.1") // set by Traefik: kept
	do(mw(t, cfg, &app{}), r)
	if f.lastHdr.Get("X-Real-Ip") != "198.51.100.1" {
		t.Fatalf("X-Real-Ip=%q", f.lastHdr.Get("X-Real-Ip"))
	}
}

func TestBodyLimit(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	cfg.MaxBodyBytes = 10
	a := &app{}
	rec := do(mw(t, cfg, a), httptest.NewRequest("POST", "http://site.test/", strings.NewReader("01234567890")))
	r2 := httptest.NewRequest("POST", "http://site.test/", io.NopCloser(strings.NewReader("01234567890"))) // unknown length
	r2.ContentLength = -1
	rec2 := do(mw(t, cfg, a), r2)
	if rec.Code != 413 || rec2.Code != 413 || a.called || f.calls != 0 {
		t.Fatalf("codes %d/%d called=%v wafCalls=%d", rec.Code, rec2.Code, a.called, f.calls)
	}
}

func TestWAFDownBlocksOrFailsOpen(t *testing.T) {
	f := newFakeWAF(0)
	url := f.srv.URL
	f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = url
	a := &app{}
	if rec := do(mw(t, cfg, a), httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 502 || a.called {
		t.Fatalf("closed: code=%d called=%v", rec.Code, a.called)
	}
	cfg.ErrorStatus = 503
	if rec := do(mw(t, cfg, a), httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 503 {
		t.Fatalf("errorStatus: code=%d", rec.Code)
	}
	cfg.FailOpen = true
	rec := do(mw(t, cfg, a), httptest.NewRequest("POST", "http://site.test/", strings.NewReader("keep")))
	if rec.Code != 200 || !a.called || a.body != "keep" {
		t.Fatalf("open: code=%d called=%v body=%q", rec.Code, a.called, a.body)
	}
}

func TestWAFTimeout(t *testing.T) {
	f := newFakeWAF(500 * time.Millisecond)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	cfg.TimeoutMillis = 100
	start := time.Now()
	rec := do(mw(t, cfg, &app{}), httptest.NewRequest("GET", "http://site.test/", nil))
	if rec.Code != 502 || time.Since(start) > 400*time.Millisecond {
		t.Fatalf("code=%d took=%v", rec.Code, time.Since(start))
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := New(context.Background(), &app{}, CreateConfig(), "x"); err == nil {
		t.Fatal("missing wafUrl must fail")
	}
}

func TestSkipStaticFilesIsOptIn(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	// default: everything is inspected
	do(mw(t, cfg, &app{}), httptest.NewRequest("GET", "http://site.test/css/site.css", nil))
	if f.calls != 1 {
		t.Fatalf("default must inspect static files, wafCalls=%d", f.calls)
	}
	cfg.SkipStaticFiles = true
	h := mw(t, cfg, &app{})
	for _, u := range []string{"/css/site.css", "/img/LOGO.PNG", "/fonts/a.woff2"} {
		do(h, httptest.NewRequest("GET", "http://site.test"+u, nil))
	}
	do(h, httptest.NewRequest("HEAD", "http://site.test/app.js", nil))
	if f.calls != 1 {
		t.Fatalf("static requests must skip the WAF, wafCalls=%d", f.calls)
	}
	// always inspected: query string, body, other methods, non-static, extension only in a directory name
	inspected := []*http.Request{
		httptest.NewRequest("GET", "http://site.test/img/a.png?id=attack", nil),
		httptest.NewRequest("POST", "http://site.test/upload.png", strings.NewReader("attack")),
		httptest.NewRequest("DELETE", "http://site.test/a.css", nil),
		httptest.NewRequest("GET", "http://site.test/index.php", nil),
		httptest.NewRequest("GET", "http://site.test/assets.css/admin", nil),
	}
	for _, r := range inspected {
		do(h, r)
	}
	if f.calls != 1+len(inspected) {
		t.Fatalf("these must be inspected, wafCalls=%d", f.calls-1)
	}
	// custom list replaces the default
	cfg.StaticExtensions = []string{"txt", ".PDF"}
	h = mw(t, cfg, &app{})
	n := f.calls
	do(h, httptest.NewRequest("GET", "http://site.test/a.pdf", nil))
	do(h, httptest.NewRequest("GET", "http://site.test/robots.txt", nil))
	do(h, httptest.NewRequest("GET", "http://site.test/a.css", nil))
	if f.calls != n+1 {
		t.Fatalf("custom list: wafCalls=%d (want 1: the .css)", f.calls-n)
	}
}
