package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fake WAF: 403 when URI or body contains "attack"; records what it received (mutex: safe under -race, the
// handler runs on the server's goroutine)
type fakeWAF struct {
	srv      *httptest.Server
	mu       sync.Mutex
	calls    int
	lastHdr  http.Header
	lastHost string
	lastBody string
	relax    bool // answer with X-OpenWAF-Labels-Relax: 1
}

func (f *fakeWAF) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeWAF) hdr() http.Header {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastHdr
}

func (f *fakeWAF) seen() (host, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastHost, f.lastBody
}

func newFakeWAF(delay time.Duration) *fakeWAF {
	f := &fakeWAF{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.calls++
		f.lastHdr, f.lastHost, f.lastBody = r.Header.Clone(), r.Host, string(b)
		relax := f.relax
		f.mu.Unlock()
		if relax {
			w.Header().Set("X-OpenWAF-Labels-Relax", "1")
		}
		time.Sleep(delay)
		if strings.Contains(r.URL.RequestURI(), "attack") || strings.Contains(string(b), "attack") {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(403)
			_, _ = io.WriteString(w, "blocked by waf")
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
	h, err := New(context.Background(), next, cfg, "test@file")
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
	if host, body := f.seen(); body != "name=John" || host != "site.test" {
		t.Fatalf("waf got body=%q host=%q", body, host)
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
	calls := f.count()
	rec := do(mw(t, cfg, next), r)
	if rec.Code != 101 || gotUpgrade != "websocket" || f.count() != calls+1 {
		t.Fatalf("handshake: code=%d upgrade=%q wafCalls=%d", rec.Code, gotUpgrade, f.count()-calls)
	}
	if f.hdr().Get("Sec-Websocket-Key") == "" {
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
		if f.hdr().Get(h) != "" {
			t.Fatalf("%s reached the WAF", h)
		}
	}
	if f.hdr().Get("X-Keep") != "yes" {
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
	if f.hdr().Get("X-Real-Ip") != "203.0.113.9" {
		t.Fatalf("X-Real-Ip=%q", f.hdr().Get("X-Real-Ip"))
	}
	r.Header.Set("X-Real-Ip", "198.51.100.1") // set by Traefik: kept
	do(mw(t, cfg, &app{}), r)
	if f.hdr().Get("X-Real-Ip") != "198.51.100.1" {
		t.Fatalf("X-Real-Ip=%q", f.hdr().Get("X-Real-Ip"))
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
	if rec.Code != 413 || rec2.Code != 413 || a.called || f.count() != 0 {
		t.Fatalf("codes %d/%d called=%v wafCalls=%d", rec.Code, rec2.Code, a.called, f.count())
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
	if f.count() != 1 {
		t.Fatalf("default must inspect static files, wafCalls=%d", f.count())
	}
	cfg.SkipStaticFiles = true
	h := mw(t, cfg, &app{})
	for _, u := range []string{"/css/site.css", "/img/LOGO.PNG", "/fonts/a.woff2"} {
		do(h, httptest.NewRequest("GET", "http://site.test"+u, nil))
	}
	do(h, httptest.NewRequest("HEAD", "http://site.test/app.js", nil))
	if f.count() != 1 {
		t.Fatalf("static requests must skip the WAF, wafCalls=%d", f.count())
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
	if f.count() != 1+len(inspected) {
		t.Fatalf("these must be inspected, wafCalls=%d", f.count()-1)
	}
	// custom list replaces the default
	cfg.StaticExtensions = []string{"txt", ".PDF"}
	h = mw(t, cfg, &app{})
	n := f.count()
	do(h, httptest.NewRequest("GET", "http://site.test/a.pdf", nil))
	do(h, httptest.NewRequest("GET", "http://site.test/robots.txt", nil))
	do(h, httptest.NewRequest("GET", "http://site.test/a.css", nil))
	if f.count() != n+1 {
		t.Fatalf("custom list: wafCalls=%d (want 1: the .css)", f.count()-n)
	}
}

func (f *fakeWAF) setRelax(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.relax = v
}

func TestClientCannotSendOpenWAFHeaders(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	var appHdr http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { appHdr = r.Header.Clone() })
	r := httptest.NewRequest("GET", "http://site.test/", nil)
	r.Header.Set("X-OpenWAF-Mode", "off")
	r.Header.Set("x-openwaf-exclude", ",942100,")
	r.Header.Set("X-OPENWAF-PARANOIA", "1")
	r.Header["x-openwaf-raw"] = []string{"not canonical"}
	do(mw(t, cfg, next), r)
	for k := range f.hdr() {
		if strings.HasPrefix(strings.ToLower(k), "x-openwaf-") {
			t.Fatalf("client header %s reached the engine", k)
		}
	}
	for k := range appHdr {
		if strings.HasPrefix(strings.ToLower(k), "x-openwaf-") {
			t.Fatalf("client header %s reached the app", k)
		}
	}
	// a client header cannot replace the plugin's own settings either
	cfg.Mode = "block"
	r = httptest.NewRequest("GET", "http://site.test/", nil)
	r.Header.Set("X-OpenWAF-Mode", "off")
	do(mw(t, cfg, &app{}), r)
	if got := f.hdr().Values("X-Openwaf-Mode"); len(got) != 1 || got[0] != "block" {
		t.Fatalf("mode header %v", got)
	}
}

func TestPerAppSettingsSentToEngine(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	cfg.Mode = "Detect"
	cfg.Paranoia = 3
	cfg.ExcludeRules = []string{"942100, tag:attack-sqli", "920350-920359"}
	do(mw(t, cfg, &app{}), httptest.NewRequest("GET", "http://site.test/", nil))
	h := f.hdr()
	if h.Get("X-Openwaf-Mode") != "monitor" || h.Get("X-Openwaf-Paranoia") != "3" ||
		h.Get("X-Openwaf-Exclude") != ",942100,tag:attack-sqli,920350-920359," {
		t.Fatalf("headers: %v", h)
	}
	// without settings: no headers (the engine uses openwaf.yml)
	cfg2 := CreateConfig()
	cfg2.WafURL = f.srv.URL
	do(mw(t, cfg2, &app{}), httptest.NewRequest("GET", "http://site.test/", nil))
	if h := f.hdr(); h.Get("X-Openwaf-Mode")+h.Get("X-Openwaf-Paranoia")+h.Get("X-Openwaf-Exclude") != "" {
		t.Fatalf("unexpected headers: %v", h)
	}
}

func TestSettingsValidation(t *testing.T) {
	bad := []func(*Config){
		func(c *Config) { c.Mode = "allow" },
		func(c *Config) { c.Paranoia = 5 },
		func(c *Config) { c.Paranoia = -1 },
		func(c *Config) { c.ExcludeRules = []string{"942100;ctl:ruleEngine=Off"} },
		func(c *Config) { c.ExcludeRules = []string{"tag:a b"} },
	}
	for i, change := range bad {
		cfg := CreateConfig()
		cfg.WafURL = "http://waf"
		change(cfg)
		if _, err := New(context.Background(), &app{}, cfg, "x"); err == nil {
			t.Fatalf("case %d must fail", i)
		}
	}
	cfg := CreateConfig() // a settings-only instance needs no wafUrl
	cfg.SettingsOnly = true
	cfg.Mode = "monitor"
	if _, err := New(context.Background(), &app{}, cfg, "x"); err != nil {
		t.Fatal(err)
	}
}

// order 1: settings instance (app) -> inspecting instance: one engine call with the app's settings
func TestSettingsOnlyThenInspector(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	insp := CreateConfig()
	insp.WafURL = f.srv.URL
	insp.Paranoia = 1
	appCfg := CreateConfig()
	appCfg.SettingsOnly = true
	appCfg.Mode = "monitor"
	appCfg.Paranoia = 2
	a := &app{}
	chain := mw(t, appCfg, mw(t, insp, a))
	r := httptest.NewRequest("GET", "http://site.test/", nil)
	r.Header.Set("X-OpenWAF-Mode", "off") // spoofed: removed before the settings instance adds its own
	if rec := do(chain, r); rec.Code != 200 || !a.called {
		t.Fatalf("code=%d called=%v", rec.Code, a.called)
	}
	h := f.hdr()
	if f.count() != 1 || h.Get("X-Openwaf-Mode") != "monitor" || h.Get("X-Openwaf-Paranoia") != "2" {
		t.Fatalf("calls=%d headers=%v", f.count(), h)
	}
	if rec := do(chain, httptest.NewRequest("GET", "http://site.test/?q=attack", nil)); rec.Code != 403 {
		t.Fatalf("the engine still decides: code=%d", rec.Code)
	}
}

// order 2: inspecting instance (entrypoint) -> app instance: still one engine call; the app's settings come too
// late and are not applied (logged once)
func TestInspectorThenAppInstanceInspectsOnce(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	entry := CreateConfig()
	entry.WafURL = f.srv.URL
	for _, only := range []bool{true, false} {
		appCfg := CreateConfig()
		appCfg.WafURL = f.srv.URL
		appCfg.SettingsOnly = only
		appCfg.Mode = "monitor"
		a := &app{}
		var buf bytes.Buffer
		appMw := mw(t, appCfg, a)
		appMw.(*OpenWAF).logger = log.New(&buf, "", 0)
		chain := mw(t, entry, appMw)
		n := f.count()
		for i := 0; i < 2; i++ {
			if rec := do(chain, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 200 || !a.called {
				t.Fatalf("settingsOnly=%v code=%d", only, rec.Code)
			}
		}
		if f.count() != n+2 || f.hdr().Get("X-Openwaf-Mode") != "" {
			t.Fatalf("settingsOnly=%v: calls=%d headers=%v", only, f.count()-n, f.hdr())
		}
		if strings.Count(buf.String(), "not applied") != 1 {
			t.Fatalf("settingsOnly=%v: warning %q", only, buf.String())
		}
	}
	// two plain inspecting instances: the second never asks the engine again, and blocks are final
	chain := mw(t, entry, mw(t, entry, &app{}))
	n := f.count()
	do(chain, httptest.NewRequest("GET", "http://site.test/", nil))
	if rec := do(chain, httptest.NewRequest("GET", "http://site.test/?q=attack", nil)); rec.Code != 403 || f.count() != n+2 {
		t.Fatalf("code=%d calls=%d", rec.Code, f.count()-n)
	}
}

// the inspected mark lives in the request context: a header cannot fake it
func TestInspectedMarkCannotBeForged(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	r := httptest.NewRequest("GET", "http://site.test/?q=attack", nil)
	r.Header.Set("X-OpenWAF-Inspected", "1")
	r.Header.Set("Openwaf-State", "i=1")
	a := &app{}
	if rec := do(mw(t, cfg, a), r); rec.Code != 403 || a.called {
		t.Fatalf("forged mark: code=%d called=%v", rec.Code, a.called)
	}
}

// failOpen / skipStaticFiles from a settings instance relax protection: only after the engine said openwaf.yml
// allows it (X-OpenWAF-Labels-Relax: 1); the inspecting instance's own options always apply
func TestRelaxingSettingsNeedEngineConsent(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	insp := CreateConfig()
	insp.WafURL = f.srv.URL
	appCfg := CreateConfig()
	appCfg.SettingsOnly = true
	appCfg.SkipStaticFiles = true
	appCfg.FailOpen = true
	inner := mw(t, insp, &app{})
	chain := mw(t, appCfg, inner)
	do(chain, httptest.NewRequest("GET", "http://site.test/a.css", nil))
	if f.count() != 1 {
		t.Fatalf("static skip without consent: calls=%d", f.count())
	}
	f.setRelax(true)
	do(chain, httptest.NewRequest("GET", "http://site.test/", nil)) // learns the consent
	n := f.count()
	do(chain, httptest.NewRequest("GET", "http://site.test/a.css", nil))
	if f.count() != n {
		t.Fatal("static file should skip the engine after consent")
	}
	inner.(*OpenWAF).waf = "http://127.0.0.1:1" // engine down
	if rec := do(chain, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 200 {
		t.Fatalf("failOpen with consent: code=%d", rec.Code)
	}
	inner.(*OpenWAF).waf = f.srv.URL
	f.setRelax(false)
	do(chain, httptest.NewRequest("GET", "http://site.test/", nil)) // consent withdrawn
	inner.(*OpenWAF).waf = "http://127.0.0.1:1"
	if rec := do(chain, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 502 {
		t.Fatalf("failOpen without consent: code=%d", rec.Code)
	}
}

// review of #10, finding 4: skipStaticFiles must not skip the engine for anything a backend routes to a script
func TestIsStaticRejectsScriptRoutes(t *testing.T) {
	static := map[string]bool{".css": true, ".js": true}
	cases := map[string]bool{
		"/a.css":              true,
		"/assets/app.JS":      true,
		"/wp-login.php/x.css": false, // PATH_INFO: runs wp-login.php
		"/x.PHP/a.css":        false,
		"/api/users;.js":      false, // Tomcat / Spring: /api/users
		"/api/users%3b.js":    false,
		"/x.php%2Fa.css":      false, // encoded /: the backend may decode it
		"/a%2fb.css":          false,
		"/a%5cb.css":          false,
		"/cgi-bin/x.cgi/a.js": false,
		"/a.css/x":            false,
	}
	for target, want := range cases {
		r := httptest.NewRequest("GET", "http://site.test"+target, nil)
		if got := isStatic(r, static); got != want {
			t.Errorf("%s: static=%v, want %v", target, got, want)
		}
	}
}

// review of #10, finding 11: an instance that failed open marks the request, so a later inspecting instance neither
// waits for the unreachable engine again nor answers 502 against the earlier decision
func TestFailOpenMarksTheRequestAsHandled(t *testing.T) {
	var dials int32
	down := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		atomic.AddInt32(&dials, 1)
		return nil, errors.New("engine down")
	}}
	first := CreateConfig()
	first.WafURL = "http://engine.test"
	first.FailOpen = true
	second := CreateConfig()
	second.WafURL = "http://engine.test"
	a := &app{}
	inner := mw(t, second, a)
	outer := mw(t, first, inner)
	inner.(*OpenWAF).client.Transport = down
	outer.(*OpenWAF).client.Transport = down
	if rec := do(outer, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 200 || !a.called {
		t.Fatalf("code=%d called=%v", rec.Code, a.called)
	}
	if n := atomic.LoadInt32(&dials); n != 1 {
		t.Fatalf("engine asked %d times, want 1", n)
	}
}

// writeKey writes an engine key file (atomically, like the backend) and moves its modification time forward, so a
// rewrite within the file system's timestamp resolution is still seen as a change.
func writeKey(t *testing.T, path, content string, stamp time.Time) {
	t.Helper()
	tmp := path + ".tmp-key"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// authWAF answers 511 unless the request carries one of the accepted keys (like the generated engine rules)
type authWAF struct {
	srv  *httptest.Server
	mu   sync.Mutex
	keys map[string]bool
	seen []string
}

func newAuthWAF(keys ...string) *authWAF {
	w := &authWAF{keys: map[string]bool{}}
	for _, k := range keys {
		w.keys[k] = true
	}
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-Openwaf-Key")
		w.mu.Lock()
		w.seen = append(w.seen, key)
		ok := w.keys[key]
		w.mu.Unlock()
		if !ok {
			rw.Header().Set("X-OpenWAF-Engine-Auth", "refused")
			rw.WriteHeader(http.StatusNetworkAuthenticationRequired)
			return
		}
		if strings.Contains(r.URL.RawQuery, "attack") {
			rw.WriteHeader(403)
			return
		}
		rw.WriteHeader(200)
	}))
	return w
}

func (w *authWAF) accept(keys ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.keys = map[string]bool{}
	for _, k := range keys {
		w.keys[k] = true
	}
}

func (w *authWAF) last() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.seen) == 0 {
		return "<none>"
	}
	return w.seen[len(w.seen)-1]
}

const testKey = "k0123456789abcdefghijklmnopqrstuvwxyz_-AB"
const testKey2 = "n0123456789abcdefghijklmnopqrstuvwxyz_-CD"

// the engine key travels with every engine request (only there), read from engineKeyFile
func TestEngineKeyFromFile(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	path := t.TempDir() + "/engine-key"
	writeKey(t, path, testKey+"\n", time.Now())
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	cfg.EngineKeyFile = path
	var appHdr http.Header
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { appHdr = r.Header.Clone() })
	r := httptest.NewRequest("GET", "http://site.test/", nil)
	r.Header.Set("X-OpenWAF-Key", "forged-by-the-client-0123456789abcdef")
	do(mw(t, cfg, next), r)
	if got := f.hdr().Values("X-Openwaf-Key"); len(got) != 1 || got[0] != testKey {
		t.Fatalf("engine got key %v", got)
	}
	if appHdr.Get("X-Openwaf-Key") != "" {
		t.Fatal("the key (or a client's forged one) reached the app")
	}
}

// an inline key is refused (it is readable in Traefik's API); engineKeyFile only on file-provider middlewares
func TestEngineKeyOptionsRefused(t *testing.T) {
	c := CreateConfig()
	c.WafURL = "http://waf"
	c.EngineKey = testKey
	if _, err := New(context.Background(), &app{}, c, "waf@file"); err == nil || !strings.Contains(err.Error(),
		"engineKeyFile") {
		t.Fatalf("inline engineKey must be refused with a hint, got %v", err)
	} else if strings.Contains(err.Error(), testKey) {
		t.Fatal("the error message must not repeat the key")
	}
	c = CreateConfig()
	c.WafURL = "http://attacker.example"
	c.EngineKeyFile = "/dynamic/openwaf/engine-key"
	for _, name := range []string{"x@docker", "x@file@docker", "x@swarm", "x@kubernetescrd", "test", "x@filex"} {
		if _, err := New(context.Background(), &app{}, c, name); err == nil {
			t.Fatalf("engineKeyFile on %s must be refused", name)
		}
	}
	for _, name := range []string{"waf@file"} {
		if _, err := New(context.Background(), &app{}, c, name); err != nil {
			t.Fatalf("engineKeyFile on %s: %v", name, err)
		}
	}
	c.SettingsOnly = true // a settings instance never talks to the engine: the option is ignored there
	if _, err := New(context.Background(), &app{}, c, "x@docker"); err != nil {
		t.Fatal(err)
	}
}

// a rotated key file is picked up without a restart: at most one stat per check interval, and right away after
// the engine refused the old key
func TestEngineKeyRotation(t *testing.T) {
	w := newAuthWAF(testKey)
	defer w.srv.Close()
	path := t.TempDir() + "/engine-key"
	stamp := time.Now().Add(-time.Hour)
	writeKey(t, path, testKey, stamp)
	cfg := CreateConfig()
	cfg.WafURL = w.srv.URL
	cfg.EngineKeyFile = path
	h := mw(t, cfg, &app{})
	h.(*OpenWAF).logger = log.New(io.Discard, "", 0)
	h.(*OpenWAF).key.logger = log.New(io.Discard, "", 0)
	if rec := do(h, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	// rotation: the engine accepts both keys, then the file changes
	w.accept(testKey, testKey2)
	writeKey(t, path, testKey2, stamp.Add(time.Second))
	if rec := do(h, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 200 || w.last() != testKey {
		t.Fatalf("within the check interval the key read before is used: code=%d key=%s", rec.Code, w.last())
	}
	atomic.StoreInt64(&h.(*OpenWAF).key.next, 0) // the check interval is over
	if rec := do(h, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 200 || w.last() != testKey2 {
		t.Fatalf("new key after the interval: code=%d key=%s", rec.Code, w.last())
	}
	// a broken or missing file keeps the last valid key
	writeKey(t, path, "short", stamp.Add(2*time.Second))
	atomic.StoreInt64(&h.(*OpenWAF).key.next, 0)
	if rec := do(h, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 200 || w.last() != testKey2 {
		t.Fatalf("invalid file: code=%d key=%s", rec.Code, w.last())
	}
	_ = os.Remove(path)
	atomic.StoreInt64(&h.(*OpenWAF).key.next, 0)
	if rec := do(h, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 200 || w.last() != testKey2 {
		t.Fatalf("missing file: code=%d key=%s", rec.Code, w.last())
	}
	// refused (e.g. the engine already dropped the key the plugin has): the file is looked at again soon
	writeKey(t, path, testKey, stamp.Add(3*time.Second))
	w.accept(testKey)
	atomic.StoreInt64(&h.(*OpenWAF).key.next, time.Now().Add(time.Hour).UnixNano())
	if rec := do(h, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 502 {
		t.Fatalf("refused: code=%d", rec.Code)
	}
	if due := atomic.LoadInt64(&h.(*OpenWAF).key.next); time.Until(time.Unix(0, due)) > time.Second {
		t.Fatal("after a refusal the key file must be checked again soon")
	}
}

// a refused engine key is never a block: errorStatus, or the request passes with failOpen; logged as an
// authentication failure, throttled
func TestEngineAuthFailureIsEngineUnavailable(t *testing.T) {
	w := newAuthWAF(testKey)
	defer w.srv.Close()
	dir := t.TempDir()
	writeKey(t, dir+"/wrong", testKey2, time.Now())
	for _, keyFile := range []string{"", dir + "/missing", dir + "/wrong"} {
		for _, failOpen := range []bool{false, true} {
			cfg := CreateConfig()
			cfg.WafURL = w.srv.URL
			cfg.EngineKeyFile = keyFile
			cfg.ErrorStatus = 503
			cfg.FailOpen = failOpen
			a := &app{}
			h := mw(t, cfg, a)
			var out bytes.Buffer
			h.(*OpenWAF).logger = log.New(&out, "", 0)
			if h.(*OpenWAF).key != nil {
				h.(*OpenWAF).key.logger = log.New(io.Discard, "", 0)
			}
			for i := 0; i < 3; i++ {
				rec := do(h, httptest.NewRequest("GET", "http://site.test/?q=attack", nil))
				want := 503
				if failOpen {
					want = 200
				}
				if rec.Code != want || a.called != failOpen {
					t.Fatalf("key file %q failOpen=%v: code=%d app called=%v", keyFile, failOpen, rec.Code, a.called)
				}
			}
			if n := strings.Count(out.String(), "engine authentication failed"); n != 1 {
				t.Fatalf("key file %q: %d log lines (want 1, throttled): %q", keyFile, n, out.String())
			}
		}
	}
}

// a 511 without the gate's header (a rule relaying another server's answer) is a block, never "engine unavailable":
// failOpen must not let it through
func TestA511WithoutTheGateHeaderIsABlock(t *testing.T) {
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNetworkAuthenticationRequired)
	}))
	defer relay.Close()
	cfg := CreateConfig()
	cfg.WafURL = relay.URL
	cfg.FailOpen = true
	a := &app{}
	h := mw(t, cfg, a)
	var out bytes.Buffer
	h.(*OpenWAF).logger = log.New(&out, "", 0)
	if rec := do(h, httptest.NewRequest("GET", "http://site.test/", nil)); rec.Code != 511 || a.called {
		t.Fatalf("code=%d app called=%v", rec.Code, a.called)
	}
	if strings.Contains(out.String(), "engine authentication failed") {
		t.Fatal("not an authentication failure")
	}
}

func TestMissingEngineKeyFileIsLoggedAtStart(t *testing.T) {
	var out bytes.Buffer
	cfg := CreateConfig()
	cfg.WafURL = "http://waf"
	cfg.EngineKeyFile = t.TempDir() + "/engine-key"
	k := &keySource{path: cfg.EngineKeyFile, name: "x", logger: log.New(&out, "", 0)}
	if k.get(time.Now()) != "" || !strings.Contains(out.String(), "refuses requests until the key is there") {
		t.Fatalf("log: %q", out.String())
	}
	k.get(time.Now().Add(time.Minute))
	if strings.Count(out.String(), "cannot read") != 1 {
		t.Fatalf("the same problem must be logged once: %q", out.String())
	}
	writeKey(t, cfg.EngineKeyFile, testKey, time.Now())
	if k.get(time.Now().Add(2*time.Minute)) != testKey || !strings.Contains(out.String(), "key loaded") {
		t.Fatalf("log: %q", out.String())
	}
}

// review of #10, finding 17: the chain decisions are a shared fixture - backend/tests/test_labels_fixture.py runs the
// same cases through labels.analyse (what `openwaf sites` reports), so the two cannot drift apart
type chainCase struct {
	Name     string                   `json:"name"`
	Relax    bool                     `json:"relax"`
	Chain    []map[string]interface{} `json:"chain"`
	Expected struct {
		InspectedBy int      `json:"inspectedBy"`
		Mode        string   `json:"mode"`
		Paranoia    int      `json:"paranoia"`
		Exclude     []string `json:"exclude"`
		FailOpen    bool     `json:"failOpen"`
		Static      bool     `json:"static"`
	} `json:"expected"`
}

func TestLabelChainFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/label-chains.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []chainCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, c := range fixture.Cases {
		t.Run(c.Name, func(t *testing.T) {
			f := newFakeWAF(0)
			defer f.srv.Close()
			f.setRelax(c.Relax)
			a := &app{}
			var h http.Handler = a
			instances := make([]*OpenWAF, len(c.Chain))
			for i := len(c.Chain) - 1; i >= 0; i-- {
				cfg := CreateConfig()
				body, _ := json.Marshal(c.Chain[i])
				if err := json.Unmarshal(body, cfg); err != nil {
					t.Fatal(err)
				}
				if !cfg.SettingsOnly {
					cfg.WafURL = f.srv.URL
				}
				h = mw(t, cfg, h)
				instances[i] = h.(*OpenWAF)
			}
			do(h, httptest.NewRequest("GET", "http://site.test/warm-up", nil)) // learns the engine's consent
			calls := f.count()
			if want := 1; c.Expected.InspectedBy < 0 {
				want = 0
				if calls != want {
					t.Fatalf("engine calls %d, want %d", calls, want)
				}
				return
			} else if calls != want {
				t.Fatalf("engine calls %d, want %d", calls, want)
			}
			hdr := f.hdr()
			exclude := strings.Trim(hdr.Get("X-Openwaf-Exclude"), ",")
			paranoia := 0
			if p := hdr.Get("X-Openwaf-Paranoia"); p != "" {
				paranoia = int(p[0] - '0')
			}
			if hdr.Get("X-Openwaf-Mode") != c.Expected.Mode || paranoia != c.Expected.Paranoia ||
				exclude != strings.Join(c.Expected.Exclude, ",") {
				t.Fatalf("engine headers %v", hdr)
			}
			do(h, httptest.NewRequest("GET", "http://site.test/a.css", nil))
			if static := f.count() == calls; static != c.Expected.Static {
				t.Fatalf("static skip %v, want %v", static, c.Expected.Static)
			}
			for _, inst := range instances {
				inst.waf = "http://127.0.0.1:1" // engine down
			}
			rec := do(h, httptest.NewRequest("GET", "http://site.test/", nil))
			if failOpen := rec.Code == 200; failOpen != c.Expected.FailOpen {
				t.Fatalf("fail open %v (code %d), want %v", failOpen, rec.Code, c.Expected.FailOpen)
			}
		})
	}
}

// review of #13, L1: the static-file lists are shared with the backend (testdata/static-files.json)
func TestStaticFileFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/static-files.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		StaticExtensions []string `json:"static_extensions"`
		ScriptExtensions []string `json:"script_extensions"`
		NotStatic        []string `json:"not_static"`
		Static           []string `json:"static"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if strings.Join(fixture.ScriptExtensions, ",") != strings.Join(scriptExtensions, ",") {
		t.Fatalf("scriptExtensions differ from the fixture: %v", scriptExtensions)
	}
	exts := make([]string, len(fixture.StaticExtensions))
	static := map[string]bool{}
	for i, e := range fixture.StaticExtensions {
		exts[i] = "." + e
		static["."+e] = true
	}
	if strings.Join(exts, ",") != strings.Join(defaultStaticExtensions, ",") {
		t.Fatalf("defaultStaticExtensions differ from the fixture: %v", defaultStaticExtensions)
	}
	for _, p := range fixture.NotStatic {
		if isStatic(httptest.NewRequest("GET", "http://site.test"+p, nil), static) {
			t.Errorf("%s must not be static", p)
		}
	}
	for _, p := range fixture.Static {
		if !isStatic(httptest.NewRequest("GET", "http://site.test"+p, nil), static) {
			t.Errorf("%s must be static", p)
		}
	}
	// double encoding: a '%' left after decoding (a backend that decodes twice)
	if isStatic(httptest.NewRequest("GET", "http://site.test/api/x%252f..%252fadmin.css", nil), static) {
		t.Error("a double-encoded path must not be static")
	}
}
