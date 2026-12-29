package plugin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// headerApp records the X-Real-Ip and X-Forwarded-For the app received.
type headerApp struct {
	realIP string
	xff    []string
}

func (a *headerApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.realIP = r.Header.Get("X-Real-Ip")
	a.xff = r.Header.Values("X-Forwarded-For")
	w.WriteHeader(200)
}

// Cloudflare-like edge ranges and a Docker network (the WAF-hop layout: Traefik's second entrypoint)
var testTrusted = []string{"173.245.48.0/20", "2400:cb00::/32", "172.18.0.0/16"}

func TestClientIP(t *testing.T) {
	trusted, err := parseTrusted(testTrusted)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, peer string
		xff        []string
		want       string
	}{
		{"untrusted peer, forged XFF: the peer", "198.51.100.9:4000", []string{"203.0.113.1"}, "198.51.100.9"},
		{"trusted edge: the visitor", "173.245.48.5:4000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"forged entry left of the visitor is ignored", "173.245.48.5:4000", []string{"10.9.9.9, 203.0.113.7"},
			"203.0.113.7"},
		{"WAF hop: visitor, edge, Traefik", "172.18.0.2:4000", []string{"203.0.113.7, 173.245.48.5, 172.18.0.2"},
			"203.0.113.7"},
		{"WAF hop: visitor, edge", "172.18.0.2:4000", []string{"203.0.113.7, 173.245.48.5"}, "203.0.113.7"},
		{"several header lines", "172.18.0.2:4000", []string{"10.9.9.9, 203.0.113.7", "173.245.48.5"}, "203.0.113.7"},
		{"IPv6 visitor through an IPv6 edge", "[2400:cb00::1]:4000", []string{"2001:db8::7"}, "2001:db8::7"},
		{"IPv6 visitor, address with brackets and port", "[2400:cb00::1]:4000", []string{"[2001:db8::7]:5555"},
			"2001:db8::7"},
		{"IPv4-mapped visitor: plain IPv4", "173.245.48.5:4000", []string{"::ffff:203.0.113.7"}, "203.0.113.7"},
		{"every entry trusted: the leftmost", "172.18.0.2:4000", []string{"173.245.48.9, 173.245.48.5"},
			"173.245.48.9"},
		{"no XFF: the trusted peer", "173.245.48.5:4000", nil, "173.245.48.5"},
		{"empty entries skipped", "173.245.48.5:4000", []string{"203.0.113.7,, "}, "203.0.113.7"},
		{"garbage right of the visitor: the trusted hop that wrote it", "172.18.0.2:4000",
			[]string{"203.0.113.7, unknown, 173.245.48.5"}, "173.245.48.5"},
		{"garbage from the trusted peer: the peer", "173.245.48.5:4000", []string{"203.0.113.7, <script>"},
			"173.245.48.5"},
		{"garbage left of the visitor is never reached", "173.245.48.5:4000", []string{"bad, 203.0.113.7"},
			"203.0.113.7"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "http://site.test/", nil)
		r.RemoteAddr = c.peer
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		r.Header.Set("Cf-Connecting-Ip", "192.0.2.66") // vendor headers are never read
		if got := clientIP(r, trusted); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestTrustedProxiesSetsRealIPForEngineAndApp(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	a := &headerApp{}
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	cfg.TrustedProxies = testTrusted
	h := mw(t, cfg, a)
	r := httptest.NewRequest("GET", "http://site.test/", nil)
	r.RemoteAddr = "173.245.48.5:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("X-Real-Ip", "173.245.48.5") // Traefik's value: the edge
	r.Header.Set("Connection", "X-Real-Ip")   // must not remove it from the engine request
	if rec := do(h, r); rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	if got := f.hdr().Get("X-Real-Ip"); got != "203.0.113.7" {
		t.Fatalf("engine got X-Real-Ip %q", got)
	}
	if a.realIP != "203.0.113.7" || strings.Join(a.xff, "|") != "203.0.113.7" {
		t.Fatalf("app got X-Real-Ip %q, X-Forwarded-For %v (must be unchanged)", a.realIP, a.xff)
	}

	// an untrusted peer: a forged X-Real-Ip and X-Forwarded-For are replaced by the peer
	r = httptest.NewRequest("GET", "http://site.test/", nil)
	r.RemoteAddr = "198.51.100.9:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.1")
	r.Header.Set("X-Real-Ip", "203.0.113.2")
	do(h, r)
	if got := f.hdr().Get("X-Real-Ip"); got != "198.51.100.9" || a.realIP != "198.51.100.9" {
		t.Fatalf("engine got %q, app got %q", got, a.realIP)
	}
}

func TestTrustedProxiesUnparseablePeerRemovesRealIP(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	a := &headerApp{}
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	cfg.TrustedProxies = testTrusted
	r := httptest.NewRequest("GET", "http://site.test/", nil)
	r.RemoteAddr = "not-an-address"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("X-Real-Ip", "203.0.113.2")
	do(mw(t, cfg, a), r)
	if got := f.hdr().Get("X-Real-Ip"); got != "" || a.realIP != "" {
		t.Fatalf("engine got %q, app got %q", got, a.realIP)
	}
}

func TestTrustedProxiesOnStaticSkipAndFailOpen(t *testing.T) {
	a := &headerApp{}
	cfg := CreateConfig()
	cfg.WafURL = "http://127.0.0.1:1" // unreachable
	cfg.FailOpen = true
	cfg.SkipStaticFiles = true
	cfg.TrustedProxies = testTrusted
	h := mw(t, cfg, a)
	for _, path := range []string{"/a.css", "/page"} {
		r := httptest.NewRequest("GET", "http://site.test"+path, nil)
		r.RemoteAddr = "173.245.48.5:4000"
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		do(h, r)
		if a.realIP != "203.0.113.7" {
			t.Fatalf("%s: app got X-Real-Ip %q", path, a.realIP)
		}
	}
}

func TestTrustedProxiesUnsetKeepsTraefiksRealIP(t *testing.T) {
	f := newFakeWAF(0)
	defer f.srv.Close()
	a := &headerApp{}
	cfg := CreateConfig()
	cfg.WafURL = f.srv.URL
	h := mw(t, cfg, a)
	r := httptest.NewRequest("GET", "http://site.test/", nil)
	r.RemoteAddr = "173.245.48.5:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("X-Real-Ip", "173.245.48.5")
	do(h, r)
	if got := f.hdr().Get("X-Real-Ip"); got != "173.245.48.5" || a.realIP != "173.245.48.5" {
		t.Fatalf("engine got %q, app got %q", got, a.realIP)
	}
	r = httptest.NewRequest("GET", "http://site.test/", nil) // no X-Real-Ip: the peer, as before
	r.RemoteAddr = "198.51.100.9:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	do(h, r)
	if got := f.hdr().Get("X-Real-Ip"); got != "198.51.100.9" || a.realIP != "" {
		t.Fatalf("engine got %q, app got %q", got, a.realIP)
	}
}

func TestTrustedProxiesValidation(t *testing.T) {
	ok := [][]string{{"173.245.48.0/20,2400:cb00::/32"}, {"10.0.0.1"}, {"2001:db8::1"}, {" 10.0.0.0/8 ", ""},
		{"2001::/16"}}
	for _, v := range ok {
		cfg := CreateConfig()
		cfg.WafURL = "http://waf"
		cfg.TrustedProxies = v
		if _, err := New(context.Background(), &app{}, cfg, "test@file"); err != nil {
			t.Errorf("%v: %v", v, err)
		}
	}
	for _, v := range [][]string{{"10.0.0.0/33"}, {"not-an-ip"}, {"10.0.0.0/8,bad"}, {"10.0.0.0/8", "fe80::1%eth0"},
		{"0.0.0.0/0"}, {"::/0"}, {"10.0.0.0/7"}, {"2001::/15"}, {"[2001:db8::1]"}} {
		cfg := CreateConfig()
		cfg.WafURL = "http://waf"
		cfg.TrustedProxies = v
		if _, err := New(context.Background(), &app{}, cfg, "test@file"); err == nil ||
			!strings.Contains(err.Error(), "trustedProxies") {
			t.Errorf("%v: accepted (err=%v)", v, err)
		}
	}
	cfg := CreateConfig()
	cfg.WafURL = "http://waf"
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	for _, name := range []string{"waf-app@docker", "waf", "waf@filex"} {
		if _, err := New(context.Background(), &app{}, cfg, name); err == nil {
			t.Errorf("trustedProxies accepted on %s", name)
		}
	}
	cfg = CreateConfig()
	cfg.SettingsOnly = true
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	if _, err := New(context.Background(), &app{}, cfg, "test@file"); err == nil {
		t.Error("trustedProxies accepted on a settingsOnly instance")
	}
}
