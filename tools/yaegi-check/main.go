// SPDX-License-Identifier: Apache-2.0

// Command yaegi-check runs the plugin in Traefik's interpreter (Yaegi), the way Traefik loads it, and checks the
// paths that native `go test` cannot see: chains of two instances, the request-context state between them, the
// per-app settings sent to the engine. Yaegi panics on some valid Go (seen: comma-ok assertions, tuple assignment
// with an untyped nil), so every behaviour that crosses instances is exercised here.
//
// Usage: go run . GOPATH   (GOPATH/src/github.com/zeeemughal/openwaf-traefik/plugin = the plugin; see run.sh)
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/traefik/yaegi/interp"
	"github.com/traefik/yaegi/stdlib"
)

type engine struct {
	mu    sync.Mutex
	calls int
	modes []string
	keys  []string
	srv   *httptest.Server
}

func newEngine() *engine {
	e := &engine{}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.calls++
		e.modes = append(e.modes, r.Header.Get("X-Openwaf-Mode"))
		e.keys = append(e.keys, r.Header.Get("X-Openwaf-Key"))
		e.mu.Unlock()
		w.Header().Set("X-OpenWAF-Labels-Relax", "1")
		if strings.Contains(r.URL.RawQuery, "attack") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	return e
}

func (e *engine) take() (int, []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	calls, modes := e.calls, e.modes
	e.calls, e.modes, e.keys = 0, nil, nil
	return calls, modes
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: yaegi-check GOPATH")
		os.Exit(2)
	}
	i := interp.New(interp.Options{GoPath: os.Args[1]})
	if err := i.Use(stdlib.Symbols); err != nil {
		panic(err)
	}
	if _, err := i.Eval(`import "github.com/zeeemughal/openwaf-traefik/plugin"`); err != nil {
		panic(err)
	}
	fnNew, err := i.Eval("plugin.New")
	if err != nil {
		panic(err)
	}
	fnCfg, err := i.Eval("plugin.CreateConfig")
	if err != nil {
		panic(err)
	}
	eng := newEngine()
	defer eng.srv.Close()

	mk := func(next http.Handler, set map[string]interface{}) http.Handler {
		cfg := fnCfg.Call(nil)[0]
		for k, v := range set {
			cfg.Elem().FieldByName(k).Set(reflect.ValueOf(v))
		}
		args := []reflect.Value{reflect.ValueOf(context.Background()), reflect.ValueOf(next), cfg, reflect.ValueOf("check@file")}
		out := fnNew.Call(args)
		if !out[1].IsNil() {
			panic(out[1].Interface())
		}
		return out[0].Interface().(http.Handler)
	}
	// Traefik wraps every middleware (observability) and adds its own context values between them
	wrap := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), struct{ k int }{1}, "traefik")))
		})
	}
	reached := 0
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-openwaf-") {
				panic("client header reached the app: " + k)
			}
		}
		reached++
		w.WriteHeader(http.StatusOK)
	})
	inspector := map[string]interface{}{"WafURL": eng.srv.URL}
	settings := map[string]interface{}{"SettingsOnly": true, "Mode": "monitor", "SkipStaticFiles": true}

	failed := 0
	check := func(name string, ok bool, detail string) {
		if ok {
			fmt.Println("PASS", name)
			return
		}
		failed++
		fmt.Println("FAIL", name+": "+detail)
	}
	run := func(chain http.Handler, path string) int {
		req := httptest.NewRequest(http.MethodGet, "http://site.test"+path, nil)
		req.Header.Set("X-OpenWAF-Mode", "off") // spoofed: must never reach the engine or the app
		rec := httptest.NewRecorder()
		chain.ServeHTTP(rec, req)
		return rec.Code
	}

	chain := mk(wrap(mk(app, inspector)), settings)
	code := run(chain, "/")
	calls, modes := eng.take()
	check("settings instance -> inspector: one engine call with the app's mode", code == 200 && calls == 1 &&
		modes[0] == "monitor", fmt.Sprintf("code=%d calls=%d modes=%v", code, calls, modes))
	code = run(chain, "/a.css")
	calls, _ = eng.take()
	check("static skip from a settings instance after the engine's consent", code == 200 && calls == 0,
		fmt.Sprintf("code=%d calls=%d", code, calls))
	code = run(chain, "/?q=attack")
	check("the engine still blocks", code == 403, fmt.Sprintf("code=%d", code))
	eng.take()

	chain = mk(wrap(mk(app, settings)), inspector)
	code = run(chain, "/")
	calls, modes = eng.take()
	check("inspector -> settings instance: one engine call, settings not applied", code == 200 && calls == 1 &&
		modes[0] == "", fmt.Sprintf("code=%d calls=%d modes=%v", code, calls, modes))

	chain = mk(wrap(mk(app, inspector)), inspector)
	code = run(chain, "/")
	calls, modes = eng.take()
	check("inspector -> inspector: one engine call, no spoofed header", code == 200 && calls == 1 && modes[0] == "",
		fmt.Sprintf("code=%d calls=%d modes=%v", code, calls, modes))
	code = run(chain, "/?q=attack")
	check("inspector -> inspector: blocked", code == 403, fmt.Sprintf("code=%d", code))

	// the engine key comes from engineKeyFile (os.Stat / os.Open in Yaegi), goes to the engine with the app's
	// settings, and a rewritten file is picked up; a client's forged key never reaches the engine
	eng.take()
	dir, err := os.MkdirTemp("", "yaegi-key")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	keyFile := dir + "/engine-key"
	writeKey := func(key string, stamp time.Time) {
		if err := os.WriteFile(keyFile+".tmp", []byte(key+"\n"), 0o600); err != nil {
			panic(err)
		}
		if err := os.Chtimes(keyFile+".tmp", stamp, stamp); err != nil {
			panic(err)
		}
		if err := os.Rename(keyFile+".tmp", keyFile); err != nil {
			panic(err)
		}
	}
	key := "yaegi-check-engine-key-0123456789abcdef"
	writeKey(key, time.Now().Add(-time.Hour))
	keyed := map[string]interface{}{"WafURL": eng.srv.URL, "EngineKeyFile": keyFile}
	chain = mk(wrap(mk(app, keyed)), settings)
	code = run(chain, "/")
	eng.mu.Lock()
	keys := eng.keys
	eng.mu.Unlock()
	calls, modes = eng.take()
	check("engineKeyFile: key sent with the app's settings", code == 200 && calls == 1 && modes[0] == "monitor" &&
		len(keys) == 1 && keys[0] == key, fmt.Sprintf("code=%d calls=%d modes=%v keys=%d", code, calls, modes, len(keys)))
	key2 := "yaegi-check-rotated-key-0123456789abcdef"
	writeKey(key2, time.Now().Add(-time.Minute))
	time.Sleep(2100 * time.Millisecond) // the plugin's check interval
	code = run(chain, "/")
	eng.mu.Lock()
	keys = eng.keys
	eng.mu.Unlock()
	eng.take()
	check("engineKeyFile: a rotated key is picked up", code == 200 && len(keys) == 1 && keys[0] == key2,
		fmt.Sprintf("code=%d keys=%d", code, len(keys)))

	// the engine refuses the key (511): errorStatus, or passed on with failOpen - never the engine's answer
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("relayed") == "" {
			w.Header().Set("X-OpenWAF-Engine-Auth", "refused")
		}
		w.WriteHeader(http.StatusNetworkAuthenticationRequired)
	}))
	defer refusing.Close()
	code = run(mk(app, map[string]interface{}{"WafURL": refusing.URL, "ErrorStatus": 503}), "/")
	check("engine refused the key: errorStatus", code == 503, fmt.Sprintf("code=%d", code))
	code = run(mk(app, map[string]interface{}{"WafURL": refusing.URL, "FailOpen": true}), "/")
	check("engine refused the key: failOpen passes", code == 200, fmt.Sprintf("code=%d", code))
	code = run(mk(app, map[string]interface{}{"WafURL": refusing.URL, "FailOpen": true}), "/?relayed=1")
	check("a 511 without the gate's header is a block, also with failOpen", code == 511, fmt.Sprintf("code=%d", code))

	// fail open marks the request: the next inspecting instance neither asks the engine again nor answers 502
	down := map[string]interface{}{"WafURL": "http://127.0.0.1:1", "FailOpen": true}
	chain = mk(wrap(mk(app, map[string]interface{}{"WafURL": "http://127.0.0.1:1"})), down)
	code = run(chain, "/")
	check("fail open, then another inspecting instance: passed on", code == 200, fmt.Sprintf("code=%d", code))

	check("app reached by every allowed request", reached == 8, fmt.Sprintf("reached=%d", reached))

	// trustedProxies: the visitor from X-Forwarded-For behind a trusted proxy, for the engine and the app
	ipEngine := ""
	ipEng := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ipEngine = r.Header.Get("X-Real-Ip")
		w.WriteHeader(http.StatusOK)
	}))
	defer ipEng.Close()
	ipApp := ""
	seeIP := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ipApp = r.Header.Get("X-Real-Ip")
		w.WriteHeader(http.StatusOK)
	})
	proxied := mk(seeIP, map[string]interface{}{"WafURL": ipEng.URL,
		"TrustedProxies": []string{"173.245.48.0/20", "2400:cb00::/32"}})
	for _, c := range []struct{ peer, xff, want string }{
		{"173.245.48.5:4000", "10.9.9.9, 203.0.113.7", "203.0.113.7"},
		{"198.51.100.9:4000", "203.0.113.7", "198.51.100.9"},
		{"[2400:cb00::1]:4000", "2001:db8::7", "2001:db8::7"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://site.test/", nil)
		req.RemoteAddr = c.peer
		req.Header.Set("X-Forwarded-For", c.xff)
		req.Header.Set("X-Real-Ip", "192.0.2.1")
		rec := httptest.NewRecorder()
		proxied.ServeHTTP(rec, req)
		check("trustedProxies: peer "+c.peer+" -> "+c.want, rec.Code == 200 && ipEngine == c.want && ipApp == c.want,
			fmt.Sprintf("code=%d engine=%q app=%q", rec.Code, ipEngine, ipApp))
	}
	if failed > 0 {
		os.Exit(1)
	}
}
