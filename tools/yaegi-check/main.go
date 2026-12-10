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
		args := []reflect.Value{reflect.ValueOf(context.Background()), reflect.ValueOf(next), cfg, reflect.ValueOf("check")}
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

	// the engine key goes to the engine with the app's settings; a client's forged key does not
	eng.take()
	key := "yaegi-check-engine-key-0123456789abcdef"
	chain = mk(wrap(mk(app, map[string]interface{}{"WafURL": eng.srv.URL, "EngineKey": key})), settings)
	code = run(chain, "/")
	eng.mu.Lock()
	keys := eng.keys
	eng.mu.Unlock()
	calls, modes = eng.take()
	check("engineKey sent with the app's settings", code == 200 && calls == 1 && modes[0] == "monitor" &&
		len(keys) == 1 && keys[0] == key, fmt.Sprintf("code=%d calls=%d modes=%v keys=%d", code, calls, modes, len(keys)))

	// fail open marks the request: the next inspecting instance neither asks the engine again nor answers 502
	down := map[string]interface{}{"WafURL": "http://127.0.0.1:1", "FailOpen": true}
	chain = mk(wrap(mk(app, map[string]interface{}{"WafURL": "http://127.0.0.1:1"})), down)
	code = run(chain, "/")
	check("fail open, then another inspecting instance: passed on", code == 200, fmt.Sprintf("code=%d", code))

	check("app reached by every allowed request", reached == 6, fmt.Sprintf("reached=%d", reached))
	if failed > 0 {
		os.Exit(1)
	}
}
