// SPDX-License-Identifier: Apache-2.0
// Package plugin is a Traefik middleware that asks an OWASP ModSecurity-CRS container whether a request may
// pass. Every request is inspected - there is no header that skips inspection (WebSocket handshakes included).
package plugin

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Config of the middleware.
type Config struct {
	WafURL        string `json:"wafUrl,omitempty"`        // e.g. http://waf:8080 (required)
	TimeoutMillis int64  `json:"timeoutMillis,omitempty"` // WAF answer timeout, default 2000
	MaxBodyBytes  int64  `json:"maxBodyBytes,omitempty"`  // larger bodies get 413 without asking the WAF, default 10 MB
	FailOpen      bool   `json:"failOpen,omitempty"`      // WAF unreachable: true = let the request through, false = errorStatus
	ErrorStatus   int    `json:"errorStatus,omitempty"`   // status when the WAF is unreachable and failOpen is false, default 502
	// SkipStaticFiles is the user's choice (default off): when on, plain GET/HEAD requests for files with one of
	// StaticExtensions - no query string, no body - go straight to the app without asking the WAF.
	SkipStaticFiles  bool     `json:"skipStaticFiles,omitempty"`
	StaticExtensions []string `json:"staticExtensions,omitempty"`
}

// Defaults shared by CreateConfig and New (New also uses them when a value is missing or out of range).
const (
	defaultTimeoutMillis = 2000
	defaultMaxBodyBytes  = 10 << 20 // larger request bodies get 413
	defaultErrorStatus   = http.StatusBadGateway
	maxWAFAnswerBytes    = 64 << 10 // body of a WAF answer that is passed on / drained
	keepAlive            = 30 * time.Second
	idleConnTimeout      = 90 * time.Second
	maxIdleConns         = 200
)

// defaultStaticExtensions is used when skipStaticFiles is on and staticExtensions is empty.
var defaultStaticExtensions = []string{".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif",
	".svg", ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".ogg", ".wav"}

// CreateConfig returns the default configuration.
func CreateConfig() *Config {
	return &Config{TimeoutMillis: defaultTimeoutMillis, MaxBodyBytes: defaultMaxBodyBytes, ErrorStatus: defaultErrorStatus}
}

// OpenWAF is the middleware.
type OpenWAF struct {
	next    http.Handler
	name    string
	waf     string
	maxBody int64
	open    bool
	status  int
	client  *http.Client
	logger  *log.Logger
	static  map[string]bool // nil = inspect everything
}

// hop-by-hop headers (RFC 9110 7.6.1) and headers that only make sense between client and proxy: never sent to the WAF
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Expect"}

// New creates the middleware.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config.WafURL == "" {
		return nil, fmt.Errorf("openwaf: wafUrl is required")
	}
	timeout := time.Duration(config.TimeoutMillis) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultTimeoutMillis * time.Millisecond
	}
	maxBody := config.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	status := config.ErrorStatus
	if status < 400 || status > 599 {
		status = defaultErrorStatus
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: keepAlive}
	transport := &http.Transport{
		// a closure, not the method value dialer.DialContext: Traefik's Yaegi interpreter cannot convert method values
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:          maxIdleConns,
		MaxIdleConnsPerHost:   maxIdleConns,
		IdleConnTimeout:       idleConnTimeout,
		ResponseHeaderTimeout: timeout,
		DisableCompression:    true,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // a redirect from the WAF is an answer, not something to follow
		},
	}
	var static map[string]bool
	if config.SkipStaticFiles {
		exts := config.StaticExtensions
		if len(exts) == 0 {
			exts = defaultStaticExtensions
		}
		static = make(map[string]bool, len(exts))
		for _, e := range exts {
			e = strings.ToLower(strings.TrimSpace(e))
			if e == "" {
				continue
			}
			if !strings.HasPrefix(e, ".") {
				e = "." + e
			}
			static[e] = true
		}
	}
	return &OpenWAF{next: next, name: name, waf: strings.TrimRight(config.WafURL, "/"), maxBody: maxBody, open: config.FailOpen,
		status: status, client: client, logger: log.New(os.Stdout, "openwaf: ", log.LstdFlags), static: static}, nil
}

// ServeHTTP asks the WAF about every request (method, URI, Host, headers without hop-by-hop headers, body) and
// passes it to the next handler only when the WAF allows it. A WAF answer >= 400 is returned to the client; an
// unreachable WAF gives errorStatus, or passes the request when failOpen is set.
func (a *OpenWAF) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if a.static != nil && a.isStatic(req) {
		a.next.ServeHTTP(rw, req)
		return
	}
	// 1. read the body once (bounded), so it can go to the WAF and then to the app
	if req.ContentLength > a.maxBody {
		http.Error(rw, "Request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		b, err := io.ReadAll(io.LimitReader(req.Body, a.maxBody+1))
		_ = req.Body.Close()
		if err != nil {
			http.Error(rw, "Bad request body", http.StatusBadRequest)
			return
		}
		if int64(len(b)) > a.maxBody {
			http.Error(rw, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		body = b
	}
	restore := func() {
		req.Body = io.NopCloser(bytes.NewReader(body))
		if body == nil {
			req.Body = http.NoBody
		}
	}

	// 2. ask the WAF with the same method, URI, Host, headers (minus hop-by-hop) and body
	wreq, err := http.NewRequestWithContext(req.Context(), req.Method, a.waf+req.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		a.unreachable(rw, req, restore, err)
		return
	}
	wreq.Host = req.Host
	wreq.ContentLength = int64(len(body))
	wreq.Header = cleanHeaders(req.Header)
	if wreq.Header.Get("X-Real-Ip") == "" {
		if host, _, e := net.SplitHostPort(req.RemoteAddr); e == nil {
			wreq.Header.Set("X-Real-Ip", host)
		}
	}
	resp, err := a.client.Do(wreq)
	if err != nil {
		a.unreachable(rw, req, restore, err)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// 3. 4xx/5xx from the WAF = blocked: answer with the WAF's status and (short) body
	if resp.StatusCode >= 400 {
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			rw.Header().Set("Content-Type", ct)
		}
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			rw.Header().Set("Retry-After", ra)
		}
		rw.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(rw, io.LimitReader(resp.Body, maxWAFAnswerBytes))
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWAFAnswerBytes)) // keep the connection reusable

	// 4. allowed: pass the original request (body restored; WebSocket upgrade continues normally)
	restore()
	a.next.ServeHTTP(rw, req)
}

// isStatic: GET/HEAD, no query string, no body, and the last path segment ends in a configured extension.
func (a *OpenWAF) isStatic(req *http.Request) bool {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	if req.URL.RawQuery != "" || req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		return false
	}
	p := req.URL.Path
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	i := strings.LastIndex(p, ".")
	if i < 0 {
		return false
	}
	return a.static[strings.ToLower(p[i:])]
}

func (a *OpenWAF) unreachable(rw http.ResponseWriter, req *http.Request, restore func(), err error) {
	mode := "blocking"
	if a.open {
		mode = "fail open"
	}
	a.logger.Printf("[%s] WAF unreachable (%s): %v", a.name, mode, err)
	if a.open {
		restore()
		a.next.ServeHTTP(rw, req)
		return
	}
	http.Error(rw, http.StatusText(a.status), a.status)
}

// cleanHeaders copies the request headers without hop-by-hop headers and without headers named in Connection.
func cleanHeaders(in http.Header) http.Header {
	out := make(http.Header, len(in))
	for k, v := range in {
		vv := make([]string, len(v))
		copy(vv, v)
		out[k] = vv
	}
	for _, c := range in.Values("Connection") {
		for _, f := range strings.Split(c, ",") {
			if f = strings.TrimSpace(f); f != "" {
				out.Del(f)
			}
		}
	}
	for _, h := range hopHeaders {
		out.Del(h)
	}
	return out
}
