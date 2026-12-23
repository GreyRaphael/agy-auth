package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GreyRaphael/agy-auth/internal/auth"
	"github.com/GreyRaphael/agy-auth/internal/config"
	"github.com/GreyRaphael/agy-auth/internal/hub"
)

type mockHub struct {
	mu   sync.RWMutex
	snap hub.Snapshot
}

func (m *mockHub) State() hub.Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snap
}

func (m *mockHub) Set(s hub.Snapshot) {
	m.mu.Lock()
	m.snap = s
	m.mu.Unlock()
}

func newTestEnv(t *testing.T, backendHandler http.HandlerFunc) (*Handler, *auth.Store, *mockHub, int) {
	t.Helper()
	backend := httptest.NewServer(backendHandler)
	t.Cleanup(backend.Close)
	port := backend.Listener.Addr().(*net.TCPAddr).Port

	store, err := auth.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	limiter := auth.NewRateLimiter(5, 60*time.Second)
	mh := &mockHub{
		snap: hub.Snapshot{
			Port:   port,
			Token:  "0ae7674fdca18828eabcb8e01cb66856",
			BootID: "boot-1111",
			Ready:  true,
		},
	}
	return New(cfg, store, limiter, mh), store, mh, port
}

func newLocalReq(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = "127.0.0.1:51234"
	req.Host = "localhost:4400"
	return req
}

func newRemoteReq(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Host = "agy-hlwj.gewei.fun:8443"
	req.Header.Set("X-Forwarded-For", "203.0.113.5")
	req.Header.Set("X-Forwarded-Host", "agy-hlwj.gewei.fun:8443")
	req.Header.Set("X-Forwarded-Proto", "https")
	return req
}

func TestFailClosedWhenUnconfiguredAndLocalOnlyAdmin(t *testing.T) {
	h, _, _, _ := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Remote GET / returns 503 unconfigured page.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "尚未设置远程访问密码") {
		t.Fatalf("expected 503 unconfigured page, got %d %q", rec.Code, rec.Body.String())
	}

	// Remote API & WS upgrade return 403.
	recAPI := httptest.NewRecorder()
	h.ServeHTTP(recAPI, newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/auth", strings.NewReader("{}")))
	if recAPI.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unconfigured remote API, got %d", recAPI.Code)
	}

	wsReq := newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/ws", nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	recWS := httptest.NewRecorder()
	h.ServeHTTP(recWS, wsReq)
	if recWS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unconfigured remote WS, got %d", recWS.Code)
	}

	// Remote access to /agy-auth/password, /revoke, /clear must always be rejected with 403.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, passwordPath},
		{http.MethodPost, passwordPath},
		{http.MethodPost, revokePath},
		{http.MethodPost, clearPath},
	} {
		recAdmin := httptest.NewRecorder()
		h.ServeHTTP(recAdmin, newRemoteReq(tc.method, "https://agy-hlwj.gewei.fun:8443"+tc.path, nil))
		if recAdmin.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for remote %s %s, got %d", tc.method, tc.path, recAdmin.Code)
		}
	}
}

func TestLoopbackDirectBypassAndTokenBridge(t *testing.T) {
	var seenMu sync.Mutex
	var seenHost, seenOrigin, seenCookie, seenXFF string
	h, _, _, port := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		seenMu.Lock()
		seenHost = r.Host
		seenOrigin = r.Header.Get("Origin")
		seenCookie = r.Header.Get("Cookie")
		seenXFF = r.Header.Get("X-Forwarded-For")
		seenMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hub-ok"))
	})

	// 1. Pure localhost direct GET / without boot cookie redirects to /agy-auth/enter (even when unconfigured!).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newLocalReq(http.MethodGet, "http://localhost:4400/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/agy-auth/enter?next=%2F" {
		t.Fatalf("expected redirect to enter, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 2. GET /agy-auth/enter sets agy_boot cookie and serves JS jump to /#t=<token>.
	recEnter := httptest.NewRecorder()
	h.ServeHTTP(recEnter, newLocalReq(http.MethodGet, "http://localhost:4400/agy-auth/enter?next=%2F", nil))
	if recEnter.Code != http.StatusOK || !strings.Contains(recEnter.Body.String(), "/#t=0ae7674fdca18828eabcb8e01cb66856") {
		t.Fatalf("unexpected enter response: %d %q", recEnter.Code, recEnter.Body.String())
	}
	var bootC *http.Cookie
	for _, c := range recEnter.Result().Cookies() {
		if c.Name == bootCookie {
			bootC = c
		}
	}
	if bootC == nil || bootC.Value != "boot-1111" {
		t.Fatalf("expected boot cookie boot-1111, got %+v", bootC)
	}

	// 3. Subsequent GET / with boot cookie proxies cleanly and strips agy_boot cookie.
	reqProxy := newLocalReq(http.MethodGet, "http://localhost:4400/", nil)
	reqProxy.Header.Set("Origin", "http://localhost:4400")
	reqProxy.AddCookie(bootC)
	reqProxy.AddCookie(&http.Cookie{Name: "ls_csrf", Value: "keepme"})
	recProxy := httptest.NewRecorder()
	h.ServeHTTP(recProxy, reqProxy)
	if recProxy.Code != http.StatusOK || recProxy.Body.String() != "hub-ok" {
		t.Fatalf("expected proxied hub-ok, got %d %q", recProxy.Code, recProxy.Body.String())
	}
	seenMu.Lock()
	gotHost, gotOrigin, gotCookie, gotXFF := seenHost, seenOrigin, seenCookie, seenXFF
	seenMu.Unlock()
	if gotHost != fmt.Sprintf("localhost:%d", port) || gotOrigin != fmt.Sprintf("http://localhost:%d", port) {
		t.Fatalf("unexpected rewritten headers: host=%q origin=%q", gotHost, gotOrigin)
	}
	if gotCookie != "ls_csrf=keepme" || gotXFF != "" {
		t.Fatalf("expected agy cookies and XFF stripped, got cookie=%q xff=%q", gotCookie, gotXFF)
	}
}

func TestLocalSetPasswordRemoteLoginProxyAndClear(t *testing.T) {
	var seenMu sync.Mutex
	var seenHost, seenOrigin, seenReferer, seenXFP, seenCookie string
	h, _, mh, port := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		seenMu.Lock()
		seenHost = r.Host
		seenOrigin = r.Header.Get("Origin")
		seenReferer = r.Header.Get("Referer")
		seenXFP = r.Header.Get("X-Forwarded-Proto")
		seenCookie = r.Header.Get("Cookie")
		seenMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend-ok"))
	})

	// 1. Configure remote password from localhost management page.
	pwForm := url.Values{"new_password": {"MyNewPass2026"}, "confirm_password": {"MyNewPass2026"}}
	reqSet := newLocalReq(http.MethodPost, "http://localhost:4400/agy-auth/password", strings.NewReader(pwForm.Encode()))
	reqSet.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSet.Header.Set("Origin", "http://localhost:4400")
	recSet := httptest.NewRecorder()
	h.ServeHTTP(recSet, reqSet)
	if recSet.Code != http.StatusFound || recSet.Header().Get("Location") != passwordPath+"?notice=saved" {
		t.Fatalf("expected redirect to saved notice, got %d %q", recSet.Code, recSet.Header().Get("Location"))
	}

	// 2. Unauthenticated remote GET / redirects to login; API & WS return 401.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/", nil))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), loginPath) {
		t.Fatalf("expected login redirect, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	wsReq := newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/ws", nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")
	recWS := httptest.NewRecorder()
	h.ServeHTTP(recWS, wsReq)
	if recWS.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated remote WS, got %d", recWS.Code)
	}

	// 3. Remote login with configured password -> issues Secure+HttpOnly cookie and redirects to /.
	loginForm := url.Values{"password": {"MyNewPass2026"}, "next": {"/"}}
	reqLogin := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/agy-auth/login", strings.NewReader(loginForm.Encode()))
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLogin.Header.Set("Origin", "https://agy-hlwj.gewei.fun:8443")
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusFound || recLogin.Header().Get("Location") != "/" {
		t.Fatalf("expected redirect to /, got %d %q", recLogin.Code, recLogin.Header().Get("Location"))
	}
	var sessCookie *http.Cookie
	for _, c := range recLogin.Result().Cookies() {
		if c.Name == sessionCookie {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.Secure || !sessCookie.HttpOnly {
		t.Fatalf("expected Secure+HttpOnly session cookie, got %+v", sessCookie)
	}

	// 4. Authenticated POST /auth reaches backend with rewritten localhost headers.
	reqAuth := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/auth", strings.NewReader(`{"token":"x"}`))
	reqAuth.Header.Set("Origin", "https://agy-hlwj.gewei.fun:8443")
	reqAuth.Header.Set("Referer", "https://agy-hlwj.gewei.fun:8443/")
	reqAuth.AddCookie(sessCookie)
	reqAuth.AddCookie(&http.Cookie{Name: "hub_csrf", Value: "abc"})
	recAuth := httptest.NewRecorder()
	h.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK || recAuth.Body.String() != "backend-ok" {
		t.Fatalf("expected proxied backend-ok, got %d %q", recAuth.Code, recAuth.Body.String())
	}
	seenMu.Lock()
	gotHost, gotOrigin, gotReferer, gotXFP, gotCookie := seenHost, seenOrigin, seenReferer, seenXFP, seenCookie
	seenMu.Unlock()
	if gotHost != fmt.Sprintf("localhost:%d", port) ||
		gotOrigin != fmt.Sprintf("http://localhost:%d", port) ||
		gotReferer != fmt.Sprintf("http://localhost:%d/", port) ||
		gotXFP != "" || gotCookie != "hub_csrf=abc" {
		t.Fatalf("unexpected backend headers: host=%q origin=%q ref=%q xfp=%q cookie=%q",
			gotHost, gotOrigin, gotReferer, gotXFP, gotCookie)
	}

	// 5. After hub restart (new BootID), existing session cookie re-syncs automatically via /agy-auth/enter.
	mh.Set(hub.Snapshot{Port: port, Token: "newtoken9999", BootID: "boot-2222", Ready: true})
	reqRestart := newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/", nil)
	reqRestart.AddCookie(sessCookie)
	reqRestart.AddCookie(&http.Cookie{Name: bootCookie, Value: "boot-1111"})
	recRestart := httptest.NewRecorder()
	h.ServeHTTP(recRestart, reqRestart)
	if recRestart.Code != http.StatusFound || recRestart.Header().Get("Location") != "/agy-auth/enter?next=%2F" {
		t.Fatalf("expected re-sync redirect after restart, got %d %q", recRestart.Code, recRestart.Header().Get("Location"))
	}

	// 6. Local revoke immediately invalidates the remote session cookie.
	reqRevoke := newLocalReq(http.MethodPost, "http://localhost:4400/agy-auth/revoke", nil)
	reqRevoke.Header.Set("Origin", "http://localhost:4400")
	recRevoke := httptest.NewRecorder()
	h.ServeHTTP(recRevoke, reqRevoke)
	if recRevoke.Code != http.StatusFound {
		t.Fatalf("expected 302 from local revoke, got %d", recRevoke.Code)
	}
	reqAfterRevoke := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/auth", strings.NewReader("{}"))
	reqAfterRevoke.AddCookie(sessCookie)
	recAfterRevoke := httptest.NewRecorder()
	h.ServeHTTP(recAfterRevoke, reqAfterRevoke)
	if recAfterRevoke.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoke, got %d", recAfterRevoke.Code)
	}

	// 7. Local clear disables remote access completely (503).
	reqClear := newLocalReq(http.MethodPost, "http://localhost:4400/agy-auth/clear", nil)
	reqClear.Header.Set("Origin", "http://localhost:4400")
	recClear := httptest.NewRecorder()
	h.ServeHTTP(recClear, reqClear)
	if recClear.Code != http.StatusFound {
		t.Fatalf("expected 302 from local clear, got %d", recClear.Code)
	}
	recAfterClear := httptest.NewRecorder()
	h.ServeHTTP(recAfterClear, newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/", nil))
	if recAfterClear.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after clearing password, got %d", recAfterClear.Code)
	}
}

func TestCrossSitePostRejected(t *testing.T) {
	h, store, _, _ := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if err := store.SetPassword("StrongPass2026"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"password": {"StrongPass2026"}}
	req := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/agy-auth/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site POST, got %d", rec.Code)
	}
}

func TestAuthPrefixIndexUnknownAndStrictLoopback(t *testing.T) {
	h, _, _, _ := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("upstream hub should not be called for %s", r.URL.Path)
	})

	// /agy-auth and /agy-auth/ redirect to password on localhost, login on remote.
	for _, p := range []string{"/agy-auth", "/agy-auth/"} {
		recLocal := httptest.NewRecorder()
		h.ServeHTTP(recLocal, newLocalReq(http.MethodGet, "http://localhost:4400"+p, nil))
		if recLocal.Code != http.StatusFound || recLocal.Header().Get("Location") != passwordPath {
			t.Fatalf("local %s expected redirect to %s, got %d %q", p, passwordPath, recLocal.Code, recLocal.Header().Get("Location"))
		}

		recRemote := httptest.NewRecorder()
		h.ServeHTTP(recRemote, newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443"+p, nil))
		if recRemote.Code != http.StatusFound || recRemote.Header().Get("Location") != loginPath {
			t.Fatalf("remote %s expected redirect to %s, got %d %q", p, loginPath, recRemote.Code, recRemote.Header().Get("Location"))
		}
	}

	// Unknown /agy-auth/* paths return 404 instead of leaking to upstream.
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, newLocalReq(http.MethodGet, "http://localhost:4400/agy-auth/unknown", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown auth subpath, got %d", rec404.Code)
	}

	// Any forwarding header disqualifies pure loopback, even with loopback X-Forwarded-For.
	proxiedLocal := newLocalReq(http.MethodGet, "http://localhost:4400/agy-auth/password", nil)
	proxiedLocal.Header.Set("X-Forwarded-For", "127.0.0.1")
	if IsPureLoopback(proxiedLocal) {
		t.Fatal("expected request with X-Forwarded-For not to qualify as pure loopback")
	}
	recDenied := httptest.NewRecorder()
	h.ServeHTTP(recDenied, proxiedLocal)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for proxied local password access, got %d", recDenied.Code)
	}
}
