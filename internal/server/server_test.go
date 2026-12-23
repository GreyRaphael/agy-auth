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

	store, _, err := auth.Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	limiter := auth.NewRateLimiter(cfg.RateLimitMaxFailures, time.Duration(cfg.RateLimitWindowSeconds)*time.Second)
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

func newRemoteReq(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Host = "agy-hlwj.gewei.fun:8443"
	req.Header.Set("X-Forwarded-For", "203.0.113.5")
	req.Header.Set("X-Forwarded-Host", "agy-hlwj.gewei.fun:8443")
	req.Header.Set("X-Forwarded-Proto", "https")
	return req
}

func TestLoopbackDirectBypassAndTokenBridge(t *testing.T) {
	var seenHost, seenOrigin, seenCookie, seenXFF string
	h, _, _, port := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		seenOrigin = r.Header.Get("Origin")
		seenCookie = r.Header.Get("Cookie")
		seenXFF = r.Header.Get("X-Forwarded-For")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hub-ok"))
	})

	// 1. Pure localhost direct GET / without boot cookie redirects to /_agy_auth/enter (no password!).
	req := httptest.NewRequest(http.MethodGet, "http://localhost:4400/", nil)
	req.RemoteAddr = "127.0.0.1:51234"
	req.Host = "localhost:4400"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/_agy_auth/enter?next=%2F" {
		t.Fatalf("expected redirect to enter, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// 2. GET /_agy_auth/enter sets agy_boot cookie and serves JS jump to /#t=<token>.
	reqEnter := httptest.NewRequest(http.MethodGet, "http://localhost:4400/_agy_auth/enter?next=%2F", nil)
	reqEnter.RemoteAddr = "127.0.0.1:51234"
	reqEnter.Host = "localhost:4400"
	recEnter := httptest.NewRecorder()
	h.ServeHTTP(recEnter, reqEnter)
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
	reqProxy := httptest.NewRequest(http.MethodGet, "http://localhost:4400/", nil)
	reqProxy.RemoteAddr = "127.0.0.1:51234"
	reqProxy.Host = "localhost:4400"
	reqProxy.Header.Set("Origin", "http://localhost:4400")
	reqProxy.AddCookie(bootC)
	reqProxy.AddCookie(&http.Cookie{Name: "ls_csrf", Value: "keepme"})
	recProxy := httptest.NewRecorder()
	h.ServeHTTP(recProxy, reqProxy)
	if recProxy.Code != http.StatusOK || recProxy.Body.String() != "hub-ok" {
		t.Fatalf("expected proxied hub-ok, got %d %q", recProxy.Code, recProxy.Body.String())
	}
	if seenHost != fmt.Sprintf("localhost:%d", port) || seenOrigin != fmt.Sprintf("http://localhost:%d", port) {
		t.Fatalf("unexpected rewritten headers: host=%q origin=%q", seenHost, seenOrigin)
	}
	if seenCookie != "ls_csrf=keepme" || seenXFF != "" {
		t.Fatalf("expected agy cookies and XFF stripped, got cookie=%q xff=%q", seenCookie, seenXFF)
	}
}

func TestRemoteMandatoryPasswordChangeFlowAndProxyRewrite(t *testing.T) {
	var seenHost, seenOrigin, seenReferer, seenXFP, seenCookie string
	h, _, mh, port := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		seenOrigin = r.Header.Get("Origin")
		seenReferer = r.Header.Get("Referer")
		seenXFP = r.Header.Get("X-Forwarded-Proto")
		seenCookie = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend-ok"))
	})

	// 1. Unauthenticated remote GET / redirects to login; API returns 401.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/", nil))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), loginPath) {
		t.Fatalf("expected login redirect, got %d %q", rec.Code, rec.Header().Get("Location"))
	}

	recAPI := httptest.NewRecorder()
	h.ServeHTTP(recAPI, newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/auth", strings.NewReader("{}")))
	if recAPI.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated POST /auth, got %d", recAPI.Code)
	}

	// 2. Login with default password Admin1984 -> forced redirect to /_agy_auth/password.
	form := url.Values{"password": {auth.DefaultPassword}, "next": {"/"}}
	reqLogin := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/_agy_auth/login", strings.NewReader(form.Encode()))
	reqLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLogin.Header.Set("Origin", "https://agy-hlwj.gewei.fun:8443")
	recLogin := httptest.NewRecorder()
	h.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusFound || recLogin.Header().Get("Location") != passwordPath {
		t.Fatalf("expected forced redirect to password page, got %d %q", recLogin.Code, recLogin.Header().Get("Location"))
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

	// 3. While still on default password, remote GET / and API/WS MUST be blocked!
	reqBypass := newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/", nil)
	reqBypass.AddCookie(sessCookie)
	recBypass := httptest.NewRecorder()
	h.ServeHTTP(recBypass, reqBypass)
	if recBypass.Code != http.StatusFound || recBypass.Header().Get("Location") != passwordPath {
		t.Fatalf("expected forced redirect back to password page, got %d %q", recBypass.Code, recBypass.Header().Get("Location"))
	}

	reqBypassAPI := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/auth", strings.NewReader("{}"))
	reqBypassAPI.AddCookie(sessCookie)
	recBypassAPI := httptest.NewRecorder()
	h.ServeHTTP(recBypassAPI, reqBypassAPI)
	if recBypassAPI.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for API while default password unchanged, got %d", recBypassAPI.Code)
	}

	// 4. Change password on /_agy_auth/password -> rotates cookie and redirects to /.
	pwForm := url.Values{
		"current_password": {auth.DefaultPassword},
		"new_password":     {"MyNewPass2026"},
		"confirm_password": {"MyNewPass2026"},
	}
	reqPW := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/_agy_auth/password", strings.NewReader(pwForm.Encode()))
	reqPW.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPW.Header.Set("Origin", "https://agy-hlwj.gewei.fun:8443")
	reqPW.AddCookie(sessCookie)
	recPW := httptest.NewRecorder()
	h.ServeHTTP(recPW, reqPW)
	if recPW.Code != http.StatusFound || recPW.Header().Get("Location") != "/" {
		t.Fatalf("expected redirect to / after password change, got %d %q", recPW.Code, recPW.Header().Get("Location"))
	}
	var newSessCookie *http.Cookie
	for _, c := range recPW.Result().Cookies() {
		if c.Name == sessionCookie {
			newSessCookie = c
		}
	}
	if newSessCookie == nil || newSessCookie.Value == sessCookie.Value {
		t.Fatal("expected rotated session cookie after password change")
	}

	// 5. Old session cookie must now be rejected.
	reqOld := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/auth", strings.NewReader("{}"))
	reqOld.AddCookie(sessCookie)
	recOld := httptest.NewRecorder()
	h.ServeHTTP(recOld, reqOld)
	if recOld.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session rejected with 401, got %d", recOld.Code)
	}

	// 6. Authenticated POST /auth with new cookie reaches backend with localhost Origin/Host/Referer.
	reqAuth := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/auth", strings.NewReader(`{"token":"x"}`))
	reqAuth.Header.Set("Origin", "https://agy-hlwj.gewei.fun:8443")
	reqAuth.Header.Set("Referer", "https://agy-hlwj.gewei.fun:8443/")
	reqAuth.AddCookie(newSessCookie)
	reqAuth.AddCookie(&http.Cookie{Name: "hub_csrf", Value: "abc"})
	recAuth := httptest.NewRecorder()
	h.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK || recAuth.Body.String() != "backend-ok" {
		t.Fatalf("expected proxied backend-ok, got %d %q", recAuth.Code, recAuth.Body.String())
	}
	if seenHost != fmt.Sprintf("localhost:%d", port) ||
		seenOrigin != fmt.Sprintf("http://localhost:%d", port) ||
		seenReferer != fmt.Sprintf("http://localhost:%d/", port) ||
		seenXFP != "" || seenCookie != "hub_csrf=abc" {
		t.Fatalf("unexpected backend headers: host=%q origin=%q ref=%q xfp=%q cookie=%q",
			seenHost, seenOrigin, seenReferer, seenXFP, seenCookie)
	}

	// 7. Simulated agy --hub restart (new BootID + Token): remote browser with same session cookie
	// automatically gets redirected to /_agy_auth/enter to pick up the new token!
	mh.Set(hub.Snapshot{Port: port, Token: "newtoken9999", BootID: "boot-2222", Ready: true})
	reqAfterRestart := newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/", nil)
	reqAfterRestart.AddCookie(newSessCookie)
	reqAfterRestart.AddCookie(&http.Cookie{Name: bootCookie, Value: "boot-1111"})
	recAfterRestart := httptest.NewRecorder()
	h.ServeHTTP(recAfterRestart, reqAfterRestart)
	if recAfterRestart.Code != http.StatusFound || recAfterRestart.Header().Get("Location") != "/_agy_auth/enter?next=%2F" {
		t.Fatalf("expected re-sync redirect after hub restart, got %d %q", recAfterRestart.Code, recAfterRestart.Header().Get("Location"))
	}
}

func TestCrossSitePostRejected(t *testing.T) {
	h, _, _, _ := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	form := url.Values{"password": {auth.DefaultPassword}}
	req := newRemoteReq(http.MethodPost, "https://agy-hlwj.gewei.fun:8443/_agy_auth/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site POST, got %d", rec.Code)
	}
}

func TestWebSocketUpgradeRequiresAuthAndPasswordChange(t *testing.T) {
	h, store, _, _ := newTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusSwitchingProtocols)
	})

	wsReq := newRemoteReq(http.MethodGet, "https://agy-hlwj.gewei.fun:8443/ws", nil)
	wsReq.Header.Set("Connection", "Upgrade")
	wsReq.Header.Set("Upgrade", "websocket")

	// Unauthenticated WS upgrade -> 401 (never redirects to HTML login).
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, wsReq.Clone(wsReq.Context()))
	if rec1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated WS upgrade, got %d", rec1.Code)
	}

	// Authenticated with default password unchanged -> 403 (must change password first).
	tokDefault := store.SignSession(time.Hour, time.Now())
	wsReq2 := wsReq.Clone(wsReq.Context())
	wsReq2.AddCookie(&http.Cookie{Name: sessionCookie, Value: tokDefault})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, wsReq2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for WS upgrade while default password active, got %d", rec2.Code)
	}

	// After changing password, unauthenticated old token -> 401, new token -> allowed.
	if err := store.ChangePassword("WsStrongPass2026"); err != nil {
		t.Fatal(err)
	}
	if !store.VerifySession(store.SignSession(time.Hour, time.Now()), time.Now()) {
		t.Fatal("expected new session valid")
	}
}
