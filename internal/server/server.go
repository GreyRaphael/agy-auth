package server

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/GreyRaphael/agy-auth/internal/auth"
	"github.com/GreyRaphael/agy-auth/internal/config"
	"github.com/GreyRaphael/agy-auth/internal/hub"
)

const (
	authPrefix      = "/_agy_auth"
	loginPath       = "/_agy_auth/login"
	passwordPath    = "/_agy_auth/password"
	enterPath       = "/_agy_auth/enter"
	logoutPath      = "/_agy_auth/logout"
	revokePath      = "/_agy_auth/revoke"
	sessionCookie   = "agy_auth"
	bootCookie      = "agy_boot"
	maxFormBodySize = 8 * 1024
)

// HubProvider exposes the current managed `agy --hub` port, token, and bootID.
type HubProvider interface {
	State() hub.Snapshot
}

// Handler implements the portable single-password gate, password management UI,
// seamless token bridge, and localhost-rewriting reverse proxy for `agy --hub`.
type Handler struct {
	cfg     config.Config
	store   *auth.Store
	limiter *auth.RateLimiter
	hub     HubProvider
	now     func() time.Time
	proxy   *httputil.ReverseProxy
}

// New constructs an http.Handler ready to serve agy-auth.
func New(cfg config.Config, store *auth.Store, limiter *auth.RateLimiter, hubProvider HubProvider) *Handler {
	h := &Handler{
		cfg:     cfg,
		store:   store,
		limiter: limiter,
		hub:     hubProvider,
		now:     time.Now,
	}
	h.proxy = &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite:       h.rewriteProxyRequest,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "upstream agy --hub unavailable: "+err.Error(), http.StatusBadGateway)
		},
	}
	return h
}

func (h *Handler) rewriteProxyRequest(pr *httputil.ProxyRequest) {
	snap := h.hub.State()
	target := &url.URL{
		Scheme: "http",
		Host:   fmt.Sprintf("127.0.0.1:%d", snap.Port),
	}
	pr.SetURL(target)

	// Make agy --hub see a clean direct localhost request without reverse-proxy headers
	// or agy-auth's own cookies, so Caddy only needs a single `reverse_proxy` line.
	pr.Out.Header.Del("X-Forwarded-For")
	pr.Out.Header.Del("X-Forwarded-Host")
	pr.Out.Header.Del("X-Forwarded-Proto")
	pr.Out.Header.Del("Forwarded")

	localAuthority := fmt.Sprintf("localhost:%d", snap.Port)
	pr.Out.Host = localAuthority
	if pr.In.Header.Get("Origin") != "" {
		pr.Out.Header.Set("Origin", "http://"+localAuthority)
	}
	if pr.In.Header.Get("Referer") != "" {
		pr.Out.Header.Set("Referer", "http://"+localAuthority+"/")
	}

	stripAuthCookies(pr.Out)
}

func stripAuthCookies(req *http.Request) {
	raw := req.Header.Values("Cookie")
	if len(raw) == 0 {
		return
	}
	var kept []string
	for _, header := range raw {
		for _, part := range strings.Split(header, ";") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			name, _, ok := strings.Cut(trimmed, "=")
			if !ok {
				continue
			}
			if name == sessionCookie || name == bootCookie {
				continue
			}
			kept = append(kept, trimmed)
		}
	}
	if len(kept) == 0 {
		req.Header.Del("Cookie")
	} else {
		req.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case loginPath:
		h.handleLogin(w, r)
		return
	case passwordPath:
		h.handlePassword(w, r)
		return
	case enterPath:
		h.handleEnter(w, r)
		return
	case logoutPath:
		h.handleLogout(w, r)
		return
	case revokePath:
		h.handleRevoke(w, r)
		return
	}

	local := h.isLocalBypass(r)
	if !local {
		if !h.hasValidSession(r) {
			if isHTMLNavigation(r) {
				next := sanitizeNext(r.URL.RequestURI())
				redirect(w, loginPath+"?next="+url.QueryEscape(next))
				return
			}
			writeText(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if h.store.MustChangePassword() {
			if isHTMLNavigation(r) {
				redirect(w, passwordPath)
				return
			}
			writeText(w, http.StatusForbidden, "password change required")
			return
		}
	}

	snap := h.hub.State()
	if !snap.Ready || snap.Port <= 0 {
		if isHTMLNavigation(r) {
			writeHTML(w, http.StatusServiceUnavailable, renderStartingHTML())
			return
		}
		writeText(w, http.StatusServiceUnavailable, "agy --hub is starting")
		return
	}

	// For top-level HTML page loads whose browser hasn't synced the current hub BootID yet,
	// redirect to /_agy_auth/enter (a distinct path) so location.replace("/#t=...") performs
	// a full navigation instead of a same-document hash change.
	if r.Method == http.MethodGet && isHTMLNavigation(r) && !isUpgradeRequest(r) {
		if c, err := r.Cookie(bootCookie); err != nil || c.Value != snap.BootID {
			next := sanitizeNext(r.URL.RequestURI())
			redirect(w, enterPath+"?next="+url.QueryEscape(next))
			return
		}
	}

	h.proxy.ServeHTTP(w, r)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if h.isLocalBypass(r) {
		redirect(w, "/")
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if h.hasValidSession(r) {
			if h.store.MustChangePassword() {
				redirect(w, passwordPath)
				return
			}
			redirect(w, sanitizeNext(r.URL.Query().Get("next")))
			return
		}
		h.renderLogin(w, r, http.StatusOK, sanitizeNext(r.URL.Query().Get("next")), "")

	case http.MethodPost:
		if isCrossSitePost(r) {
			writeText(w, http.StatusForbidden, "forbidden cross-site request")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBodySize)
		if err := r.ParseForm(); err != nil {
			writeText(w, http.StatusBadRequest, "invalid form body")
			return
		}
		next := sanitizeNext(r.FormValue("next"))
		clientKey := clientIPKey(r)

		if allowed, retry := h.limiter.Check(clientKey); !allowed {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
			h.renderLogin(w, r, http.StatusTooManyRequests, next,
				fmt.Sprintf("尝试次数过多，请在 %d 秒后重试。", retry))
			return
		}

		password := r.FormValue("password")
		if !h.store.VerifyPassword(password) {
			h.limiter.RecordFailure(clientKey)
			if allowed, retry := h.limiter.Check(clientKey); !allowed {
				w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
				h.renderLogin(w, r, http.StatusTooManyRequests, next,
					fmt.Sprintf("密码错误次数过多，请在 %d 秒后重试。", retry))
				return
			}
			h.renderLogin(w, r, http.StatusUnauthorized, next, "密码错误，请重试。")
			return
		}

		h.limiter.Reset(clientKey)
		h.setSessionCookie(w, r)
		if h.store.MustChangePassword() {
			redirect(w, passwordPath)
			return
		}
		redirect(w, next)

	default:
		writeText(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handlePassword(w http.ResponseWriter, r *http.Request) {
	local := h.isLocalBypass(r)
	if !local && !h.hasValidSession(r) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			redirect(w, loginPath+"?next="+url.QueryEscape(passwordPath))
			return
		}
		writeText(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		notice := ""
		switch r.URL.Query().Get("notice") {
		case "saved":
			notice = "密码已修改成功，其他已登录会话已全部下线。"
		case "revoked":
			notice = "所有远程会话已全部下线。"
		}
		h.renderPassword(w, r, http.StatusOK, local, notice, "")

	case http.MethodPost:
		if isCrossSitePost(r) {
			writeText(w, http.StatusForbidden, "forbidden cross-site request")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBodySize)
		if err := r.ParseForm(); err != nil {
			writeText(w, http.StatusBadRequest, "invalid form body")
			return
		}

		if !local {
			current := r.FormValue("current_password")
			if !h.store.VerifyPassword(current) {
				h.renderPassword(w, r, http.StatusUnauthorized, local, "", "当前密码不正确。")
				return
			}
		}

		newPass := r.FormValue("new_password")
		confirm := r.FormValue("confirm_password")
		if newPass != confirm {
			h.renderPassword(w, r, http.StatusBadRequest, local, "", "两次输入的新密码不一致。")
			return
		}

		wasMustChange := h.store.MustChangePassword()
		if err := h.store.ChangePassword(newPass); err != nil {
			h.renderPassword(w, r, http.StatusBadRequest, local, "", err.Error())
			return
		}

		if !local {
			h.setSessionCookie(w, r)
		}
		if wasMustChange {
			redirect(w, "/")
			return
		}
		redirect(w, passwordPath+"?notice=saved")

	default:
		writeText(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handleEnter(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeText(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	local := h.isLocalBypass(r)
	if !local {
		if !h.hasValidSession(r) {
			next := sanitizeNext(r.URL.Query().Get("next"))
			redirect(w, loginPath+"?next="+url.QueryEscape(next))
			return
		}
		if h.store.MustChangePassword() {
			redirect(w, passwordPath)
			return
		}
	}

	snap := h.hub.State()
	if !snap.Ready || snap.Token == "" {
		writeHTML(w, http.StatusServiceUnavailable, renderStartingHTML())
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     bootCookie,
		Value:    snap.BootID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.shouldUseSecureCookie(r),
	})
	next := sanitizeNext(r.URL.Query().Get("next"))
	writeHTML(w, http.StatusOK, renderEnterHTML(next, snap.Token))
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeText(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if isCrossSitePost(r) {
		writeText(w, http.StatusForbidden, "forbidden cross-site request")
		return
	}
	h.clearCookies(w, r)
	redirect(w, loginPath)
}

func (h *Handler) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeText(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if isCrossSitePost(r) {
		writeText(w, http.StatusForbidden, "forbidden cross-site request")
		return
	}
	local := h.isLocalBypass(r)
	if !local && !h.hasValidSession(r) {
		writeText(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := h.store.RevokeSessions(); err != nil {
		writeText(w, http.StatusInternalServerError, "failed to revoke sessions")
		return
	}
	h.clearCookies(w, r)
	if local {
		redirect(w, passwordPath+"?notice=revoked")
		return
	}
	redirect(w, loginPath)
}

func (h *Handler) renderLogin(w http.ResponseWriter, r *http.Request, status int, next, errMsg string) {
	body, err := renderLoginHTML(loginViewData{
		Host:  displayHost(r),
		Next:  next,
		Error: errMsg,
	})
	if err != nil {
		writeText(w, http.StatusInternalServerError, "template error")
		return
	}
	writeHTML(w, status, body)
}

func (h *Handler) renderPassword(w http.ResponseWriter, r *http.Request, status int, local bool, notice, errMsg string) {
	body, err := renderPasswordHTML(passwordViewData{
		Host:       displayHost(r),
		MustChange: h.store.MustChangePassword(),
		IsLocal:    local,
		Notice:     notice,
		Error:      errMsg,
	})
	if err != nil {
		writeText(w, http.StatusInternalServerError, "template error")
		return
	}
	writeHTML(w, status, body)
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, r *http.Request) {
	ttl := time.Duration(h.cfg.SessionTTLDays) * 24 * time.Hour
	token := h.store.SignSession(ttl, h.now())
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   h.shouldUseSecureCookie(r),
	})
}

func (h *Handler) clearCookies(w http.ResponseWriter, r *http.Request) {
	secure := h.shouldUseSecureCookie(r)
	for _, name := range []string{sessionCookie, bootCookie} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   secure,
		})
	}
}

func (h *Handler) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	return h.store.VerifySession(c.Value, h.now())
}

func (h *Handler) shouldUseSecureCookie(r *http.Request) bool {
	switch h.cfg.CookieSecure {
	case config.CookieSecureAlways:
		return true
	case config.CookieSecureNever:
		return false
	default:
		if r.TLS != nil {
			return true
		}
		xfp := r.Header.Get("X-Forwarded-Proto")
		first := strings.TrimSpace(strings.Split(xfp, ",")[0])
		return strings.EqualFold(first, "https")
	}
}

func (h *Handler) isLocalBypass(r *http.Request) bool {
	if h.cfg.RequireAuthLocal {
		return false
	}
	return IsPureLoopback(r)
}

// IsPureLoopback returns true only when the TCP peer, Host header, and lack of any
// remote reverse-proxy forwarding headers all indicate a direct local browser access.
func IsPureLoopback(r *http.Request) bool {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(remoteHost, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	if !isLoopbackAuthority(r.Host) {
		return false
	}
	if r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-Proto") != "" {
		return false
	}
	if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
		for _, part := range strings.Split(xfh, ",") {
			if !isLoopbackAuthority(part) {
				return false
			}
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for _, part := range strings.Split(xff, ",") {
			addr := net.ParseIP(strings.TrimSpace(part))
			if addr == nil || !addr.IsLoopback() {
				return false
			}
		}
	}
	return true
}

func isLoopbackAuthority(authority string) bool {
	trimmed := strings.TrimSpace(authority)
	if trimmed == "" {
		return false
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	} else {
		host = strings.Trim(trimmed, "[]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isCrossSitePost(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return true
	}
	expectedHost := displayHost(r)
	return !strings.EqualFold(u.Host, expectedHost)
}

func displayHost(r *http.Request) string {
	if xfh := r.Header.Get("X-Forwarded-Host"); xfh != "" {
		if first := strings.TrimSpace(strings.Split(xfh, ",")[0]); first != "" {
			return first
		}
	}
	if r.Host != "" {
		return r.Host
	}
	return "agy-auth"
}

func clientIPKey(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
			return first
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func sanitizeNext(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, "\\") {
		return "/"
	}
	if raw == authPrefix || strings.HasPrefix(raw, authPrefix+"/") || strings.HasPrefix(raw, authPrefix+"?") {
		return "/"
	}
	return raw
}

func isUpgradeRequest(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") &&
		r.Header.Get("Upgrade") != ""
}

func isHTMLNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if isUpgradeRequest(r) {
		return false
	}
	p := r.URL.Path
	if p == "/" {
		return true
	}
	if p == "/api" || strings.HasPrefix(p, "/api/") || p == "/auth" || strings.HasPrefix(p, "/auth/") {
		return false
	}
	if strings.HasPrefix(p, authPrefix) {
		return false
	}
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".json", ".webmanifest":
		return false
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func writeHTML(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func redirect(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusFound)
}
