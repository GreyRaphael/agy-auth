package server

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/GreyRaphael/agy-auth/internal/auth"
	"github.com/GreyRaphael/agy-auth/internal/config"
	"github.com/GreyRaphael/agy-auth/internal/hub"
)

const (
	authPrefix      = "/agy-auth"
	loginPath       = "/agy-auth/login"
	passwordPath    = "/agy-auth/password"
	enterPath       = "/agy-auth/enter"
	revokePath      = "/agy-auth/revoke"
	clearPath       = "/agy-auth/clear"
	sessionCookie   = "agy_auth"
	bootCookie      = "agy_boot"
	maxFormBodySize = 8 * 1024
)

// HubProvider exposes the current managed `agy --hub` port, token, and bootID.
type HubProvider interface {
	State() hub.Snapshot
}

// Handler implements the fail-closed single-password remote gate, local-only
// password management UI, seamless token bridge, and localhost-rewriting proxy.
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
	pr.SetURL(&url.URL{
		Scheme: "http",
		Host:   fmt.Sprintf("127.0.0.1:%d", snap.Port),
	})

	// Present a clean local request to agy --hub so upstream Caddy needs only a single reverse_proxy line.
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

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case authPrefix, authPrefix + "/":
		if IsPureLoopback(r) {
			redirect(w, passwordPath)
		} else {
			redirect(w, loginPath)
		}
		return
	case loginPath:
		h.handleLogin(w, r)
		return
	case passwordPath:
		h.handlePassword(w, r)
		return
	case enterPath:
		h.handleEnter(w, r)
		return
	case revokePath:
		h.handleRevoke(w, r)
		return
	case clearPath:
		h.handleClear(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, authPrefix+"/") {
		writeText(w, http.StatusNotFound, "not found")
		return
	}

	if !IsPureLoopback(r) {
		if !h.store.HasPassword() {
			if isHTMLNavigation(r) {
				h.renderUnconfigured(w, r)
				return
			}
			writeText(w, http.StatusForbidden, "remote password not configured")
			return
		}
		if !h.hasValidSession(r) {
			if isHTMLNavigation(r) {
				next := sanitizeNext(r.URL.RequestURI())
				redirect(w, loginPath+"?next="+url.QueryEscape(next))
				return
			}
			writeText(w, http.StatusUnauthorized, "unauthorized")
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

	// Redirect top-level page loads through /agy-auth/enter when BootID hasn't synced yet,
	// so location.replace("/#t=...") triggers a full document navigation instead of a hash-only change.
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
	if IsPureLoopback(r) {
		redirect(w, "/")
		return
	}
	if !h.store.HasPassword() {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			h.renderUnconfigured(w, r)
			return
		}
		writeText(w, http.StatusForbidden, "remote password not configured")
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if h.hasValidSession(r) {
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

		if !h.store.VerifyPassword(r.FormValue("password")) {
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
		redirect(w, next)

	default:
		writeText(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) handlePassword(w http.ResponseWriter, r *http.Request) {
	if !IsPureLoopback(r) {
		writeText(w, http.StatusForbidden, "password management is only available on localhost")
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		notice := ""
		switch r.URL.Query().Get("notice") {
		case "saved":
			notice = "远程密码已保存，旧的远程会话已全部下线。"
		case "revoked":
			notice = "所有远程会话已全部下线。"
		case "cleared":
			notice = "已清除远程密码，远程访问现已关闭。"
		}
		h.renderPassword(w, r, http.StatusOK, notice, "")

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

		newPass := r.FormValue("new_password")
		if newPass != r.FormValue("confirm_password") {
			h.renderPassword(w, r, http.StatusBadRequest, "", "两次输入的密码不一致。")
			return
		}
		if err := h.store.SetPassword(newPass); err != nil {
			h.renderPassword(w, r, http.StatusBadRequest, "", err.Error())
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
	if !IsPureLoopback(r) {
		if !h.store.HasPassword() {
			h.renderUnconfigured(w, r)
			return
		}
		if !h.hasValidSession(r) {
			next := sanitizeNext(r.URL.Query().Get("next"))
			redirect(w, loginPath+"?next="+url.QueryEscape(next))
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
		Secure:   shouldUseSecureCookie(r),
	})
	writeHTML(w, http.StatusOK, renderEnterHTML(sanitizeNext(r.URL.Query().Get("next")), snap.Token))
}

func (h *Handler) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if !requireLocalPost(w, r) {
		return
	}
	if err := h.store.RevokeSessions(); err != nil {
		writeText(w, http.StatusInternalServerError, "failed to revoke sessions")
		return
	}
	redirect(w, passwordPath+"?notice=revoked")
}

func (h *Handler) handleClear(w http.ResponseWriter, r *http.Request) {
	if !requireLocalPost(w, r) {
		return
	}
	if err := h.store.ClearPassword(); err != nil {
		writeText(w, http.StatusInternalServerError, "failed to clear password")
		return
	}
	redirect(w, passwordPath+"?notice=cleared")
}

func (h *Handler) renderLogin(w http.ResponseWriter, r *http.Request, status int, next, errMsg string) {
	body, err := renderLoginHTML(displayHost(r), next, errMsg)
	if err != nil {
		writeText(w, http.StatusInternalServerError, "template error")
		return
	}
	writeHTML(w, status, body)
}

func (h *Handler) renderUnconfigured(w http.ResponseWriter, r *http.Request) {
	body, err := renderUnconfiguredHTML(displayHost(r))
	if err != nil {
		writeText(w, http.StatusInternalServerError, "template error")
		return
	}
	writeHTML(w, http.StatusServiceUnavailable, body)
}

func (h *Handler) renderPassword(w http.ResponseWriter, r *http.Request, status int, notice, errMsg string) {
	body, err := renderPasswordHTML(displayHost(r), h.store.HasPassword(), notice, errMsg)
	if err != nil {
		writeText(w, http.StatusInternalServerError, "template error")
		return
	}
	writeHTML(w, status, body)
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, r *http.Request) {
	ttl := time.Duration(h.cfg.SessionTTLDays) * 24 * time.Hour
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    h.store.SignSession(ttl, h.now()),
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   shouldUseSecureCookie(r),
	})
}

func (h *Handler) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	return h.store.VerifySession(c.Value, h.now())
}
