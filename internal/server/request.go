package server

import (
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// IsPureLoopback returns true only when the TCP peer and Host header are loopback
// and no reverse-proxy forwarding headers are present.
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
	for _, hdr := range []string{"Forwarded", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-For"} {
		if r.Header.Get(hdr) != "" {
			return false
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

func requireLocalPost(w http.ResponseWriter, r *http.Request) bool {
	if !IsPureLoopback(r) {
		writeText(w, http.StatusForbidden, "password management is only available on localhost")
		return false
	}
	if r.Method != http.MethodPost {
		writeText(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	if isCrossSitePost(r) {
		writeText(w, http.StatusForbidden, "forbidden cross-site request")
		return false
	}
	return true
}

func shouldUseSecureCookie(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	xfp := r.Header.Get("X-Forwarded-Proto")
	first := strings.TrimSpace(strings.Split(xfp, ",")[0])
	return strings.EqualFold(first, "https")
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
			name, _, ok := strings.Cut(trimmed, "=")
			if !ok || name == sessionCookie || name == bootCookie {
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
	return !strings.EqualFold(u.Host, displayHost(r))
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
	switch strings.ToLower(path.Ext(p)) {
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
