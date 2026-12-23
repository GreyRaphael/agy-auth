package server

import (
	"bytes"
	"embed"
	"encoding/json"
	"html/template"
)

//go:embed assets/style.css assets/login.html assets/unconfigured.html assets/password.html
var assetFS embed.FS

var (
	sharedCSS        = mustReadCSS("assets/style.css")
	loginTmpl        = template.Must(template.ParseFS(assetFS, "assets/login.html"))
	unconfiguredTmpl = template.Must(template.ParseFS(assetFS, "assets/unconfigured.html"))
	passwordTmpl     = template.Must(template.ParseFS(assetFS, "assets/password.html"))
)

func mustReadCSS(name string) template.CSS {
	raw, err := assetFS.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return template.CSS(raw)
}

type loginViewData struct {
	Style template.CSS
	Host  string
	Next  string
	Error string
}

type unconfiguredViewData struct {
	Style template.CSS
	Host  string
}

type passwordViewData struct {
	Style      template.CSS
	Host       string
	Configured bool
	Notice     string
	Error      string
}

func renderTemplate(t *template.Template, data any) ([]byte, error) {
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func renderLoginHTML(host, next, errMsg string) ([]byte, error) {
	return renderTemplate(loginTmpl, loginViewData{
		Style: sharedCSS,
		Host:  host,
		Next:  next,
		Error: errMsg,
	})
}

func renderUnconfiguredHTML(host string) ([]byte, error) {
	return renderTemplate(unconfiguredTmpl, unconfiguredViewData{
		Style: sharedCSS,
		Host:  host,
	})
}

func renderPasswordHTML(host string, configured bool, notice, errMsg string) ([]byte, error) {
	return renderTemplate(passwordTmpl, passwordViewData{
		Style:      sharedCSS,
		Host:       host,
		Configured: configured,
		Notice:     notice,
		Error:      errMsg,
	})
}

func renderEnterHTML(nextPath, token string) []byte {
	target := nextPath + "#t=" + token
	encoded, _ := json.Marshal(target)
	return []byte(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Entering Hub...</title></head><body><script>location.replace(` + string(encoded) + `);</script></body></html>`)
}

func renderStartingHTML() []byte {
	return []byte(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="refresh" content="2"><title>正在启动 agy --hub</title><style>body{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#0f1115;color:#e5e7eb}</style></head><body><p>正在启动 agy --hub，请稍候（页面将自动刷新）…</p></body></html>`)
}
