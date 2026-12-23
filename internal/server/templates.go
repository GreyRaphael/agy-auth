package server

import (
	"bytes"
	"embed"
	"encoding/json"
	"html/template"
)

//go:embed assets/login.html assets/password.html
var assetFS embed.FS

var (
	loginTmpl    = template.Must(template.ParseFS(assetFS, "assets/login.html"))
	passwordTmpl = template.Must(template.ParseFS(assetFS, "assets/password.html"))
)

type loginViewData struct {
	Host  string
	Next  string
	Error string
}

type passwordViewData struct {
	Host       string
	MustChange bool
	IsLocal    bool
	Notice     string
	Error      string
}

func renderLoginHTML(data loginViewData) ([]byte, error) {
	var buf bytes.Buffer
	if err := loginTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func renderPasswordHTML(data passwordViewData) ([]byte, error) {
	var buf bytes.Buffer
	if err := passwordTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func renderEnterHTML(nextPath, token string) []byte {
	target := nextPath + "#t=" + token
	encoded, _ := json.Marshal(target)
	return []byte(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Entering Hub...</title></head><body><script>location.replace(` + string(encoded) + `);</script></body></html>`)
}

func renderStartingHTML() []byte {
	return []byte(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta http-equiv="refresh" content="2"><title>正在启动 agy --hub</title><style>body{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#0f1115;color:#e5e7eb}</style></head><body><p>正在启动 agy --hub，请稍候（页面将自动刷新）…</p></body></html>`)
}
