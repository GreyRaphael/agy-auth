## [1.0.0]

`agy-auth` 首个正式版本发布——面向 Google Antigravity CLI（`agy --hub`）的极简、便携式（Portable）**单密码远程访问保护外壳**，Go 单二进制零依赖，支持 **Windows 10+** 与 **Linux**。

## 主要特性

- **单二进制 Portable**：`config.json`（可选）与 `state.json`（设密后自动创建）默认存放在可执行文件同目录，拷贝即用。
- **托管 `agy --hub`、免抄 Token**：Windows 下基于 ConPTY + Job Object、Linux 下基于 PTY + 进程组托管 `agy --hub`，自动捕获每次启动生成的动态 `#t=<token>`（仅驻留内存不落盘）并无感注入，重启 `agy --hub` 后远程刷新自动续接。
- **纯本机免密 + 未设密默认拒绝远程（Fail-Closed）**：
  - 纯本机直连 `http://localhost:4400/` 免密进入 Hub；
  - 无硬编码默认密码，未配置密码前拒绝一切远程访问（网页 `503`、API / WebSocket `403`）；
  - 密码管理页 `http://localhost:4400/agy-auth/password` 严格仅限本机访问，支持设置/更换密码、一键下线全部远程会话及清除密码（删除 `state.json` 并关闭远程访问）。
- **单密码远程登录与安全防护**：远程通过 `/agy-auth/login` 单密码登录（无用户名），内置 `scrypt` 哈希、HMAC-SHA256 签名 Cookie（`HttpOnly` / `SameSite=Lax` / 自动 `Secure`）、防爆破限速（5 次 / 60 秒）、跨站 `POST` 拦截与未认证 WebSocket 拒绝。
- **Caddy 零特殊配置**：内部自动剥离转发头与认证 Cookie 并改写 `Host` / `Origin` / `Referer`，上游 Caddy 仅需一行普通 `reverse_proxy 127.0.0.1:4400`。

## 快速使用

1. 从本页下载对应平台二进制文件并运行（默认监听 `127.0.0.1:4400`）：
   ```powershell
   .\agy-auth-windows-amd64.exe
   ```
2. 本机直接打开 `http://localhost:4400/` 即可免密使用；如需开启远程访问，请先在本机打开 `http://localhost:4400/agy-auth/password` 设置强密码。
3. 配合 `wstunnel` 映射回环端口并在 VPS Caddy 添加一行 `reverse_proxy 127.0.0.1:4400`，即可经由 HTTPS 单密码远程访问。

## 发布产物

- `agy-auth-windows-amd64.exe` — Windows 10+ (x86_64)
- `agy-auth-linux-amd64` — Linux (x86_64)
- `agy-auth-linux-arm64` — Linux (ARM64)
- `SHA256SUMS.txt` — 二进制校验和

完整更新记录见 [CHANGELOG.md](https://github.com/GreyRaphael/agy-auth/blob/v1.0.0/CHANGELOG.md)。
