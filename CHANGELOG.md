# Changelog

本项目的所有重要变更都会记录在此文件中。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [1.0.0] - 2026-12-23

首个正式版本发布，提供面向 `agy --hub` 的单二进制便携式远程单密码保护外壳（Windows 10+ / Linux）。

### Added

- **单二进制便携式设计（Portable）**：零外部运行时依赖，可选配置 `config.json` 与认证状态 `state.json` 默认存放在可执行文件同目录，拷走即用；支持 `--listen`、`--hub-port`、`--agy-bin`、`--data-dir`、`--version` 以及 `--` 透传参数给 `agy --hub`。
- **跨平台 `agy --hub` 托管与无感 Token 桥接**：
  - Windows 下采用 ConPTY + Kill-on-Close Job Object，Linux 下采用 PTY（失败时回退管道）+ 进程组托管子进程，进程退出或崩溃不残留孤儿 `agy` 进程；
  - 自动从子进程输出捕获每次启动生成的随机 `#t=<token>`（仅驻留内存，不落盘），并通过 `/agy-auth/enter` 自动注入到浏览器，重启 `agy --hub` 后远程端刷新即可自动续接，无需重输密码或手抄 Token。
- **纯本机免密 + 未设密默认拒绝远程（Fail-Closed）**：
  - 纯本机直连 `http://localhost:4400/` 免密进入 Hub；
  - 不内置任何默认密码，尚未设置远程密码时所有远程访问一律拒绝（网页返回 `503`，API 与 WebSocket 返回 `403`）；
  - 密码管理页 `http://localhost:4400/agy-auth/password` 严格仅限纯本机访问，支持设置/修改远程强密码、一键下线全部远程会话，以及清除密码并删除 `state.json` 以关闭远程访问。
- **单密码远程登录与安全基线**：
  - 远程访问自动跳转 `/agy-auth/login` 单密码登录（无用户名），支持 `scrypt` 密码哈希、HMAC-SHA256 签名会话 Cookie（`HttpOnly` / `SameSite=Lax` / 经 HTTPS 自动开启 `Secure`）、60 秒内 5 次失败滑动窗口防爆破限速、跨站 `POST` 拦截与未登录 WebSocket 升级拦截；
  - 严格校验纯本机边界，拒绝任何携带 `Forwarded` / `X-Forwarded-*` 转发头的请求绕过远程认证。
- **Caddy 零特殊配置反代兼容**：内部自动剥离 `X-Forwarded-*` 与自身认证 Cookie，并将 `Host`、`Origin`、`Referer` 改写为内部 `localhost:<hubPort>`，上游 Caddy 仅需一行普通 `reverse_proxy`。
- **GitHub Actions CI 与自动 Release 流水线**：新增 `ubuntu-latest` / `windows-latest` 双平台测试与构建流水线，以及基于 `v*` 标签自动校验版本与中文变更日志、交叉编译三平台二进制并生成 `SHA256SUMS.txt` 的 GitHub Release 工作流。
