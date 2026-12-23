# agy-auth

面向 Google Antigravity CLI（`agy --hub`）的极简、便携（Portable）**单密码远程访问保护外壳**，使用 Go 单二进制实现，支持 **Windows 10+** 与 **Linux**。

借鉴 [dsh-auth](https://github.com/GreyRaphael/dsh-auth) 的单密码登录与跨重启持久会话思路：由 `agy-auth` 直接拉起并托管 `agy --hub`，自动捕获每次重启生成的随机 `#t=<token>` 并无感注入，使上游 **Caddy 只需写一行纯 `reverse_proxy`**。

## 核心特性

- **单二进制 Portable**：`config.json`（可选）与 `state.json`（自动创建）默认存放在可执行文件同目录，拷走即用、不依赖运行时环境。
- **接管 `agy --hub`、免抄 Token**：自动拉起 `agy --hub --hub-port <空闲端口>` 并从输出捕获最新 `#t=<token>`（仅驻留内存，不写盘），重启后远程浏览器免重输密码、刷新自动衔接最新 Token。
- **单密码登录（无用户名）+ 强制改密**：首次运行自动初始化默认密码 **`Admin1984`**；远程首次登录后**必须修改为强密码**（8～128 位，含大写、小写、数字且不可为默认密码）才能进入 Hub。
- **纯本机直连免密**：直接从本机访问 `http://localhost:4400/`（无反代转发头）时免密自动进入；经由 `wstunnel` + Caddy 等远程访问时强制验证登录态。
- **Caddy 零特殊配置**：`agy-auth` 内部自动剥离 `X-Forwarded-*` 和自身 Cookie，并将 `Host` / `Origin` / `Referer` 改写为内部 `localhost:<hubPort>`，上游 Caddy 仅需普通反代。
- **安全基线**：`scrypt` 密码哈希、HMAC-SHA256 签名 Cookie（`HttpOnly` / `SameSite=Lax` / 自动 `Secure`）、原子落盘（`0600`）、滑动窗口防爆破限速、跨站 `POST` 拦截、未登录 WebSocket 升级直接 `401` 拒绝；Windows 下通过 Job Object、Linux 下通过进程组防止残留孤儿 `agy` 进程。

## 快速开始

### 1. 编译（Windows & Linux 双平台）

```powershell
# 在项目根目录一键交叉编译 windows/amd64 与 linux/amd64
.\scripts\build.ps1
```

产物位于 `dist/`：
- `dist/agy-auth-windows-amd64.exe`
- `dist/agy-auth-linux-amd64`

### 2. 直接运行

将可执行文件放到任意目录，直接运行（`agy` 需在 `PATH` 中，或在 `config.json` / `--agy-bin` 指定路径）：

```powershell
# Windows（默认监听 127.0.0.1:4400，内部自动分配空闲端口启动 agy --hub）
.\agy-auth-windows-amd64.exe

# 需要透传参数给 agy --hub 时，写在 -- 之后：
.\agy-auth-windows-amd64.exe -- --add-dir D:\MyProject
```

首次启动会在二进制同目录自动生成 `state.json`，初始默认密码为 **`Admin1984`**。

### 3. 配合 `wstunnel` + VPS `Caddy` 暴露 HTTPS

1. **本机 `wstunnel` 客户端**（仅绑定到服务器回环 `127.0.0.1`）：
   ```text
   -R tcp://127.0.0.1:4400:127.0.0.1:4400
   ```
   *(若有多台机器，分别映射到服务器 `127.0.0.1:4400`、`127.0.0.1:4401` 即可。)*

2. **VPS `/etc/caddy/Caddyfile`**：无需 `basic_auth`、无需 `/go`、无需改写 `Host`/`Origin`，只需标准一行反代：
   ```caddyfile
   import svc agy-hlwj 4400
   import svc agy-ywj  4401
   ```
   *(等价于 `reverse_proxy 127.0.0.1:4400`)*

3. **首次远程登录**：
   - 浏览器打开 `https://agy-hlwj.gewei.fun:8443/`（或挂代理打开 `https://agy-hlwj.gewei.fun/`）；
   - 输入默认密码 **`Admin1984`**；
   - 系统自动跳转到 `/_agy_auth/password`，设置新的强密码后自动进入 Hub；
   - 以后随时可访问 `/_agy_auth/password` 修改密码、下线全部远程会话或退出登录。

## 可选配置文件（`config.json`）

可在二进制同目录手动创建，或运行 `agy-auth --init-config` 自动生成：

```json
{
  "listen": "127.0.0.1:4400",
  "hub_port": 0,
  "agy_bin": "agy",
  "agy_args": [],
  "session_ttl_days": 7,
  "cookie_secure": "auto",
  "rate_limit_max_failures": 5,
  "rate_limit_window_seconds": 60,
  "require_auth_local": false
}
```

### 常用命令行参数

| 参数 | 说明 |
| --- | --- |
| `--listen <addr>` | 覆盖监听地址（默认 `127.0.0.1:4400`） |
| `--hub-port <port>` | 覆盖内部 `agy --hub` 端口（默认 `0` 自动分配空闲端口） |
| `--agy-bin <path>` | 覆盖 `agy` 可执行文件路径 |
| `--data-dir <dir>` | 覆盖 `config.json` 与 `state.json` 存放目录（默认二进制同目录） |
| `--require-auth-local` | 对纯本机 `localhost` 访问也强制登录 |
| `--init-config` | 生成默认 `config.json` 后退出 |
| `--reset-password` | 忘记密码时重置为默认密码 `Admin1984` 并吊销全部旧会话 |

## 安全注意事项

- 请始终让 `agy-auth` 监听在 `127.0.0.1`，并经由 **Caddy（HTTPS）** 对外反代；**不要**直接把 `agy-auth` 端口绑定到 `0.0.0.0` 裸露给公网（若确需无反代直连暴露，请务必开启 `require_auth_local: true`）。
- 首次部署后请立即通过远程或本机 `/_agy_auth/password` 修改默认密码 `Admin1984`。

## 开发与测试

```powershell
go vet ./...
go test -v -race ./...
```

## 许可证

[MIT](./LICENSE)
