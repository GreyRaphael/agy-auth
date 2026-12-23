# agy-auth

面向 Google Antigravity CLI（`agy --hub`）的极简、便携（Portable）**单密码远程访问保护外壳**，使用 Go 单二进制实现，支持 **Windows 10+** 与 **Linux**。

借鉴 [dsh-auth](https://github.com/GreyRaphael/dsh-auth) 的单密码登录、未设密默认拒绝（Fail-Closed）与跨重启持久会话思路：由 `agy-auth` 直接拉起并托管 `agy --hub`，自动捕获每次重启生成的随机 `#t=<token>` 并无感注入，使上游 **Caddy 只需写一行纯 `reverse_proxy`**。

## 核心特性

- **单二进制 Portable**：`config.json`（可选）与 `state.json`（仅在设密后自动创建）默认存放在可执行文件同目录，拷走即用、不依赖运行时环境。
- **接管 `agy --hub`、免抄 Token**：Windows 下通过 ConPTY + Job Object、Linux 下通过 PTY + 进程组托管 `agy --hub --hub-port <空闲端口>`，自动从输出捕获最新 `#t=<token>`（仅驻留内存，不写盘），重启后远程浏览器免重输密码、刷新自动衔接最新 Token。
- **纯本机免密 + 未设密默认拒绝远程（Fail-Closed）**：
  - 纯本机直连 `http://localhost:4400/`（无反代转发头）免密自动进入 Hub；
  - 尚未设置远程密码前，**不内置任何默认密码**，所有远程请求一律拒绝（网页返回 `503`，API / WebSocket 返回 `403`）；
  - 密码管理页 `http://localhost:4400/agy-auth/password` **严格仅限纯本机访问**，支持设置/修改远程密码、一键下线全部远程会话，以及清除密码以关闭远程访问。
- **单密码远程登录（无用户名）**：远程访问自动跳转至 `/agy-auth/login` 输入单密码登录，支持 `scrypt` 密码哈希、HMAC-SHA256 签名 Cookie（`HttpOnly` / `SameSite=Lax` / 经 HTTPS 自动开启 `Secure`）、登录失败滑动窗口限速（60 秒内最多 5 次）、跨站 `POST` 拦截与未登录 WebSocket 拦截。
- **Caddy 零特殊配置**：`agy-auth` 内部自动剥离 `X-Forwarded-*` 和自身 Cookie，并将 `Host` / `Origin` / `Referer` 改写为内部 `localhost:<hubPort>`，上游 Caddy 仅需一行普通 `reverse_proxy`。

## 快速开始

### 1. 下载或编译（Windows & Linux）

可直接从 [GitHub Releases](https://github.com/GreyRaphael/agy-auth/releases) 下载对应平台的预编译单文件，或在项目根目录自行交叉编译：

```powershell
# 在项目根目录一键交叉编译 windows/amd64、linux/amd64 与 linux/arm64
.\scripts\build.ps1
```

产物位于 `dist/`：
- `dist/agy-auth-windows-amd64.exe`
- `dist/agy-auth-linux-amd64`
- `dist/agy-auth-linux-arm64`

### 2. 启动并在本机配置远程密码

将可执行文件放到任意目录直接运行（`agy` 需在 `PATH` 中，或在 `config.json` / `--agy-bin` 指定路径）：

```powershell
# Windows（默认监听 127.0.0.1:4400，内部自动分配空闲端口启动 agy --hub）
.\agy-auth-windows-amd64.exe

# 需要透传参数给 agy --hub 时，写在 -- 之后：
.\agy-auth-windows-amd64.exe -- --add-dir D:\MyProject
```

启动后：
- 本机访问 `http://localhost:4400/` 即可免密直接进入 Hub；
- 此时远程访问默认关闭；如需开启远程访问，请在本机打开 `http://localhost:4400/agy-auth/password` 设置远程密码（8～128 位，包含大写字母、小写字母和数字），保存后会自动在同目录生成 `state.json`；
- 后续忘记密码或需要更换密码时，直接在本机打开 `http://localhost:4400/agy-auth/password` 覆盖设置即可（旧的远程会话会自动全部失效）。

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

3. **远程登录**：
   - 浏览器打开 `https://agy-hlwj.gewei.fun:8443/`（或挂代理打开 `https://agy-hlwj.gewei.fun/`）；
   - 输入在本机设置的密码，即可自动跳转并注入最新 Hub Token 进入界面；
   - 如需临时关闭远程访问或强制全部远程端下线，在本机打开 `http://localhost:4400/agy-auth/password` 操作即可。

## 可选配置文件（`config.json`）

无需配置文件即可直接运行；如需自定义，可在可执行文件同目录创建 `config.json`（仅填写需要覆盖的字段即可）：

```json
{
  "listen": "127.0.0.1:4400",
  "hub_port": 0,
  "agy_bin": "agy",
  "agy_args": [],
  "session_ttl_days": 7
}
```

### 命令行参数

| 参数 | 说明 |
| --- | --- |
| `--listen <addr>` | 覆盖监听地址（默认 `127.0.0.1:4400`） |
| `--hub-port <port>` | 覆盖内部 `agy --hub` 端口（默认 `0` 自动分配空闲端口） |
| `--agy-bin <path>` | 覆盖 `agy` 可执行文件路径（默认 `agy`） |
| `--data-dir <dir>` | 覆盖 `config.json` 与 `state.json` 存放目录（默认可执行文件同目录） |
| `--version` | 显示版本信息 |

## 安全注意事项

- 请始终让 `agy-auth` 监听在 `127.0.0.1`，并经由 **Caddy（HTTPS）** 等反向代理对外提供服务；**不要**直接把监听地址改为 `0.0.0.0` 裸露到局域网或公网。
- 未设置远程密码时，远程访问默认处于关闭状态；若需要临时停用远程入口，可在本机密码管理页点击「清除密码并关闭远程访问」（或删除 `state.json` 并重启）。

## 开发与测试

```powershell
go vet ./...
go test -v ./...
```

## 许可证

[MIT](./LICENSE)
