# agy-auth

面向 Google Antigravity CLI（`agy --hub`）的极简、便携式（Portable）**单密码远程访问保护外壳**。使用 Go 单二进制零依赖实现，支持 **Windows 10+** 与 **Linux**。

## 为什么需要 agy-auth？

直接把 `agy --hub` 挂在反向代理后面对外访问，通常会遇到两个麻烦：

1. **反代兼容性问题**：`agy --hub` 严格校验 `Host`、`Origin` 及转发头，通过域名反代时容易直接触发 `401` / `403`；
2. **动态 Token 维护成本**：每次重启 `agy --hub` 都会生成新的随机 `#t=<token>`，远程设备不得不重新复制登录链接。

`agy-auth` 直接拉起并托管 `agy --hub`，提供了一层极简门禁：

- **纯本机直连免密**：本机打开 `http://localhost:4400/` 直接进入 Hub，不弹密码框；
- **未设密默认拒绝远程（Fail-Closed）**：不内置任何默认密码，未在本机设密前拒绝一切远程访问；
- **单密码远程登录 + 跨重启无感续接**：远程只需输入一次密码登录，后台自动捕获并注入最新 `#t=<token>`，重启 `agy --hub` 后刷新即可继续使用；
- **上游反代零特殊配置**：`agy-auth` 内部自动剥离 `X-Forwarded-*` 和认证 Cookie，并将 `Host` / `Origin` / `Referer` 改写为内部 `localhost:<hub_port>`，上游 Caddy / Nginx 只需标准反代配置。

> 设计理念借鉴自 [dsh-auth](https://github.com/GreyRaphael/dsh-auth)。

## 工作原理

```text
远程浏览器 ──HTTPS──▶ Caddy / Nginx（普通反代） ──▶ agy-auth (127.0.0.1:4400) ──▶ agy --hub (127.0.0.1:<随机空闲端口>)
本机浏览器 ──────────────直连免密──────────────────▶ agy-auth (localhost:4400)
```

## 快速开始

### 1. 获取可执行文件

方式 A：直接从 [GitHub Releases](https://github.com/GreyRaphael/agy-auth/releases) 下载对应平台单文件：
- Windows (x86_64)：`agy-auth-windows-amd64.exe`
- Linux (x86_64)：`agy-auth-linux-amd64`
- Linux (ARM64)：`agy-auth-linux-arm64`

方式 B：从源码自行交叉编译（需 Go 1.26+）：

```powershell
# Windows PowerShell（输出到 dist/）
.\scripts\build.ps1
```

```bash
# Linux / macOS
go build -trimpath -o agy-auth .
```

### 2. 启动并设置远程密码

将二进制放到任意目录运行（需保证 `agy` 在 `PATH` 中，或通过 `--agy-bin` / `config.json` 指定路径）：

```powershell
# Windows
.\agy-auth-windows-amd64.exe

# Linux
chmod +x ./agy-auth-linux-amd64
./agy-auth-linux-amd64
```

如需向 `agy --hub` 透传额外参数，写在 `--` 之后即可：

```powershell
.\agy-auth-windows-amd64.exe -- --add-dir D:\MyProject
```

启动后默认监听 `127.0.0.1:4400`：
1. **本机使用**：直接打开 `http://localhost:4400/` 免密进入 Hub；
2. **开启远程访问**：在本机打开 `http://localhost:4400/agy-auth/password`，设置远程访问密码（8～128 位，需同时包含大写字母、小写字母和数字）；保存后会在二进制同目录自动生成 `state.json`；
3. **修改/清除密码或踢下线**：后续随时在本机打开 `http://localhost:4400/agy-auth/password` 即可更换密码、一键下线全部远程会话，或点击「清除密码关闭远程」（自动删除 `state.json` 并立即关闭远程访问）。

### 3. 配置 HTTPS 反向代理

> 若 `agy-auth` 运行在内网机器上，可先通过 SSH 反向隧道（`ssh -N -R 127.0.0.1:4400:127.0.0.1:4400 user@vps`）、`wstunnel`、`frp` 或 Tailscale 将本机 `127.0.0.1:4400` 映射到公网服务器的 `127.0.0.1:4400`。

**Caddy 示例（推荐）**：无需改写任何请求头，只需一行标准反代：

```caddyfile
agy.example.com {
    reverse_proxy 127.0.0.1:4400
}
```

**Nginx 示例**：保留标准转发头并开启 WebSocket 支持即可：

```nginx
server {
    listen 443 ssl http2;
    server_name agy.example.com;

    location / {
        proxy_pass http://127.0.0.1:4400;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
    }
}
```

配置完成后，通过 `https://agy.example.com/` 访问会自动跳转到 `/agy-auth/login`，输入本机设置的密码即可进入 Hub。

## 配置文件与命令行参数

`agy-auth` 采用便携（Portable）设计：无需配置文件即可开箱运行，所有运行文件默认存放在**可执行文件同目录**（可用 `--data-dir` 覆盖）：

- `config.json`：可选配置文件，需自定义时手动创建（只需写要覆盖的字段）
- `state.json`：认证状态文件，在本机设置密码后自动创建（权限 `0600`），清除密码后自动删除

配置优先级：**命令行参数 > `config.json` > 内置默认值**。

### `config.json` 字段说明

```json
{
  "listen": "127.0.0.1:4400",
  "hub_port": 0,
  "agy_bin": "agy",
  "agy_args": [],
  "session_ttl_days": 7
}
```

| 字段 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `listen` | `string` | `"127.0.0.1:4400"` | `agy-auth` 对外监听地址（`host:port`）。强烈建议保持 `127.0.0.1`，由上游反代提供 HTTPS。 |
| `hub_port` | `int` | `0` | 内部 `agy --hub` 监听端口（`0`～`65535`）。填 `0` 表示每次启动自动分配一个本机空闲端口。 |
| `agy_bin` | `string` | `"agy"` | `agy` 可执行文件名或完整路径（当 `agy` 不在系统 `PATH` 中时可填写绝对路径）。 |
| `agy_args` | `string[]` | `[]` | 启动 `agy --hub` 时附加的额外参数数组，例如 `["--add-dir", "/path/to/repo"]`；若同时通过命令行 `--` 传参，会追加在其后。 |
| `session_ttl_days` | `int` | `7` | 远程浏览器登录态 Cookie 的有效天数（范围 `1`～`30` 天）。 |

### 命令行参数

| 参数 | 说明 |
| --- | --- |
| `--listen <addr>` | 覆盖 `listen` 监听地址 |
| `--hub-port <port>` | 覆盖 `hub_port` 内部 Hub 端口 |
| `--agy-bin <path>` | 覆盖 `agy_bin` 可执行文件路径 |
| `--data-dir <dir>` | 指定 `config.json` 与 `state.json` 所在目录（默认二进制同目录） |
| `--version` | 显示当前版本号并退出 |

### 内置页面路由

| 路径 | 访问范围 | 用途 |
| --- | --- | --- |
| `/agy-auth/password` | 仅纯本机（`localhost`） | 设置/修改远程密码、下线全部远程会话、清除密码并关闭远程访问 |
| `/agy-auth/login` | 仅远程访问 | 单密码登录页（本机访问时自动跳回 `/`） |

*(直接访问 `/agy-auth` 会自动分流：本机跳管理页，远程跳登录页。)*

## 安全机制

- **密码与会话**：`scrypt` 加盐哈希、HMAC-SHA256 无状态签名 Cookie（`HttpOnly`、`SameSite=Lax`，经 HTTPS 自动开启 `Secure`），状态文件原子写入（`0600`）。
- **防滥用与隔离**：单 IP 滑动窗口防爆破限速（60 秒内最多 5 次失败）、跨站 `POST` 拦截、未登录 WebSocket 拦截；任何携带 `Forwarded` / `X-Forwarded-*` 转发头的请求均不会触发本机免密。
- **反孤儿进程**：Windows 下基于 ConPTY + Kill-on-Close Job Object、Linux 下基于 PTY + 进程组托管子进程，`agy-auth` 退出或异常崩溃时自动清理 `agy --hub`。
- **部署建议**：请始终让 `agy-auth` 仅监听 `127.0.0.1` 并通过 HTTPS 反向代理暴露，不要直接将端口绑定到 `0.0.0.0` 裸露到公网。

## 开发与测试

```bash
go vet ./...
go test -v ./...
```

## 许可证

[MIT](./LICENSE)
