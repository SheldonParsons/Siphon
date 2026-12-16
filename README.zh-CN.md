<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/brand/siphon-lockup-dark.svg">
  <img alt="Siphon" src="design/brand/siphon-lockup-light.svg" height="40">
</picture>

<h3>AI 只拿到引用名，永远拿不到密钥。</h3>

Siphon 把 API Key、账号密码、临时 Token、离线两步验证码和私钥证书加密保存在你的电脑上，<br>
让 Claude Code、Cursor、Codex、Antigravity 通过本机受控管道使用它们，而永远看不到明文。

[English](README.md) · **简体中文**

[![macOS · Windows](https://img.shields.io/badge/macOS%20·%20Windows-1c1c1e?style=flat-square)](#快速开始)
[![Rust + Tauri v2](https://img.shields.io/badge/Rust%20+%20Tauri%20v2-1c1c1e?style=flat-square)](#从源码构建)
[![MCP + CLI](https://img.shields.io/badge/MCP%20+%20CLI-1c1c1e?style=flat-square)](#3-接入-ai-助手)
[![离线 TOTP](https://img.shields.io/badge/RFC%206238%20TOTP-1c1c1e?style=flat-square)](#离线两步验证rfc-6238-totp)
[![MIT license](https://img.shields.io/badge/MIT%20license-1c1c1e?style=flat-square)](LICENSE)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/terminal-zh-dark.svg">
  <img alt="不用 Siphon 时，curl -v 会把 API Key 打印回 AI 的上下文；使用 Siphon 后，AI 只写 {{openai_7k4p2m}}，回显的请求头变成 [REDACTED:openai_7k4p2m]。" src="docs/readme/terminal-zh-light.svg" width="880">
</picture>

</div>

---

## 为什么做 Siphon

在使用 Claude Code、Cursor、Codex、Antigravity 等 AI 编程工具时，凭据使用一直存在三难问题：

- **直接贴进聊天框或 `.env` 不安全**：明文会进入模型上下文与日志；即便改用环境变量，`curl -v` 或报错堆栈也经常把真实密钥原样回显给 AI。
- **完全手动接管很割裂**：每次调接口、连测试库、跑部署脚本、登跳板机或填 2FA 都要切窗口复制粘贴，频繁打断协作。
- **放开权限怕跑偏或 Prompt Injection**：AI 拼错域名，或读取了外部仓库/网页里的恶意提示，把密钥发往陌生服务器。

Siphon 把「个人日常顺手管凭据」和「AI 安全代执行」合二为一：人在轻量菜单栏/托盘应用里集中管理所有敏感信息，AI 只使用不透明引用名（`{{openai_7k4p2m}}`、`{{corp_sso.totp}}`、`{{prod_ssh.file}}`），通过双向零明文管道在本机完成调用。

---

## 它是怎么工作的

1. **保存**：在桌面端存入一条凭据，Siphon 用 AES-256-GCM 加密落盘，并自动生成一个仅含英文/数字/下划线的不可变引用名（如 `{{openai_7k4p2m}}`）。
2. **引用**：原本要把密钥贴给 AI 的地方改写成引用名——支持命令参数、环境变量，也支持临时私钥文件路径（`{{handle.file}}`）。
3. **执行**：通过 `siphon run` 或标准 stdio MCP Server（`siphon mcp`）执行。本机守护进程会依次完成：
   - 校验条目权限与允许的域名（TOFU / 白名单）
   - 在内存中解密（或即时计算当前 RFC 6238 验证码，或写出 `0600` 临时私钥文件）
   - **不经过 shell**，规范化路径后直接启动子进程，并清洗劫持环境变量
   - 流式扫描子进程的 `stdout` 和 `stderr`，将任何密钥回显（原文、Base64、Hex、URL 编码、JSON 转义、HTTP Basic，以及多行 PEM 私钥的每一行密文体）实时替换成 `[REDACTED:<引用名>]` 后再返回给 AI

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/flow-zh-dark.svg">
    <img alt="AI Agent 通过本地 IPC 把引用名交给 Siphon 守护进程；守护进程校验策略、在内存中解密、不经 shell 启动命令，并在返回前对输出脱敏。" src="docs/readme/flow-zh-light.svg" width="880">
  </picture>
</p>

---

## 快速开始

### 1. 安装桌面端

从 [Releases](https://github.com/SheldonParsons/Siphon/releases/latest) 下载最新版本：

| 平台 | 文件 | 说明 |
|---|---|---|
| macOS（Apple 芯片） | `Siphon_<版本号>_aarch64.dmg` | 已通过 Apple Developer ID 签名与公证 |
| macOS（Intel） | `Siphon_<版本号>_x64.dmg` | 已通过 Apple Developer ID 签名与公证 |
| Windows 10/11（64 位） | `Siphon_<版本号>_x64-setup.exe` | 当前用户免管理员安装，支持应用内静默更新 |

也可以[从源码构建](#从源码构建)。

首次打开设置 8 位以上主密码，即可录入第一条凭据：直接粘贴密钥、`otpauth://` 链接、PEM 私钥、`.env` 文本，或拖入二维码截图、`.pem`/`.p12` 文件，Siphon 会自动识别类型。应用常驻在 macOS 顶部菜单栏（不占 Dock）或 Windows 系统托盘，按 `⌘⇧K` / `Ctrl+Shift+K` 随时呼出或收起。

### 2. 把 CLI 加入 `PATH`

桌面端已内置 `siphon` 命令行工具，打开应用内「**连接 AI 助手**」页，一键点击「**安装 CLI 到 PATH**」即可完成（macOS 会软链到 `/usr/local/bin/siphon` 或 `~/.local/bin/siphon`，Windows 会安装到 `%LOCALAPPDATA%\Siphon\bin\siphon.exe`）。

也可以从同一个 Release 页面下载独立 CLI 压缩包（`siphon-aarch64-apple-darwin.tar.gz`、`siphon-x86_64-apple-darwin.tar.gz`、`siphon-x86_64-pc-windows-msvc.zip`）：

```bash
tar -xzf siphon-aarch64-apple-darwin.tar.gz
sudo mv siphon /usr/local/bin/        # 任意 PATH 目录都可以
siphon status
# daemon: running | vault: unlocked | items: 7 (ai_visible: 6) | idle_lock: disabled
```

CLI 自己从不接触数据库和解密密钥。它通过本地 `0600` Unix socket（macOS）或仅属主可访问的命名管道（Windows）把请求转给正在运行的桌面端，所以桌面端需要保持运行并处于解锁状态。

### 3. 接入 AI 助手

最省事的方式：打开应用里的「**连接 AI 助手**」页，一键复制现成的协作 Prompt 直接发给 AI。说明里已包含 MCP 配置、CLI 排障指引、安全约束以及你当前可用的引用名清单（不含任何明文）。也可以手动配置 MCP：

<table>
<tr><td><b>Claude Code</b> · <b>Cursor</b> · <b>Antigravity</b></td><td><b>Codex CLI</b></td></tr>
<tr><td>

```json
{
  "mcpServers": {
    "siphon": {
      "command": "siphon",
      "args": ["mcp"]
    }
  }
}
```

</td><td>

```toml
# ~/.codex/config.toml
[mcp_servers.siphon]
command = "siphon"
args = ["mcp"]
```

</td></tr>
</table>

配置位置：Claude Code 写在 `~/.claude.json`，Cursor 写在 `.cursor/mcp.json`，Antigravity 写在它的 MCP 设置里。如果 AI 助手的环境找不到 `siphon`，把 `command` 改成应用内「连接 AI 助手」页自动检测出的绝对路径即可（即便未安装到 PATH 也会自动指向包内内置 CLI）。

MCP Server 通过 stdio 暴露两个工具：

| 工具 | AI 能拿到什么 |
|---|---|
| `list_credentials` | 引用名、类型、可用字段（含 `totp`、`file`、`base64` 等）、是否过期、允许的域名，以及你写给 AI 的说明。不含任何密钥明文。 |
| `run_with_credentials` | 执行 `command` + `args`（可选 `env`、`cwd`），在守护进程内解析 `{{引用名}}` 并返回脱敏后的 `stdout`、`stderr`、退出码与脱敏次数。 |

### 4. 试一下

```bash
# 查看可用引用名（仅元数据，无明文）
siphon list
# HANDLE                 CATEGORY   POLICY    STATUS    DESCRIPTION
# {{openai_7k4p2m}}      api_key    silent    active    OpenAI · Production
# {{prod_ssh_9k3m2p}}    key_cert   silent    active    Prod Deploy SSH

# 调用接口（即使开了 -v，响应/调试输出里的密钥也会自动替换为 [REDACTED:...]）
siphon run -- curl -s https://api.openai.com/v1/models \
  -H "Authorization: Bearer {{openai_7k4p2m}}"

# 通过环境变量注入数据库凭据，避免出现在 `ps` 进程列表中
siphon run -e PGUSER={{prod_db.username}} -e PGPASSWORD={{prod_db.password}} -- \
  psql -h db.internal -c "select 1"

# 使用存储的 SSH 私钥：通过 0600 临时文件传入，命令退出即归零销毁
siphon run -- ssh -i {{prod_ssh_9k3m2p.file}} deploy@prod.internal "uptime"
```

---

## 桌面端与完整功能

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/main-dark.svg">
    <img alt="Siphon 主窗口：条目列表、凭据字段与 AI 使用权限" src="docs/readme/main-light.svg" width="880">
  </picture>
</p>

<table>
<tr>
<td width="56%" valign="top"><img alt="新建条目：智能粘贴与七种类型" src="docs/readme/create-item.svg"></td>
<td width="44%" valign="top"><img alt="首次访问新网站时的确认浮窗" src="docs/readme/approval-popup.svg"></td>
</tr>
<tr>
<td><sub><b>智能粘贴与拖入文件</b>：识别 <code>sk-</code>、<code>github_pat_</code>、<code>otpauth://</code>、PEM 私钥、二维码截图、<code>.env</code> 与二进制密钥文件，只显示该类型需要的字段。</sub></td>
<td><sub><b>首次访问确认</b>：浮窗不抢焦点，<code>Esc</code> 直接拒绝，放行必须用鼠标点击。</sub></td>
</tr>
</table>

### 七种结构化凭据类型

| 类型 | 常见用途 | 智能识别与导入 | 支持的 AI 占位符 | 日常快捷体验 |
|---|---|---|---|---|
| **API Key** | OpenAI、Anthropic、火山方舟、Stripe、AWS | 自动识别 `sk-`、`ak-`、`rk_`、`AKIA` | `{{h}}`、`{{h.url}}` | 控制台网址一键直达、默认遮罩 |
| **账号密码** | 网站、后台、邮箱、企业 SSO | 可直接附带两步验证（二维码 / `otpauth://`） | `{{h.username}}`、`{{h.password}}`、`{{h.totp}}` | 一键打包复制「名称 + 账号 + 密码」、内置强密码生成 |
| **临时 Token** | 会过期的 Bearer Token、Cookie、PAT | 自动识别 `github_pat_`、`ghp_`、`gho_`、`ghu_` | `{{h}}`（过期后自动拒绝 AI 使用） | 剩余时间进度条、临期提醒、一键粘贴续期 |
| **两步验证码** | 独立的 2FA 动态码条目 | 拖入/粘贴二维码截图、`otpauth://`、Base32 | `{{h}}`、`{{h.totp}}` | 6/8 位实时动态码 + 倒计时环、纯离线计算 |
| **私钥与证书** | SSH（`id_ed25519`）、`.pem`、Tauri `.key`、TLS `.crt`、GCP JSON、`.p12`/`.pfx` | 识别 `-----BEGIN`、`untrusted comment:`、JSON 密钥；支持直接拖入文本或二进制文件（最大 256 KB） | `{{h}}`、`{{h.file}}`、`{{h.base64}}`、`{{h.public_key}}`、`{{h.passphrase}}` | 逐字节保留换行、SHA-256 指纹、公钥明文一键复制、复制 Base64、`0600` 导出文件 |
| **服务器与设备** | 主机、数据库、SSH、路由器、内网资产 | 主机、端口、用户名、密码/私钥、MAC 地址、资产编号 | `{{h.host}}`、`{{h.port}}`、`{{h.username}}`、`{{h.password}}`、`{{h.mac_address}}` | 全局搜索直达 IP / MAC / 资产编号 |
| **其他密钥（KV）** | 任意多字段配置、环境变量集 | 粘贴多行 `.env` 或导入 `.env` 文件 | `{{h.<字段名>}}` | 每个字段独立「保密」开关、一键复制回 `.env` |

### 离线两步验证（RFC 6238 TOTP）

- **纯 Rust 离线实现**：支持 `SHA-1`、`SHA-256`、`SHA-512`、`6` 位或 `8` 位、`30 秒` 或 `60 秒` 周期，完全不联网。
- **三种录入方式**：直接拖入或 `⌘V` 粘贴二维码截图（本机 `rqrr` 离线解码）、粘贴 `otpauth://totp/...` 链接，或手动输入 Base32 密钥。
- **独立或挂载皆可**：既可以作为独立条目管理，也可以直接挂在「账号密码」条目下，随账号一起查看。
- **AI 动态取码、种子零暴露**：AI 执行命令写 `{{handle.totp}}` 时，Siphon 在本机内存里按当前时间实时算出验证码并注入，输出回显同样脱敏，种子密钥永远不出保险库。

### 私钥与证书管理、二进制导入与 `{{handle.file}}` 临时文件注入

- **文本与二进制逐字节保真**：多行 PEM / OpenSSH / Minisign（如 `siphon.key`）/ JSON / Kubeconfig 原样保留末尾换行符，绝不做 `.trim()` 破坏格式；同时支持导入 `.p12`、`.pfx`、`.jks`、`.keystore`、`.der` 等二进制证书文件（底层以 Base64 加密存储，单条上限 256 KB）。
- **只读摘要与指纹**：保存时自动识别密钥格式，记录原始文件名、行数、字节大小及短 `SHA256:...` 指纹，无需看明文即可核对是哪把钥匙。
- **公私分明的配套字段**：可选的**对应公钥 / 证书**在详情页默认明文展示方便一键复制；**密码短语（Passphrase）**默认遮罩加密；支持配置**证书到期日期**以便提醒续签。
- **安全导出为 `0600` 文件**：点击「导出文件」直接在 Rust 侧写入系统「下载」目录（明文不经过 WebView，自动防重名），macOS/Linux 自动设权限为 `0600`，导出后可直接用于 `ssh -i`。
- **临时私钥文件注入（`{{handle.file}}`）**：面对 `ssh -i`、`curl --key`、`GOOGLE_APPLICATION_CREDENTIALS` 这类只收文件路径的工具，Siphon 在子进程启动前于私有 `0700` 目录原子创建 `0600` 随机临时文件（二进制文件自动还原原始字节），把路径传给子进程，**进程一退出即归零覆写并删除**（守护进程启动时也会清扫异常断电残留）。

### 日常体验、加密备份与应用内更新

- **安静常驻，低内存占用**：仅常驻 macOS 顶部菜单栏（Accessory 模式，不占 Dock）或 Windows 右下角系统托盘。关闭窗口时先暖隐藏保持快速呼出，闲置 5 分钟后自动销毁 WebView 仅留纯 Rust 守护进程驻留后台。
- **原生生物识别解锁**：macOS 原生 Touch ID（`LocalAuthentication`）与 Windows Hello（绑定主窗口 `HWND` 的 `UserConsentVerifier`），密钥缓存在系统钥匙串/凭据管理器中；也提供关闭开关，支持纯主密码解锁。
- **加密备份导出与导入**：将整个保险库打包为独立的 `.siphon-vault` 文件，使用单独的备份密码经 Argon2id + AES-256-GCM 封装；导入支持合并或覆盖。
- **带签名校验的应用内更新**：后台静默检查更新，有新版时仅在侧边栏「设置」旁显示小圆点提醒（不弹窗打扰）；下载后经 Minisign 公钥验签，Windows 支持 NSIS 静默覆盖升级免向导重启。
- **写给 AI 的说明 vs 私人备注**：每条凭据可填写一段 AI 可读的用途与边界说明（如「仅限测试环境、禁止写操作」），帮你把使用规范直接传达给 Agent；私人备注永远不对 AI 暴露。

---

## 访问控制与 TOFU 域名学习

每条凭据都可以单独设置三种 AI 使用权限：

| 权限 | AI 引用这条凭据时会发生什么 |
|---|---|
| **不允许** | 对 AI 完全隐身，返回与不存在句柄完全一致的 `NOT_FOUND` 错误码与提示，防止枚举私有凭据。 |
| **每次询问我** | 弹出不抢焦点的轻量确认窗，展示调用来源、涉及引用名、目标网站与可滚动的完整命令。可选「拒绝」「仅允许这一次」「10 分钟内都允许」或「永久自动允许」；60 秒未处理自动拒绝。 |
| **自动允许** | 对已信任域名直接静默放行。**首次访问一个尚未信任的新域名时（TOFU）**，弹窗确认一次并提供「信任该网站并以后静默放行」，点击后持久化写入该条目的 `allowed_domains`（重启生效）；此后发往同域名不再询问，发往其他陌生主机直接拦截（`DOMAIN_BLOCKED`）。 |

### 强制升级确认（禁用 10 分钟免确认与永久放行）

命中以下任一条件时，即便条目设为「自动允许」也会强制弹窗确认，且隐藏/拒绝「10 分钟免确认」和「永久自动允许」：

- 命令里显式指定代理参数，或环境中存在远程 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`（默认放行本机回环代理 `127.0.0.1` / `localhost` / `::1` 访问已信任域名，可在设置中调整）。
- 条目已配置允许域名，但命令中无法提取出目标域名。
- 在设置里开启「高风险命令强制确认」（默认关闭）后：命中通用 Shell/解释器（`sh`、`bash`、`zsh`、`python`、`node`、`ruby`、`perl`、`osascript`、`pwsh` 等）、环境/编码/文件转储工具（`env`、`printenv`、`base64`、`xxd`、`cat`、`jq`、`xargs` 等）、`curl`/`wget` 危险参数（`-o`、`--proxy`、`--config`、`--trace*`、`--resolve`、`--connect-to`、`wget -e`），或非系统不可写目录下的可执行文件。

### 防误触与无死锁审批设计

- 审批浮窗打开时**不抢系统焦点**，且**移除回车键确认**（防止你在打字时误按回车放行）；`Esc` 可随时一键拒绝，放行必须用鼠标明确点击。
- 等待审批期间**完全不持保险库锁**：守护进程在校验完成后立即释放锁再去弹窗等待，审批过程中打开主窗口、执行 `siphon status` 或 `siphon lock` 均不会阻塞或死锁。

---

## 安全架构与威胁模型

### 纵深防御分层实现

| 层面 | 具体实现 |
|---|---|
| **静态加密存储** | SQLite 保险库（`vault.db`），采用 Argon2id（`32 MiB, t=3, p=1`）派生密钥与 AES-256-GCM 信封加密（主密码保护随机 DEK）。`vault.db`、`-wal`、`-shm` 每次写入后确保权限为 `0600`，所在目录为 `0700`。 |
| **数据库策略防篡改** | 每条凭据的 `category`、`lifecycle`、`expires_at`、`ai_visible`、`ai_policy` 均存入认证信封并绑定至元数据与密文的 AES-GCM v2 AAD。直接用 SQLite 执行 `UPDATE vault_items` 修改策略或过期时间，解锁时立即触发认证失败并拒绝加载。 |
| **本地 IPC 边界** | macOS / Linux 使用 `0600` Unix socket 并校验内核对端 UID（同时记录对端 PID 与进程名写入审计日志）；Windows 使用带保护的仅属主 SDDL DACL（`D:P(A;;GA;;;OW)`）与 `PIPE_REJECT_REMOTE_CLIENTS` 的命名管道。**任何 IPC 接口永不返回明文。** |
| **无 Shell 执行与环境清洗** | 通过 `Command::new` 直接拉起规范化后的可执行文件绝对路径（消除 PATH TOCTOU），完全不经过 Shell。自动剥离 `DYLD_*`、`LD_*`、`BASH_ENV`、`NODE_OPTIONS`、`PYTHONSTARTUP`、`PERL5OPT`、`RUBYOPT`、`GIT_SSH_COMMAND`、`SSLKEYLOGFILE`、`CURL_HOME`、`OPENSSL_CONF` 等劫持变量；禁止显式 `-e PATH=…` 覆盖；调用 `curl` 强制前置 `-q` 忽略 `~/.curlrc`。 |
| **单遍占位符替换** | 占位符严格单遍扫描替换，若凭据 A 的明文里包含 `{{B}}`，绝不会触发二次嵌套展开。 |
| **流式多变体反向脱敏** | 基于 Aho-Corasick（`LeftmostLongest`）与 `max_pattern_len - 1` 跨块重叠滑窗实时过滤 `stdout`/`stderr`。覆盖原文、Base64（标准/无填充/URL 安全/含末尾换行 `echo \| base64`）、大小写 Hex、URL 编码、JSON 转义、HTTP Basic（`base64(user:pass)`），以及多行 PEM 私钥的每一行密文体。敏感脱敏目标实现 `ZeroizeOnDrop`。 |
| **临时私钥文件生命周期** | `{{handle.file}}` 在 `0700` 私有目录以 `0600` 原子创建，命令退出时自动零字节覆写 + `sync_all()` + 删除，启动时自动清扫异常残留。 |
| **桌面界面权限隔离** | 生产环境严格 CSP（`default-src 'none'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'`）；Tauri 能力拆分为 `main.json` 与最小权限 `approval.json`，所有敏感 Rust 命令显式校验 `window.label() == "main"`。详情页默认只下发脱敏掩码，复制与私钥导出均在 Rust 侧完成，明文不经 WebView。 |
| **剪贴板防护** | 复制敏感内容时，macOS 写入 `org.nspasteboard.ConcealedType` 与 `TransientType` 防止 Raycast/Paste 等剪贴板工具记录；Windows 启用 `exclude_from_monitoring()` 排除 `Win+V` 剪贴板历史与云剪贴板。可选定时清空前先比对哈希，仅在内容未变时才清空。 |
| **全链路审计日志** | 记录每次 AI 调用（时间、内核校验来源、命令摘要、使用句柄、放行/拦截状态、脱敏次数、退出码），以及所有 UI 端明文查看、复制、编辑与私钥文件导出操作。 |

### 典型攻击场景与防护对照

| 攻击 / 泄漏场景 | Siphon 的防护机制 |
|---|---|
| Prompt Injection 诱导 AI 把 `{{openai_key}}` 发给 `https://attacker.tld` | TOFU / 域名白名单在解密前即拦截陌生域名（`DOMAIN_BLOCKED`）。 |
| 反斜杠 URL 绕过（`https://evil.com\@api.openai.com/`）或请求头诱饵（`curl evil.com -H "Referer: https://api.openai.com"`） | 含反斜杠的 URL 直接拒绝；提取主机时跳过 HTTP Header 诱饵并捕获裸域名目标。 |
| `curl -v`、报错堆栈、`base64` / `xxd` 或只打印私钥其中几行 | 流式 Aho-Corasick 脱敏器跨 chunk 边界实时替换全部变体与 PEM 行内容为 `[REDACTED:<引用名>]`。 |
| 同用户进程直接 `UPDATE vault_items SET ai_visible=1, ai_policy='silent'` | AES-GCM v2 AAD 完整性校验失败（`tamper detected`），拒绝加载被篡改条目。 |
| 同用户进程篡改 `~/.curlrc` 注入代理，或传 `DYLD_INSERT_LIBRARIES` / `-e PATH=/tmp/evil` | `curl` 自动前置 `-q`，高危加载器环境变量被清洗，显式 `-e PATH` 直接拒绝（`PolicyDenied`）。 |
| 弹窗抢焦点导致用户正常打字按回车误放行 | 浮窗不抢焦点、禁用回车确认、`Esc` 立即拒绝，且高危场景禁止免确认缓存。 |
| 审批窗口或前端代码尝试跨权限读密或外联上报 | Tauri capability 与 Rust 窗口标签双层封锁非 `main` 窗口，CSP 彻底禁止 `connect-src`。 |
| 复制的密钥残留在系统剪贴板历史或云剪贴板 | macOS 标记 Concealed/Transient，Windows 屏蔽 `Win+V` 与云同步。 |

<details>
<summary><b>需要了解的安全边界</b></summary>

<br>

- **脱敏范围限定在 `stdout` 和 `stderr`**：如果被执行程序把注入的密钥写入本地文件，或通过网络发送到允许白名单内的主机，输出扫描无法拦截。
- **通用解释器变换**：Shell 和脚本解释器（`sh`、`python`、`node`、`base64` 等）能以任意方式切分或变换字符串。如需严格管控，可在设置中开启「高风险命令强制确认」。
- **进程列表（`ps`）可见性**：直接写在命令参数里的引用名在命令运行期间会短暂出现在进程列表里；支持读取环境变量的工具优先用 `-e 变量={{引用名}}`，需要私钥文件的工具优先用 `{{引用名.file}}`。另外由于不经过 Shell，参数里的 `$VAR` 不会被展开。
- **本机恶意软件**：Siphon 解决的是「密钥不进入 AI 上下文」并加固本地 IPC/数据库/UI 边界，但无法防御已经以当前用户权限在本机运行的恶意程序。

</details>

---

## CLI 与占位符速查

### 命令列表

```text
siphon list [--json]                                  列出 AI 可见的条目（仅元数据）
siphon run [-e KEY=VAL]... [--cwd DIR] -- <cmd> ...   解析占位符、无 Shell 执行并实时脱敏输出
siphon run --help                                     查看 run 子命令完整选项与分隔规则
siphon mcp                                            以 stdio 启动 MCP Server（list_credentials / run_with_credentials）
siphon status                                         查看守护进程、锁定状态、AI 可见数量与自动锁定配置
siphon lock                                           立即锁定保险库并清除内存中的密钥
siphon --version                                      查看版本号
```

### 占位符语法一览

| 写法 | 解析结果 | 典型场景 |
|---|---|---|
| `{{引用名}}` | 主值（API Key、密码、Token、实时 TOTP 码、或私钥正文 / 二进制 Base64） | `-H "Authorization: Bearer {{openai_7k4p2m}}"` |
| `{{引用名.username}}` | 账号 / 用户名 | `-e PGUSER={{prod_db.username}}` |
| `{{引用名.password}}` | 密码 | `-e PGPASSWORD={{prod_db.password}}` |
| `{{引用名.totp}}` | 当前时刻 RFC 6238 6/8 位动态验证码 | `--otp {{corp_sso.totp}}` |
| `{{引用名.file}}` | `0600` 临时私钥文件路径（原始字节，命令退出自动归零销毁） | `ssh -i {{prod_ssh.file}} …` 或 `-e GOOGLE_APPLICATION_CREDENTIALS={{gcp_sa.file}}` |
| `{{引用名.base64}}` | 原始密钥字节的标准 Base64 | `-e CERT_B64={{apple_p12.base64}}` |
| `{{引用名.public_key}}` | 配套公钥 / 证书（非敏感） | 传递或比对 SSH 公钥 |
| `{{引用名.passphrase}}` | 私钥密码短语 | 解锁带密码保护的私钥 |
| `{{引用名.url}}` / `.host` / `.port` / `.mac_address` | 连接地址与资产元信息 | 拼接连接参数 |
| `{{引用名.<字段名>}}` | 自定义 KV 字段（不区分大小写） | `-e SUPABASE_KEY={{supa.service_role_key}}` |

### 使用 `siphon status` 快速排障

| 返回状态 | 含义与处理方式 |
|---|---|
| `daemon: not running` | 请先启动 Siphon 桌面端。 |
| `vault: locked` | 请在桌面端使用 Touch ID / Windows Hello 或主密码解锁保险库。 |
| `ai_visible: 0` | 请在桌面端为目标条目将 AI 使用权限设为「自动允许」或「每次询问我」。 |

---

## 从源码构建

环境要求：Rust 1.88+、[Bun](https://bun.sh)（或 Node.js 20+），系统为 macOS 12+ 或 Windows 10/11。

```bash
git clone https://github.com/SheldonParsons/Siphon.git && cd Siphon
bun install
cargo test --workspace                 # 单元测试、安全回归、私钥/临时文件与 CLI/MCP 端到端测试
bun run tauri dev                      # 以开发模式运行桌面端（自动准备 sidecar CLI）
cargo build --release -p siphon-cli    # 独立 CLI 产物位于 target/release/siphon
bun run tauri build                    # 打包 .dmg（macOS）或 NSIS 安装包（Windows），自动内置 sidecar CLI
```

Release 构建启用了 `opt-level = "z"`、fat LTO、`codegen-units = 1`、`panic = "abort"` 并剥离符号表。实测 v1.0.0 正式产物：独立 `siphon` CLI 约 410 KB（arm64 release 构建），桌面端完整安装包（含内置 sidecar CLI）约 2.5–3.5 MB（`Siphon_1.0.0_x64-setup.exe` 2.44 MiB、`Siphon_1.0.0_aarch64.dmg` 3.30 MiB、`Siphon_1.0.0_x64.dmg` 3.47 MiB）。

<details>
<summary><b>目录结构</b></summary>

```text
crates/siphon-core   SQLite + AES-256-GCM/AAD 保险库、Argon2id、RFC 6238 TOTP、策略与 TOFU 域名校验、
                     流式多变体脱敏、0600 临时私钥文件、Unix socket / Windows 命名管道 IPC
crates/siphon-cli    `siphon` 可执行文件：CLI 管道与 stdio MCP Server
src-tauri            托盘守护进程、窗口管理、审批浮窗、Touch ID / Windows Hello、
                     剪贴板保护、CLI 一键安装、签名应用内更新
src                  React 19 + Tailwind v4 Calm Glass 界面
scripts              跨平台 sidecar CLI 编译与打包脚本
docs                 架构说明、2x 截图与 README 插图
```

</details>

## 开源协议

[MIT](LICENSE)
