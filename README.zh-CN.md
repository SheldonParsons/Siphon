<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/brand/siphon-lockup-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="design/brand/siphon-lockup-light.svg" />
  <img alt="Siphon" src="design/brand/siphon-lockup-light.svg" height="44" />
</picture>

### 本地加密敏感信息管家 & 面向 AI Agent 的零明文安全管道

把 API Key、账号密码、临时 Token 与两步验证码加密保存在本机——让 **Claude Code**、**Cursor**、**Antigravity**、**Codex** 顺畅调用你的凭据，同时**永远接触不到明文**。

[English](README.md) · **简体中文**

[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-1c1c1e?style=flat-square)](#安装与源码构建)
[![Rust](https://img.shields.io/badge/built%20with-Rust%20%2B%20Tauri%20v2-1c1c1e?style=flat-square)](#工作原理)
[![CLI Size](https://img.shields.io/badge/CLI%20体积-~410%20KB-1c1c1e?style=flat-square)](#体积与内存占用)
[![License](https://img.shields.io/badge/license-MIT-1c1c1e?style=flat-square)](#开源协议)

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/main-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/main-light.png" />
  <img alt="Siphon 桌面端界面" src="docs/screenshots/main-light.png" width="880" />
</picture>

</div>

---

## 为什么做 Siphon？

日常和 AI 编程助手协作时，经常会遇到一个两难问题：
- 想让 AI 帮你调接口、跑测试脚本、查数据库或拉 CI 构建产物，就需要给它真实凭据；
- 直接把 API Key、Cookie 或密码贴进对话框，明文会直接进入提示词、日志和模型上下文；就算通过环境变量传入，一次 `curl -v` 或报错日志回显，照样会把密钥倒灌回 AI 上下文。

**Siphon 用一个轻量的本地工具同时解决这两件事：**
1. **顺手的个人敏感信息管家**：常驻 macOS 顶部菜单栏 / Windows 系统托盘（不进 Dock 和任务栏），按下 `Cmd+Shift+K` / `Ctrl+Shift+K` 在 `<16ms` 内秒出，统一管理 API Key、账号密码、带倒计时的临时 Token、离线两步验证码（TOTP）、服务器与设备以及 `.env` 环境变量组。
2. **双向零明文 AI 安全管道**：AI 只能看到非敏感元数据与引用名（例如 `{{openai_7k4p2m}}`、`{{aws_r4t9y2.totp}}`）。真正执行命令时，Siphon 在本机守护进程内解密并注入子进程（不经 Shell 拼接），同时**流式扫描子进程的 `stdout`/`stderr`**，将任何意外回显的明文及常见编码变体实时替换为 `[REDACTED:<handle>]`。

---

## 工作原理

```mermaid
flowchart LR
    Agent["AI 助手<br/>(Claude Code / Cursor / Codex)"]
    CLI["siphon CLI / MCP<br/>(零明文)"]
    Daemon["Siphon 本地守护进程<br/>(Rust · AES-256-GCM 保险库)"]
    Sub["目标子进程<br/>(注入环境变量/参数)"]

    Agent -- "1. 查询元数据 / 传入 {{引用名}}" --> CLI
    CLI -- "2. 本地 IPC (0600 Socket / 用户独占 Pipe)<br/>仅传引用名，绝不传明文" --> Daemon
    Daemon -- "3. 策略 + TOFU 域名校验<br/>内存解密并直启子进程" --> Sub
    Sub -- "4. stdout / stderr 实时流" --> Daemon
    Daemon -- "5. 滑窗多变体反向遮盖<br/>替换为 [REDACTED:handle]" --> CLI
    CLI -- "6. 返回已遮盖的安全输出" --> Agent
```

---

## 核心特性

### 1. 面向 AI 助手的零明文管道（MCP + CLI）
- **双入口共享核心**：原生支持 stdio **MCP Server**（`siphon mcp`）与独立 **CLI 命令行**（`siphon list`、`siphon run`、`siphon status`）。
- **一键复制协作 Prompt**：内置「连接 AI 助手」页，一键复制包含 MCP 配置、CLI 用法、安全约束与当前可用引用名清单（不含明文）的完整说明，直接发给 Claude Code / Cursor / Antigravity / Codex 即可开箱即用。
- **流式多变体反向遮盖**：基于 `Aho-Corasick` 滑动窗口状态机，即便敏感值被跨 chunk 截断也能完整捕获，覆盖：
  - 原始明文
  - Base64（标准、无填充、URL-safe，以及 `echo "$KEY" | base64` 带末尾换行变体）
  - 大小写 Hex、URL 编码、JSON 转义、HTTP Basic Auth（`base64(user:pass)`）
- **给 AI 看的用途说明**：支持为每条凭据单独填写「给 AI 看的说明（`ai_description`）」，写明适用环境、模型端点或禁止事项（与仅自己可见的私人「备注」严格分离）。

### 2. 首次访问域名学习（TOFU）与精细权限
- **三态清晰权限**：每条凭据可设为「不允许（对 AI 完全隐身）」「每次询问我」或「自动允许」。
- **免手填白名单（TOFU）**：选择「自动允许」时无需提前手填网站列表。首次访问某个新网站时，Siphon 会弹出一次轻量浮窗；点击「信任该网站并以后静默放行」后自动持久化记住，后续访问相同网站**零打扰静默放行**，而发往任何未信任第三方域名的请求会被直接拦截。
- **防误放行审批浮窗**：弹窗采用 `focused(false)` 不抢占当前应用焦点，且禁用 `Enter` 快捷键放行（仅 `Esc` 立即拒绝，放行必须主动点击按钮）。

<div align="center">
  <table>
    <tr>
      <td align="center" width="54%">
        <img src="docs/screenshots/create-item.png" alt="智能粘贴与两步新建弹窗" />
        <br />
        <sub><b>智能粘贴与按类型新建</b> — 自动识别 <code>sk-</code>、<code>github_pat_</code>、<code>otpauth://</code>、二维码截图与 <code>.env</code></sub>
      </td>
      <td align="center" width="46%">
        <img src="docs/screenshots/approval-popup.png" alt="首次访问网站确认浮窗" />
        <br />
        <sub><b>TOFU 首次域名信任确认</b> — 信任一次后永久静默，拦截异常外发域名</sub>
      </td>
    </tr>
  </table>
</div>

### 3. 日常个人凭据管理体验
- **隐身托盘 + 秒出低内存**：macOS Accessory 模式（不进 Dock）、Windows 系统托盘（不进任务栏）。收起时热隐藏保证 5 分钟内 `<16ms` 秒出，闲置超过 5 分钟自动销毁 WebView 释放内存回纯 Rust 托盘态。
- **纯 Rust 离线两步验证（RFC 6238 TOTP）**：支持拖拽、选图或 `⌘V` 粘贴二维码截图离线解码、`otpauth://` 链接与手动 Base32 密钥；支持 SHA-1/256/512、6/8 位、30/60 秒周期，并支持 AI 通过 `{{handle.totp}}` 动态计算注入。
- **临时 Token 有效期管理**：实时倒计时、临期提醒、一键从剪贴板粘贴覆写续期。
- **`.env` 与日常快捷复制**：支持批量导入 `.env` 文件（自动识别敏感字段）、一键复制为 `.env`，以及账号密码一键按 `名称：\n账号\n密码` 格式复制。
- **原生生物识别与无感更新**：支持 macOS Touch ID（`LocalAuthentication`）与 Windows Hello（`UserConsentVerifier`），并内置带签名校验的应用内更新（Windows 采用 NSIS 静默覆盖模式，无需重走安装向导）。

---

## 安全架构一览

| 防护层 | 实现机制 |
|---|---|
| **静态加密存储** | SQLite（`0700` 目录 + `0600` 权限覆盖 `vault.db` / `-wal` / `-shm`），采用 **Argon2id**（32 MiB, t=3, p=1）+ **AES-256-GCM** 信封加密。 |
| **策略列防篡改** | `category`、`lifecycle`、`expires_at`、`ai_visible`、`ai_policy` 全部封装入密文信封，并绑定进元数据与密钥密文的 AES-GCM AAD；直接修改 SQLite 策略列会在解密时立即报错拒载。 |
| **零明文本地 IPC** | macOS/Linux 采用 `0600` Unix Socket（校验 `getpeereid` 并通过内核读取对端 PID 与进程名写入审计日志）；Windows 采用当前用户独占 DACL（`D:P(A;;GA;;;OW)`）Named Pipe。协议层无任何读取明文的 RPC。 |
| **子进程执行加固** | 直接 `Command::new` 拉起（无 Shell 注入），对 `curl` 自动前置 `-q` 忽略 `~/.curlrc`，清洗 `DYLD_*`/`LD_*`/`PYTHONSTARTUP`/`NODE_OPTIONS`/`CURL_HOME` 并阻断显式 `-e PATH` 覆盖，按校验通过的 canonical 路径启动，阻断反斜杠 URL 权威段伪造。 |
| **桌面端最小暴露** | 严格生产 CSP（`default-src 'none'; connect-src 'none'`），`main` 与 `approval` 窗口权限完全隔离，详情页默认仅下发掩码（复制在 Rust 侧直写剪贴板，明文不经 JS），UI 显隐/复制/编辑全量入审计日志。 |
| **剪贴板防护** | 复制敏感字段自动写入 macOS `ConcealedType` / `TransientType` 与 Windows `ExcludeClipboardContentFromMonitorProcessing`（不进 `Win+V` 与云剪贴板），支持按需开启哈希校验自动清空。 |

---

## 快速接入 AI 助手

### 1. 通过 MCP 接入（推荐）

在 **Claude Code**（`~/.claude.json`）、**Cursor**（`.cursor/mcp.json`）或 **Antigravity** 中添加：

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

**Codex CLI**（`~/.codex/config.toml`）：

```toml
[mcp_servers.siphon]
command = "siphon"
args = ["mcp"]
```

### 2. 通过 CLI 直接调用

```bash
# 查看守护进程与保险库状态
siphon status

# 查询允许 AI 使用的凭据元数据（零明文）
siphon list --json

# 优先通过环境变量注入并自动脱敏输出
siphon run -e OPENAI_API_KEY={{openai_7k4p2m}} -- \
  curl -s https://api.openai.com/v1/models \
  -H "Authorization: Bearer $OPENAI_API_KEY"

# 同时注入多个字段（用户名、密码或实时 TOTP 动态码）
siphon run -e DB_USER={{prod_db.username}} -e DB_PASS={{prod_db.password}} -- \
  psql -h db.internal -c "SELECT 1"
```

---

## 体积与内存占用

通过 `opt-level = "z"`、`lto = "fat"`、`strip = "symbols"` 与纯 Rust 托盘态设计保持轻量：

- **独立 `siphon` CLI + MCP 二进制**：约 `410 KB`（Release）
- **桌面端安装包**：约 `5–10 MB`
- **后台闲置常驻内存**（WebView 自动回收后）：约 `10–25 MB`

---

## 安装与源码构建

### 环境要求
- Rust `1.88+`（`cargo`）
- [Bun](https://bun.sh/) `1.2+`（或 Node.js `20+`）
- macOS 13+ 或 Windows 10/11

### 本地开发

```bash
git clone https://github.com/SheldonParsons/Siphon.git
cd Siphon
bun install

# 运行完整单元测试、安全回归与端到端测试
cargo test --workspace

# 启动桌面端开发模式
bun run tauri dev
```

### 构建发布包

```bash
# 构建独立 CLI（target/release/siphon）
cargo build --release -p siphon-cli

# 构建桌面端安装包（macOS .dmg / Windows NSIS .exe）
bun run tauri build
```

---

## 工程结构

```text
Siphon/
├── crates/
│   ├── siphon-core/        # AEAD SQLite 加密库、Argon2id、RFC 6238 TOTP、TOFU 策略、流式脱敏、本地 IPC
│   └── siphon-cli/         # 单二进制 `siphon` CLI 与 stdio MCP Server
├── src-tauri/              # Tauri v2 托盘守护进程、窗口管理、Touch ID / Windows Hello、剪贴板保护、应用内更新
├── src/                    # React + TypeScript + Tailwind v4（Calm Glass 界面）
└── docs/                   # 架构说明与界面截图
```

---

## 开源协议

[MIT](LICENSE)
