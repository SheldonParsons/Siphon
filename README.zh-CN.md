<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/brand/siphon-lockup-dark.svg">
  <img alt="Siphon" src="design/brand/siphon-lockup-light.svg" height="40">
</picture>

<h3>AI 只拿到引用名，永远拿不到密钥。</h3>

Siphon 把 API Key、账号密码、临时 Token 和两步验证码加密保存在你的电脑上，<br>
让 Claude Code、Cursor、Codex、Antigravity 在看不到明文的前提下使用它们。

[English](README.md) · **简体中文**

[![macOS · Windows](https://img.shields.io/badge/macOS%20·%20Windows-1c1c1e?style=flat-square)](#快速开始)
[![Rust + Tauri v2](https://img.shields.io/badge/Rust%20+%20Tauri%20v2-1c1c1e?style=flat-square)](#从源码构建)
[![MCP server](https://img.shields.io/badge/MCP%20server-1c1c1e?style=flat-square)](#3-接入-ai-助手)
[![MIT license](https://img.shields.io/badge/MIT%20license-1c1c1e?style=flat-square)](LICENSE)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/terminal-zh-dark.svg">
  <img alt="不用 Siphon 时，curl -v 会把 API Key 打印回 AI 的上下文；使用 Siphon 后，AI 只写 {{openai_7k4p2m}}，回显的请求头变成 [REDACTED:openai_7k4p2m]。" src="docs/readme/terminal-zh-light.svg" width="880">
</picture>

</div>

## 它是怎么工作的

1. **保存**：在桌面端存入一条凭据，它会得到一个引用名，例如 `{{openai_7k4p2m}}`。
2. **引用**：原本要把密钥贴给 AI 的地方，改写成引用名，无论是命令、脚本参数还是环境变量。
3. **执行**：通过 `siphon run` 或 MCP 工具运行命令。Siphon 守护进程会：
   - 校验这条凭据的策略
   - 在内存中解密
   - 不经过 shell，直接启动进程
   - 实时扫描它的 `stdout` 和 `stderr`

   输出里只要出现这个密钥，就会在回到 AI 之前被替换成 `[REDACTED:<引用名>]`。原文、Base64、Hex、URL 编码、JSON 转义和 HTTP Basic 认证几种形式都能识别；即使密钥被切在两个数据块之间，也能完整识别。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/flow-zh-dark.svg">
    <img alt="AI Agent 通过本地 IPC 把引用名交给 Siphon 守护进程；守护进程校验策略、在内存中解密、不经 shell 启动命令，并在返回前对输出脱敏。" src="docs/readme/flow-zh-light.svg" width="880">
  </picture>
</p>

## 快速开始

### 1. 安装桌面端

从 [Releases](https://github.com/SheldonParsons/Siphon/releases/latest) 下载最新版本：

| 平台 | 文件 |
|---|---|
| macOS（Apple 芯片） | `Siphon_<版本号>_aarch64.dmg` |
| macOS（Intel） | `Siphon_<版本号>_x64.dmg` |
| Windows 10/11 | `Siphon_<版本号>_x64-setup.exe` |

也可以[从源码构建](#从源码构建)。

设置主密码后，就可以添加第一条凭据：直接粘贴密钥、`otpauth://` 链接或二维码截图，Siphon 会自动识别类型。应用常驻在 macOS 菜单栏或 Windows 系统托盘，按 `⌘⇧K` / `Ctrl+Shift+K` 呼出或收起窗口。

### 2. 把 CLI 加入 `PATH`

桌面端已内置 `siphon` 命令行工具，可以在应用内「连接 AI 助手」页一键点击「安装 CLI 到 PATH」（macOS 会软链到 `/usr/local/bin/siphon` 或 `~/.local/bin/siphon`，Windows 会安装到 `%LOCALAPPDATA%\Siphon\bin\siphon.exe`）。也可以从同一个 Release 页面下载独立 CLI 压缩包（`siphon-aarch64-apple-darwin.tar.gz`、`siphon-x86_64-apple-darwin.tar.gz`、`siphon-x86_64-pc-windows-msvc.zip`）：

```bash
tar -xzf siphon-aarch64-apple-darwin.tar.gz
sudo mv siphon /usr/local/bin/        # 任意 PATH 目录都可以
siphon status
# daemon: running | vault: unlocked | items: 6 (ai_visible: 4) | idle_lock: disabled
```

CLI 自己从不解密任何东西。它通过本地 socket（macOS）或命名管道（Windows）把请求转给正在运行的桌面端，所以桌面端需要保持运行并处于解锁状态。

### 3. 接入 AI 助手

最省事的方式：打开应用里的「连接 AI 助手」页，一键复制一段现成的说明发给 AI。说明里包含 MCP 配置、CLI 用法和你当前可用的引用名清单，不含任何明文。也可以手动配置：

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

JSON 配置的位置：Claude Code 写在 `~/.claude.json`，Cursor 写在 `.cursor/mcp.json`，Antigravity 写在它的 MCP 设置里。如果 AI 助手的环境里找不到 `siphon`，把 `command` 改成可执行文件的绝对路径即可。

MCP Server 提供两个工具：

| 工具 | AI 能拿到什么 |
|---|---|
| `list_credentials` | 引用名、类型、可用字段、是否过期、允许的域名，以及你写给 AI 的说明。不含任何密钥。 |
| `run_with_credentials` | 执行 `command` + `args`（可选 `env`、`cwd`），解析其中的 `{{引用名}}`，返回脱敏后的输出。 |

### 4. 试一下

```bash
siphon list
# HANDLE                 CATEGORY   POLICY    STATUS    DESCRIPTION
# {{openai_7k4p2m}}      api_key    silent    active    OpenAI · Production

siphon run -- curl -s https://api.openai.com/v1/models \
  -H "Authorization: Bearer {{openai_7k4p2m}}"
```

## 桌面端

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/main-dark.svg">
    <img alt="Siphon 主窗口：条目列表、凭据字段与 AI 使用权限" src="docs/readme/main-light.svg" width="880">
  </picture>
</p>

<table>
<tr>
<td width="56%" valign="top"><img alt="新建条目：智能粘贴与六种类型" src="docs/readme/create-item.svg"></td>
<td width="44%" valign="top"><img alt="首次访问新网站时的确认浮窗" src="docs/readme/approval-popup.svg"></td>
</tr>
<tr>
<td><sub><b>智能粘贴</b>：识别 <code>sk-</code>、<code>github_pat_</code>、<code>otpauth://</code>、二维码截图和 <code>.env</code> 文件，只显示该类型需要填的字段。</sub></td>
<td><sub><b>首次访问确认</b>：浮窗不抢焦点，<code>Esc</code> 直接拒绝，放行必须用鼠标点击。</sub></td>
</tr>
</table>

**日常使用**

- **六种条目**：API Key、账号密码、临时 Token、两步验证码、服务器与设备、任意的「名称 = 值」。
- **离线两步验证（RFC 6238）**：支持 SHA-1/256/512、6 或 8 位、30 秒或 60 秒周期。可以从二维码截图、`otpauth://` 链接或 Base32 密钥导入；AI 可以用 `{{引用名.totp}}` 取当前验证码。
- **临时 Token 有效期**：倒计时、临期提醒，从剪贴板粘贴即可续期。过期的 Token 不会再交给 AI 使用。
- **`.env` 互通**：导入 `.env` 文件，也能把一组键值一键复制回 `.env` 格式。
- **解锁、备份与更新**：支持 Touch ID（macOS）/ Windows Hello 解锁，用备份密码加密的导出和导入，以及带签名校验的应用内更新。
- **写给 AI 的说明**：每条凭据都可以附一句 AI 看得到的说明，比如「仅限测试环境」「只读权限」。私人备注永远不会给 AI。

## 访问控制

每条凭据可以设置三种 AI 使用权限：

| 权限 | AI 引用这条凭据时会发生什么 |
|---|---|
| **不允许** | 对 AI 来说这个引用名不存在，既列不出来，也用不了。 |
| **每次询问我** | 先弹出一个小浮窗征求你的同意。可以选仅允许这一次、10 分钟内都允许，或以后都允许；60 秒内不处理会自动拒绝。 |
| **自动允许** | 不打扰你，直接执行。命令第一次访问这条凭据没用过的域名时，会询问一次（首次使用即信任，TOFU）。信任过的域名会记在这条凭据上，之后发往其他域名的请求一律拦截。 |

以下情况一定会弹窗确认，并且不能使用「10 分钟内都允许」：命令里显式设置了代理或继承了远程 `HTTP(S)_PROXY`；或者凭据设置了允许的域名，但命令里找不到目标域名。用反斜杠藏起真实主机的 URL（如 `https://evil.com\@api.openai.com`）会被直接拒绝。

## 安全设计

| 层面 | 实现 |
|---|---|
| **静态存储** | SQLite 保险库，Argon2id 派生密钥（32 MiB, t=3, p=1），AES-256-GCM 信封加密。`vault.db`、`-wal`、`-shm` 权限为 `0600`，所在目录为 `0700`。 |
| **防篡改** | 每条凭据的策略字段（`category`、`lifecycle`、`expires_at`、`ai_visible`、`ai_policy`）都绑定在密文的 AES-GCM 附加数据（AAD）里。直接在 SQLite 里改这些列，这条凭据就无法解密。 |
| **进程间通信** | macOS / Linux 用权限为 `0600` 的 Unix socket，并校验对端 UID；Windows 用仅属主可访问的命名管道（DACL）。任何 IPC 接口都不返回明文。 |
| **执行** | 不经过 shell。执行前把可执行文件解析成规范路径，并剥离加载器和运行时劫持变量（`DYLD_*`、`LD_*`、`NODE_OPTIONS`、`PYTHONSTARTUP`、`CURL_HOME` 等）。`-e PATH=…` 也无法改变可执行文件的查找结果。调用 `curl` 时总会加上 `-q`，忽略 `~/.curlrc`。 |
| **桌面界面** | 严格的 CSP（`default-src 'none'; connect-src 'none'`）。密钥默认遮罩，复制在 Rust 侧完成、不经过 WebView；每一次查看、复制、编辑都会写入审计日志。 |
| **剪贴板** | 复制密钥时，macOS 上标记为 Concealed / Transient；Windows 上不进入剪贴板历史和云剪贴板。自动清空是可选项，并且只在剪贴板内容仍是这次复制的值时才清空。 |

<details>
<summary><b>需要了解的边界</b></summary>

<br>

- 脱敏只覆盖进程的 `stdout` 和 `stderr`。如果程序把密钥写进文件，或发往一个允许的主机，输出扫描是看不到的。
- 解释器和 shell（`python`、`node`、`sh`、`env`、`base64` 等）可以用任意方式变换密钥，没有扫描器能全部预测。可以在设置里打开「高风险命令强制确认」（默认关闭）。打开后，以下情况运行前一律弹窗确认：
  - 这类解释器和 shell
  - `curl` / `wget` 的 `-o`、`--proxy`、`--resolve` 等参数
  - 系统目录以外的可执行文件
- 写在命令参数里的引用名，在命令运行期间会出现在进程列表（`ps`）里。如果工具本身支持从环境变量读取凭据（如 `PGPASSWORD`、各类 SDK 的 Key），优先用 `-e 变量={{引用名}}`。由于不经过 shell，参数里的 `$VAR` 不会被展开。
- Siphon 解决的是「密钥不进入 AI 上下文」，不防御已经以你的用户身份运行的恶意程序。

</details>

## CLI 速查

```text
siphon list [--json]                                  列出 AI 可见的条目（仅元数据）
siphon run [-e KEY=VAL]... [--cwd DIR] -- <cmd> ...   解析引用名后执行，输出自动脱敏
siphon mcp                                            以 stdio 方式启动 MCP Server
siphon status                                         查看守护进程与保险库状态
siphon lock                                           立即锁定保险库并清除内存中的密钥
```

引用名写作 `{{引用名}}`，代表这条凭据的主值；`{{引用名.字段}}` 可以取指定字段，字段可以是 `username`、`password`、`totp`、`url`、`host`、`port` 或自定义字段名。

```bash
# 通过环境变量传入，凭据不会出现在 `ps` 里
siphon run -e PGUSER={{prod_db.username}} -e PGPASSWORD={{prod_db.password}} -- \
  psql -h db.internal -c "select 1"
```

## 从源码构建

需要 Rust 1.88+、[Bun](https://bun.sh)（或 Node.js 20+），系统为 macOS 或 Windows 10/11。

```bash
git clone https://github.com/SheldonParsons/Siphon.git && cd Siphon
bun install
cargo test --workspace                 # 单元测试、安全回归测试与 CLI/MCP 端到端测试
bun run tauri dev                      # 以开发模式运行桌面端
cargo build --release -p siphon-cli    # 产物在 target/release/siphon
bun run tauri build                    # 打包 .dmg（macOS）或 NSIS 安装包（Windows）
```

Release 构建开启了 `opt-level = "z"`、fat LTO 并去除符号表，`siphon` CLI 约 410 KB（arm64 release 构建）。

<details>
<summary><b>目录结构</b></summary>

```text
crates/siphon-core   保险库（SQLite + AES-GCM）、Argon2id、TOTP、策略与域名校验、流式脱敏、IPC
crates/siphon-cli    `siphon` 可执行文件：CLI 与 stdio MCP Server
src-tauri            托盘守护进程、窗口管理、审批浮窗、Touch ID / Windows Hello、剪贴板保护、更新
src                  React + Tailwind v4 界面
docs                 架构说明、截图与 README 插图
```

</details>

## 开源协议

[MIT](LICENSE)
