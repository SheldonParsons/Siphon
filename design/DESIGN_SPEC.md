# Siphon Design Spec v1.0

**方向**：A · Graphite Pipe × Titanium（石墨空心管道 × 钛白单色）
**交付物**

| 文件 | 用途 |
|---|---|
| [`brand/siphon-app-icon.svg`](brand/siphon-app-icon.svg) | App 主图标，≥ 48px（macOS .icns 全尺寸、Windows 48/64/256） |
| [`brand/siphon-app-icon-small.svg`](brand/siphon-app-icon-small.svg) | 小尺寸实心版，≤ 32px（Windows 16/24/32、favicon） |
| `brand/menubar-{unlocked,locked,pending}.svg` | macOS 菜单栏 Template 图标（纯 #000） |
| `brand/tray-{light,dark}[-locked\|-pending].svg` | Windows 托盘，浅/深任务栏各 3 态 |
| [`brand/icon-sheet.html`](brand/icon-sheet.html) | 图标全尺寸预览 |
| [`theme.css`](theme.css) | Tailwind v4 入口样式 + 全部 Token |
| [`prototype.html`](prototype.html) | 单文件交互原型（核心 4 屏视觉基准） |
| [`ui-kit.html`](ui-kit.html) | 桌面端组件与风格规范（13 个分区，全组件全状态） |

---

## 1. 品牌与图标

### 1.1 隐喻
S 是一根**有内壁的空心管道**：上弧越过高点（虹吸），出口一段被「液体」填满。
- **常规**：管道末端有液体 = 凭据正在受控流过
- **锁定**：空管 = 管道关闭，无任何流动
- **待审批**：液体断续成点 = 流动被挂起，等你放行

### 1.2 几何（1024 栅格）
- 圆角矩形 `x/y=100, 824×824, rx=186`（macOS 10% 安全区）；石墨竖向渐变 `#2D3038 → #131519`，顶部 1.5px 高光细边（22% → 0）
- 中心线：上 / 中 / 下横段 `y = 320 / 512 / 704`，弯管半径 `96`，水平范围 `352–672`
- 管壁：沿中心线 ±42 偏移的闭合轮廓，描边 `36` ⇒ 外径 120、内孔 48
- 液体：中心线最后 32%（右弯 90° 起到出口），描边 `28`，与管壁留 10px 暗缝
- ≤ 32px：切换为 `small` 版（实心 S，描边 144，铺满 944 画布）；空心管在 32px 内孔仅 1.5px，会糊

### 1.3 导出
```bash
# macOS / Windows 全套图标（Tauri 需要 1024 PNG 源）
rsvg-convert -w 1024 design/brand/siphon-app-icon.svg -o app-icon.png
pnpm tauri icon app-icon.png
# 再用 small 版覆盖 Windows 的 16/24/32 层（icon.ico）与 32x32.png
```
- **菜单栏**：导出 `22pt @1x/@2x` PNG，Rust 端 `TrayIconBuilder::new().icon(..).icon_as_template(true)`；状态切换时 `tray.set_icon()` 换图
- **Windows 托盘**：按 `AppsUseLightTheme` 注册表值 / `windowTheme` 选择 light / dark 版本，导出 16/24/32 多层 ICO

---

## 2. Token 体系（详见 theme.css）

**原则**：层级 = 面色阶 + 1px 发丝线 + 排版；强调色就是「钛白（深色）/ 石墨（浅色）」本身；**彩色只出现在需要注意的地方**。

| 角色 | Tailwind 类 | Dark | Light |
|---|---|---|---|
| 内容区 | `bg-surface-0` | `#0E0F11` | `#FFFFFF` |
| 侧栏 / 标题栏 / 字段卡片 | `bg-surface-1` | `#141518` | `#F6F7F8` |
| 输入框 / 分段控件底 | `bg-surface-2` | `#1B1C20` | `#EEEFF1` |
| 按下 / 进度槽 | `bg-surface-3` | `#24262B` | `#E5E7EA` |
| 悬停 / 选中 | `bg-hover` / `bg-sel` | 白 3.5% / 6.5% | 黑 4% / 6.5% |
| 发丝线 | `border-line` / `border-line-strong` | 白 7% / 12% | 黑 8% / 14% |
| 文字 | `text-fg` / `-2` / `-3` / `-4` | `#EDEEF0 #A1A4AB #6B6F78 #45484F` | `#16181C #5B5F67 #8B8F97 #B6B9BF` |
| 强调 | `bg-accent text-accent-fg` | `#F2F3F5` / `#0E0F11` | `#16181C` / `#FFF` |

**语义状态**

| 场景 | 状态 | 类名 | 视觉 |
|---|---|---|---|
| 生命周期 | 长期 / 中期 / 短期 | `*-long` / `*-mid` / `*-short`（含 `-soft` `-line`） | 18px 高描边小标签：灰蓝 / 雾蓝 / 琥珀 |
| Token 倒计时 | 正常 / 即将过期 (< 1h) / 已过期 | `text-ttl-ok` / `-soon` / `-expired` | 等宽数字；过期显示「已过期」，注入暂停 |
| AI 策略 | Silent / Confirm / Deny | `bg-silent` / `bg-confirm` / `bg-deny` | 6px 圆点 + 文字（不只靠颜色）：钛白 / 琥珀 / 红 |
| 句柄 | `{{openai_key}}` | `handle-chip` | 等宽 11.5px，花括号降为 `fg-3` |
| 脱敏 | `[REDACTED]` | `redacted-chip` | 虚线边 + 135° 斜纹，表示「已拦截、不可用」 |

**排版**：正文 13px / 20px；辅助 11px；标签 10px；详情标题 15px semibold；解锁标题 20px；TOTP 22px 等宽 `letter-spacing .12em`，全部数字使用 `tabular`。
**圆角**：控件 6（`rounded-md`）· 字段卡片 8（`rounded-lg`）· 图标块 10（`rounded-xl`）· 窗口 / 浮窗 12（`rounded-2xl`）。
**间距**：4px 栅格；列表行 44px（双行）/ 导航行 28px / 审计行 36px / 标题栏 48px。
**阴影**：只给浮层（`shadow-pop` 提示、`shadow-dialog` 审批浮窗），窗口阴影交给系统。
**焦点**：`focus-ring` = 2px `--sp-ring` 实线 + 2px 间隙，仅 `:focus-visible`；列表行与输入内部用 `focus-ring-inset`。
**动效**：`transition-snap`（120ms，`cubic-bezier(.2,.8,.2,1)`），只动颜色 / 透明度 / ≤ 6px 位移；`prefers-reduced-motion` 时全部归零。禁止 `backdrop-filter`。

---

## 3. 核心界面

### 3.1 主管理窗口 · 880 × 580（最小 720 × 480）
```
┌ Titlebar 48 ─────────────────────────────────────────────────────────┐
│ ●●●  [⌕ 搜索条目、句柄、域名…            ⌘K] [≈ AI 可见] [⧗ 27s] [🔒] │
├ Sidebar 176 ─┬ List 264 ─────────────┬ Detail（弹性，约 440）────────┤
│ 个人保险库   │ 全部 10       最近使用 │ [O] OpenAI · Prod      ⋯       │
│ ▣ 全部    10 │▌[O] OpenAI · Prod   ● │     长期 · API Key · 2 天前    │
│ ⚷ 账号密码 2 │  [G] GitHub PAT  2h13m│ ┌ 字段卡片 ─────────────────┐ │
│ ‹› API Key 3 │  [A] AWS STS    已过期 │ │ API Key  ••••••a91F  👁 ⧉ │ │
│ ◷ 临时Token3 │  …                     │ │ 控制台   platform…     ↗ │ │
│ # TOTP     1 │                        │ └───────────────────────────┘ │
│ ⌗ 硬件资产 1 │                        │ ┌ AI 管道 ──────────── [●━] ┐ │
│ ──────────── │                        │ │ 句柄  {{openai_key}} → [R] │ │
│ ☰ AI 审计日志│                        │ │ 策略  [Silent|Confirm|Deny]│ │
│ ⏚ AI 集成引导│ ──────────────────────│ │ 白名单 api.openai.com  +   │ │
│ ⚙ 设置       │ ↑↓ 选择  ⏎ 复制主字段 │ └───────────────────────────┘ │
└──────────────┴────────────────────────┴────────────────────────────────┘
```
- **标题栏**：mac 使用 `titleBarStyle: "Overlay"` + `hiddenTitle`，左侧留 78px 给红绿灯；Windows `decorations: false`，右侧自绘 46×32 标题栏按钮（关闭悬停 `#C42B1C`）。整条为 `data-tauri-drag-region`，控件除外
- **搜索**：实时模糊匹配名称 / 副标题 / 句柄 / 域名；`⌘K` 聚焦，聚焦时底色升为 `surface-0`，搜索框内 `↑↓` 直接移动列表高亮
- **AI 可见过滤**（`⌘⇧A`）：开启时反色实心胶囊
- **剪贴板指示**：复制敏感字段后出现 `⧗ 27s` 等宽倒计时胶囊，归零后清空剪贴板并消失
- **锁按钮**（`⌘L`）：立即销毁明文缓存并切换到解锁视图
- **列表行 44px**：26px 字母图标 + 名称 13px + 副标题 11px（API Key 用等宽）；右侧优先显示 TTL，否则显示策略圆点；AI 被禁用时多一个带删除线的「AI」。选中 = `bg-sel` + 左侧 2px 强调竖条
- **详情区**：
  - 字段行：标签 10px `fg-3` + 值 13px 等宽；操作按钮静止 70% 透明度，悬停 100%
  - 密码默认遮罩（`•` + 末 4 位），👁 切换显示；⧉ 复制 → 底部 Toast「已复制 … · 30s 后清空剪贴板」（2.2s 后淡出）
  - TOTP：22px 等宽 `482 913` + 28px 圆环倒计时，≤ 5s 圆环与秒数转为琥珀
  - 登录网址：↗ 在默认浏览器打开（`tauri-plugin-opener`）
  - 短期 Token：3px 有效期进度条（正常 `fg-3` / < 1h 琥珀 / 过期红）+「粘贴覆写并续期」（`⌘⇧V`）；即将过期或已过期时按钮升级为主按钮
  - AI 管道卡：标题处的管道小图标随开关显示满管 / 空管；关闭后下方控件降到 45% 透明度且不可交互；句柄胶囊点击复制，原地显示「✓ 已复制」1.2s

### 3.2 解锁界面（主窗口锁定态，内容居中）
- 64px App 图标 → 「Siphon」20px → 「保险库已锁定 · 本地 AES-256-GCM 加密」11px `fg-3`
- 主密码框 280 × 36，内嵌 28px 主色提交按钮（⏎）；校验失败时边框变为 `danger-line`，下方 10px 红字提示，不做抖动动画
- 「或」分隔线 → 生物识别次按钮 280 × 36：mac「使用 Touch ID 解锁」/ Windows「使用 Windows Hello 解锁」
- 底部提示：`⏎ 解锁 · 忘记主密码？`
- 窗口重建后首帧即渲染此视图，输入框自动聚焦

### 3.3 高敏审批浮窗 · 420 × 260
Tauri 窗口配置：`decorations: false, alwaysOnTop: true, skipTaskbar: true, resizable: false, focus: false`，位置为当前显示器右上角，内边距 12px。

| 区域 | 高度 | 内容 |
|---|---|---|
| 标题栏 | 40 | 待审批管道图标 + **调用来源**（Claude Code）+ `/ MCP · pid` 等宽 `fg-3` + 右侧风险徽章（`danger-soft`「高敏 · 生产密钥」/ `warn-soft`「中敏」） |
| 内容 | 弹性 | 「请求以下凭据执行命令」+ 自动拒绝倒计时 · 12px 等宽命令块（命令中的句柄以胶囊高亮）· 目标域名 + 校验状态（✓ 匹配白名单 `ok` / ✕ 不在白名单 `danger`） |
| 操作栏 | 52 | 左：`拒绝 Esc`（幽灵按钮，悬停变红）· 右：`10 分钟内免确认`（描边按钮）+ `仅允许本次 ⏎`（主按钮） |

- 30 秒无操作自动拒绝；结果原地替换为结果态（图标 + 一句话 + 「已写入 AI 审计日志」），1.6s 后关闭窗口
- 「10 分钟内免确认」的作用范围 = 同一来源 + 同一句柄 + 同一域名

### 3.4 AI 集成引导 / 审计日志（占据列表加详情两栏）
- **集成引导**：36px 管道图标 + 标题 + 一句原理说明（含句柄胶囊与 `[REDACTED]`）；三个编号步骤：
  1. 客户端连接卡：Claude Code / Cursor / Codex CLI，显示配置路径和状态（已连接绿点或「写入配置」按钮）
  2. 句柄用法代码块
  3. 「运行测试」按钮及输出结果
- **审计日志**：
  - 表头 28px，表格行 36px，列宽 `66 / 120 / 弹性 / 150 / 124 / 70`
  - 列内容依次为：时间（等宽 `fg-3`）、来源（名称 + MCP/CLI）、动作、凭据句柄胶囊、目标域名（等宽）、结果
  - 结果样式：
    - 已注入：钛白点 + 文字
    - 已批准：`ok-soft`
    - 已拒绝：`danger-soft` + 描边
    - 已暂停：`warn-soft`
    - 输出脱敏：`redacted-chip`
  - 顶部右侧为筛选分段：全部 / 注入 / 审批 / 拒绝 / 脱敏

---

## 4. 桌面端组件规范（详见 ui-kit.html）

> Siphon 是**原生桌面应用**，不是移动端：鼠标与键盘优先，信息密度高；悬停时才显现次要操作，完整操作放在右键菜单；不使用 44pt 触控尺寸，也不用大圆角卡片。

| 分区 | 内容 |
|---|---|
| 00 原则 | 4 条桌面原则 · 控件尺寸档（sm 24 / md 28 / lg 32 / xl 36）· 4 种窗口的尺寸与形态 |
| 01–02 色彩 / 排版 | 面色阶、语义色、7 级文字与 5 种等宽用法 |
| 03 按钮 | 5 种变体 × 6 种状态（default / hover / active / focus / disabled / loading）、3 种尺寸、快捷键按钮、图标按钮、按钮组 |
| 04 输入 | 文本、聚焦、错误、密码（显隐 + 生成）、搜索、禁用、前后缀、域名标签输入、数字步进、多行、下拉选择、OTP 输入 |
| 05 选择控件 | 开关、复选框（含部分选中）、单选、分段、下划线 Tab、胶囊 Tab、滑块 |
| 06 徽章 | 生命周期、TTL、AI 策略、审计结果、句柄胶囊三种状态、脱敏、风险等级、计数与快捷键 |
| 07 列表 / 表格 | 行状态（默认 / 悬停 / 选中）、多选加批量操作条、单行分组、可排序表格、空状态、静态骨架、无搜索结果 |
| 08 菜单 | 右键菜单、子菜单、新建下拉、反色 Tooltip（延迟 500ms） |
| 09 弹层 | 确认对话框（mac 主按钮在右 / Win 主按钮在左）、密码生成器 Popover、4 种 Toast、3 种内联 Banner |
| 10 命令面板 / 表单 | ⌘K 命令面板，宽 600；模态表单宽 520，标签列 88px、右对齐 |
| 11 桌面上下文 | 菜单栏加托盘面板（320 × 420，自绘无边框窗口）· 设置窗口 mac 顶部工具栏 / Win 左侧导航（640 × 460）· 全局快捷键录制 |
| 12 图标与动效 | 16px、1.5px 描边的图标集（工程上用 lucide-react）· 动效时长表 |

**平台差异**

| 项目 | macOS | Windows |
|---|---|---|
| 标题栏 | Overlay 红绿灯，左侧留 78px | 自绘 46 × 32 标题栏按钮 |
| 修饰键文案 | ⌘ ⌥ ⇧ | Ctrl / Alt / Shift |
| 对话框按钮顺序 | 主按钮在最右 | 主按钮在取消左侧 |
| 设置窗口 | 顶部工具栏 Tab | 左侧导航，选中项带 3px 竖条 |
| 生物识别 | Touch ID | Windows Hello |
| 常驻入口 | 菜单栏 Template 图标 | 系统托盘图标（随任务栏深浅切换） |

---

## 5. 工程落地备注
- 字体完全使用系统字体栈，不加载任何 Web 字体；中文回退依次为 PingFang SC / Microsoft YaHei UI
- 主题：启动时用 `getCurrentWindow().theme()` 写入 `<html data-theme>`，并通过 `onThemeChanged` 同步；用户手动覆盖的选择存入本地设置
- 首帧防白闪：Tauri 窗口 `backgroundColor` 按主题设为 `#0E0F11` / `#FFFFFF`，与 `surface-0` 一致
- 原型中的 `data-*` 状态、`kbd` 文案（⌘ / Ctrl）、平台分支（红绿灯 / 标题栏按钮、Touch ID / Windows Hello）可直接对应 React 组件 props
