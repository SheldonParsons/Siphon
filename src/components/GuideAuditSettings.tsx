import { useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Plus,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Upload,
  X,
} from "lucide-react";
import {
  api,
  AuditEntry,
  AutostartStatus,
  IntegrationSnippets,
  isMac,
  ThemePref,
  UpdateInfo,
  UpdateProgress,
  VaultConfig,
} from "@/lib/api";
import {
  PLAIN_ICON_BTN_CLS,
  PRIMARY_BTN_CLS,
  PRIMARY_DIALOG_CLOSE_CLS,
} from "@/lib/ui";
import { RefChip } from "./BrandIcons";
import { GlassButton, GlassTabs } from "@/components/liquid-glass";
import { Switch } from "@/components/liquid-glass/controls/Switch";
import {
  GlassDialog,
  GlassDialogClose,
  GlassDialogContent,
  GlassDialogDescription,
  GlassDialogFooter,
  GlassDialogIcon,
  GlassDialogTitle,
} from "@/components/liquid-glass/glass-dialog";

/* ===================== Connect AI Assistant ===================== */
export function GuideView({
  onCopy,
  onToast,
}: {
  onCopy: (v: string, label: string, isSecret: boolean) => void;
  onToast: (msg: string, sub?: string) => void;
}) {
  const [includeRefs, setIncludeRefs] = useState(true);
  const [snippets, setSnippets] = useState<IntegrationSnippets | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [installingCli, setInstallingCli] = useState(false);
  const [cliInstalledPath, setCliInstalledPath] = useState<string | null>(null);
  const [showPromptPreview, setShowPromptPreview] = useState(false);

  useEffect(() => {
    api
      .getIntegrationSnippets(includeRefs)
      .then(setSnippets)
      .catch(() => {});
  }, [includeRefs]);

  const copyBlock = (key: string, value: string, label: string) => {
    if (!value) return;
    onCopy(value, label, false);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((k) => (k === key ? null : k)), 1500);
  };

  const handleInstallCli = async () => {
    if (installingCli) return;
    setInstallingCli(true);
    try {
      const p = await api.installCliToPath();
      setCliInstalledPath(p);
      onToast("已安装命令行工具到 PATH", p);
      api
        .getIntegrationSnippets(includeRefs)
        .then(setSnippets)
        .catch(() => {});
    } catch (e) {
      onToast("安装失败", String(e));
    } finally {
      setInstallingCli(false);
    }
  };

  const clients = [
    {
      key: "claude",
      name: "Claude Code / Antigravity",
      path: "~/.claude.json",
      val: snippets?.claude_code_mcp ?? "",
    },
    {
      key: "cursor",
      name: "Cursor",
      path: ".cursor/mcp.json",
      val: snippets?.cursor_mcp ?? "",
    },
    {
      key: "codex",
      name: "Codex CLI",
      path: "~/.codex/config.toml",
      val: snippets?.codex_mcp_toml ?? "",
    },
    {
      key: "rules",
      name: "项目协作规则",
      path: "CLAUDE.md / .cursorrules",
      val: snippets?.agent_rules ?? "",
    },
  ];

  return (
    <section className="flex-1 min-w-0 bg-window scroll-y">
      <div className="max-w-[680px] mx-auto px-8 py-8 flex flex-col gap-7">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">
            连接 AI 助手
          </h2>
          <p className="text-base text-ink-2 mt-1.5 leading-relaxed">
            直接把下面的说明发给 AI 助手就能开始使用——它只看得到「引用名」，永远拿不到明文。
          </p>
        </div>

        {/* Primary: Send Prompt directly to AI */}
        <section>
          <div className="flex items-center gap-2 mb-2.5">
            <h3 className="text-md font-semibold text-ink">直接发给 AI 助手</h3>
            <span className="h-5 px-2 rounded-full bg-accent-soft text-accent-ink text-[11px] font-medium inline-flex items-center">
              推荐
            </span>
          </div>
          <div className="rounded-2xl bg-group p-5 flex flex-col gap-4">
            <div className="text-sm text-ink-2 leading-relaxed">
              发给 Claude Code、Cursor、Antigravity 或 Codex，它会自动完成接入并按安全约束调用你的密钥；如果输出里意外出现密钥，Siphon 会自动替换成{" "}
              <span className="redacted">[已遮盖]</span>。
            </div>

            <div className="flex items-center justify-between gap-3 flex-wrap">
              <div className="flex items-center gap-2.5">
                <Switch
                  checked={includeRefs}
                  onChange={setIncludeRefs}
                  label=""
                  size="sm"
                  color="#3A3D44"
                />
                <span className="text-sm text-ink-2">
                  附带当前允许 AI 使用的引用名清单（不含明文）
                </span>
              </div>
              <GlassButton
                material="tinted"
                size="md"
                className={PRIMARY_BTN_CLS}
                icon={
                  copiedKey === "prompt" ? (
                    <Check className="size-4" />
                  ) : (
                    <Copy className="size-4" />
                  )
                }
                iconPosition="start"
                onClick={() =>
                  copyBlock(
                    "prompt",
                    snippets?.agent_prompt ?? "",
                    "已复制 AI 协作 Prompt"
                  )
                }
              >
                {copiedKey === "prompt" ? "已复制 Prompt" : "一键复制 Prompt"}
              </GlassButton>
            </div>

            <div className="pt-3 border-t border-line">
              <button
                type="button"
                onClick={() => setShowPromptPreview((v) => !v)}
                className="flex items-center gap-1 text-xs text-ink-2 hover:text-ink cursor-pointer"
              >
                {showPromptPreview ? (
                  <ChevronDown className="size-3.5" />
                ) : (
                  <ChevronRight className="size-3.5" />
                )}
                {showPromptPreview ? "收起内容预览" : "查看将复制的完整 Prompt 内容"}
              </button>
              {showPromptPreview && (
                <pre className="mt-2.5 rounded-xl bg-window border border-line p-3.5 font-mono text-xs leading-5 text-ink-2 max-h-56 scroll-y whitespace-pre-wrap break-words">
                  {snippets?.agent_prompt ?? "正在生成…"}
                </pre>
              )}
            </div>
          </div>
        </section>

        {/* Secondary: Manual client config & CLI install */}
        <section>
          <div className="flex items-center justify-between gap-3 mb-2.5 flex-wrap">
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h3 className="text-md font-semibold text-ink">
                  手动配置与命令行工具
                </h3>
                {(snippets?.cli_installed || cliInstalledPath) && (
                  <span className="h-5 px-2 rounded-full bg-ok-soft text-ok text-[11px] font-medium inline-flex items-center gap-1">
                    <Check className="size-3" strokeWidth={2.5} />
                    CLI 已安装
                  </span>
                )}
              </div>
              <p className="text-xs text-ink-2 mt-0.5">
                {snippets?.cli_installed || cliInstalledPath ? (
                  <>
                    当前路径：
                    <span className="font-mono text-ink">
                      {cliInstalledPath || snippets?.cli_installed_path}
                    </span>
                    {snippets && !snippets.cli_in_path && !cliInstalledPath && (
                      <span className="text-warn ml-1.5">
                        （该目录尚未加入终端 PATH，或直接使用上方完整路径）
                      </span>
                    )}
                  </>
                ) : (
                  <>
                    正式版启动时会自动安装 <span className="font-mono text-ink">siphon</span> 到系统路径，也可以点右侧按钮手动安装。
                  </>
                )}
              </p>
            </div>
            <GlassButton
              size="sm"
              disabled={installingCli}
              onClick={handleInstallCli}
            >
              {installingCli
                ? "安装中…"
                : snippets?.cli_installed || cliInstalledPath
                  ? "重新安装 CLI"
                  : "安装 CLI 到 PATH"}
            </GlassButton>
          </div>

          <div className="rounded-2xl bg-group overflow-hidden">
            {clients.map((c) => (
              <div
                key={c.key}
                className="h-14 px-4 flex items-center gap-3 border-b border-line last:border-b-0"
              >
                <span className="size-8 rounded-lg bg-window border border-line grid place-items-center text-ink-2 shrink-0">
                  <Terminal className="size-4" />
                </span>
                <div className="flex-1 min-w-0">
                  <div className="text-base font-medium text-ink truncate">
                    {c.name}
                  </div>
                  <div className="text-xs text-ink-3 font-mono truncate">
                    {c.path}
                  </div>
                </div>
                <GlassButton
                  size="sm"
                  icon={
                    copiedKey === c.key ? (
                      <Check className="size-3.5 text-ok" />
                    ) : (
                      <Copy className="size-3.5" />
                    )
                  }
                  iconPosition="start"
                  onClick={() =>
                    copyBlock(c.key, c.val, `已复制 ${c.name} 配置`)
                  }
                >
                  {copiedKey === c.key ? "已复制" : "复制配置"}
                </GlassButton>
              </div>
            ))}
          </div>
        </section>

        {/* Quick usage reference */}
        <section>
          <h3 className="text-md font-semibold text-ink mb-2.5">命令示例</h3>
          <div className="rounded-2xl bg-group px-4 py-3.5 font-mono text-sm leading-7 text-ink-2">
            <div>
              siphon run -e OPENAI_API_KEY=<RefChip name="openai_key" /> -- \
            </div>
            <div className="pl-4">
              curl https://api.openai.com/v1/models -H &quot;Authorization: Bearer $OPENAI_API_KEY&quot;
            </div>
          </div>
        </section>
      </div>
    </section>
  );
}

/* ===================== Usage Audit Log ===================== */
export function AuditView() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [filter, setFilter] = useState<"all" | "attention">("all");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    api.listAudits(150).then(setEntries).catch(() => {});
  }, []);

  const needsAttention = (e: AuditEntry) =>
    e.decision !== "allowed" || e.redacted_count > 0;

  const visible =
    filter === "all" ? entries : entries.filter(needsAttention);

  const fmtTime = (ts: number) =>
    new Date(ts * 1000).toLocaleTimeString("zh-CN", {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
    });

  const formatSource = (s: string) =>
    s === "mcp" ? "AI 助手 (MCP)" : s === "cli" ? "命令行" : s;

  return (
    <section className="flex-1 min-w-0 bg-window scroll-y">
      <div className="max-w-[760px] mx-auto px-8 py-8">
        <div className="flex items-end gap-4 mb-5 flex-wrap">
          <div>
            <h2 className="text-xl font-semibold tracking-tight text-ink">
              使用记录
            </h2>
            <p className="text-sm text-ink-2 mt-1 tabular">
              共记录 {entries.length} 次密钥调用，0 次明文外泄。
            </p>
          </div>
          <div className="ml-auto">
            <GlassTabs<"all" | "attention">
              aria-label="筛选使用记录"
              size="sm"
              value={filter}
              onValueChange={setFilter}
              options={[
                { value: "all", label: "全部" },
                { value: "attention", label: "需要关注" },
              ]}
            />
          </div>
        </div>

        {visible.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-line-strong px-6 py-12 text-center text-sm text-ink-3">
            {filter === "attention"
              ? "目前没有被拦截、拒绝或触发遮盖的记录"
              : "还没有 AI 助手调用过你的密钥"}
          </div>
        ) : (
          <div className="rounded-2xl bg-group overflow-hidden">
            {visible.map((e) => {
              const dotCls =
                e.decision === "domain_blocked"
                  ? "bg-bad"
                  : e.decision === "denied"
                    ? "bg-warn"
                    : e.redacted_count > 0
                      ? "bg-accent"
                      : "bg-ok";
              const desc =
                e.decision === "domain_blocked"
                  ? "已拦截：目标网站不在允许列表"
                  : e.decision === "denied"
                    ? "你拒绝了本次使用"
                    : e.redacted_count > 0
                      ? `输出中 ${e.redacted_count} 处密钥已自动遮盖`
                      : "已允许使用";
              const expanded = expandedId === e.id;

              return (
                <div
                  key={e.id}
                  className="border-b border-line last:border-b-0"
                >
                  <button
                    type="button"
                    onClick={() => setExpandedId(expanded ? null : e.id)}
                    className="w-full min-h-[64px] px-4 py-3 flex items-center gap-4 text-left hover:bg-hover transition cursor-pointer"
                  >
                    <span className="w-11 text-sm text-ink-3 tabular shrink-0">
                      {fmtTime(e.timestamp)}
                    </span>
                    <span className={`size-2 rounded-full shrink-0 ${dotCls}`} />
                    <div className="flex-1 min-w-0">
                      <div className="text-base text-ink flex items-center gap-1.5 flex-wrap">
                        <span className="font-medium">
                          {formatSource(e.source)}
                        </span>
                        <span className="text-ink-2">使用了</span>
                        {e.handles.length > 0 ? (
                          e.handles.map((h) => <RefChip key={h} name={h} />)
                        ) : (
                          <span className="text-ink-2">未指定引用名</span>
                        )}
                      </div>
                      <div className="text-sm text-ink-2 mt-0.5 flex items-center gap-2">
                        <span>{desc}</span>
                        {e.redacted_count > 0 && (
                          <span className="redacted">[已遮盖]</span>
                        )}
                      </div>
                    </div>
                    <span className={PLAIN_ICON_BTN_CLS}>
                      {expanded ? (
                        <ChevronDown className="size-4" />
                      ) : (
                        <ChevronRight className="size-4" />
                      )}
                    </span>
                  </button>
                  {expanded && (
                    <div className="px-4 pb-3.5 pl-[76px]">
                      <div className="rounded-xl bg-window border border-line px-3.5 py-2.5 font-mono text-xs text-ink-2 break-all whitespace-pre-wrap">
                        {e.command_summary}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}

/* ===================== Settings ===================== */
export function SettingsView({
  config,
  themePref,
  updateInfo,
  onUpdateInfo,
  onConfigSaved,
  onThemeChange,
  onReload,
  onToast,
}: {
  config: VaultConfig;
  themePref: ThemePref;
  updateInfo: UpdateInfo | null;
  onUpdateInfo: (u: UpdateInfo) => void;
  onConfigSaved: (c: VaultConfig) => void;
  onThemeChange: (t: ThemePref) => void;
  onReload: () => void;
  onToast: (msg: string, sub?: string) => void;
}) {
  const [shortcut, setShortcut] = useState(config.shortcut);
  const [proxyInput, setProxyInput] = useState("");
  const [backupPass, setBackupPass] = useState("");
  const [restoreJson, setRestoreJson] = useState("");
  const [restoreDialogOpen, setRestoreDialogOpen] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateProg, setUpdateProg] = useState<UpdateProgress | null>(null);
  const [autostart, setAutostart] = useState<AutostartStatus | null>(null);
  const [autostartBusy, setAutostartBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const loadAutostart = () => {
      api
        .getAutostartStatus()
        .then(setAutostart)
        .catch(() => {});
    };
    loadAutostart();
    window.addEventListener("focus", loadAutostart);
    return () => window.removeEventListener("focus", loadAutostart);
  }, []);

  const toggleAutostart = async (next: boolean) => {
    if (autostartBusy || autostart?.is_dev_mode) return;
    setAutostartBusy(true);
    try {
      const updated = await api.setAutostartEnabled(next);
      setAutostart(updated);
      onToast(updated.enabled ? "已开启开机自动启动" : "已关闭开机自动启动");
    } catch (e) {
      onToast("设置开机自启失败", String(e));
    } finally {
      setAutostartBusy(false);
    }
  };

  useEffect(() => {
    let unlisten: (() => void) | null = null;
    listen<UpdateProgress>("siphon://update-progress", (ev) => {
      setUpdateProg(ev.payload);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => {
      unlisten?.();
    };
  }, []);

  const handleCheckUpdate = async () => {
    if (checkingUpdate || installingUpdate) return;
    setCheckingUpdate(true);
    try {
      const info = await api.checkForUpdate();
      onUpdateInfo(info);
      if (info.available) {
        onToast(`发现新版本 v${info.latest_version ?? ""}`);
      } else if (!info.configured) {
        onToast("尚未配置发布签名公钥", "在 tauri.conf.json 填入 pubkey 后即可启用在线更新");
      } else {
        onToast("当前已是最新版本", `v${info.current_version}`);
      }
    } catch (e) {
      onToast("检查更新失败", String(e));
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleInstallUpdate = async () => {
    if (installingUpdate) return;
    setInstallingUpdate(true);
    setUpdateProg({ downloaded: 0, total: null, stage: "downloading" });
    try {
      await api.installUpdate();
    } catch (e) {
      setInstallingUpdate(false);
      setUpdateProg(null);
      onToast("更新失败", String(e));
    }
  };

  const updatePct =
    updateProg?.stage === "installing"
      ? 100
      : updateProg?.total && updateProg.total > 0
        ? Math.min(99, Math.round((updateProg.downloaded / updateProg.total) * 100))
        : null;

  const renderUpdateSection = () => (
    <section>
      <div className="flex items-center gap-2 mb-2.5">
        <h3 className="text-md font-semibold text-ink">软件更新</h3>
        {updateInfo?.available && (
          <span className="size-1.5 rounded-full bg-bad" />
        )}
      </div>
      <div className="rounded-2xl bg-group p-4 flex flex-col gap-3">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div className="min-w-0">
            <div className="text-base font-medium text-ink flex items-center gap-2">
              <span>Siphon v{updateInfo?.current_version ?? "1.1.0"}</span>
              {updateInfo?.available && updateInfo.latest_version && (
                <span className="h-5 px-2 rounded-full bg-bad-soft text-bad text-xs font-medium inline-flex items-center">
                  新版本 v{updateInfo.latest_version}
                </span>
              )}
            </div>
            <div className="text-xs text-ink-2 mt-0.5 leading-relaxed">
              {installingUpdate
                ? updateProg?.stage === "installing"
                  ? "正在静默安装并自动重启…"
                  : `正在下载更新${updatePct !== null ? ` (${updatePct}%)` : "…"}`
                : updateInfo?.available
                  ? isMac
                    ? "点击后将自动下载、校验签名并平滑重启"
                    : "点击后将自动下载并静默完成安装与重启，无需向导操作"
                  : updateInfo && !updateInfo.configured
                    ? "发布签名公钥尚未配置，配置后支持自动校验与一键更新"
                    : "已启用签名校验的安全更新通道"}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {updateInfo?.available ? (
              <GlassButton
                material="tinted"
                size="sm"
                disabled={installingUpdate}
                icon={<Download className="size-3.5" />}
                iconPosition="start"
                onClick={handleInstallUpdate}
                className={PRIMARY_BTN_CLS}
              >
                {installingUpdate ? "更新中…" : "更新并重启"}
              </GlassButton>
            ) : (
              <GlassButton
                size="sm"
                disabled={checkingUpdate}
                icon={<RefreshCw className={`size-3.5 ${checkingUpdate ? "animate-spin" : ""}`} />}
                iconPosition="start"
                onClick={handleCheckUpdate}
              >
                {checkingUpdate ? "检查中…" : "检查更新"}
              </GlassButton>
            )}
          </div>
        </div>

        {installingUpdate && (
          <div className="h-1.5 rounded-full bg-press overflow-hidden">
            <div
              className="h-full rounded-full bg-accent transition-all duration-200"
              style={{ width: `${updatePct ?? 25}%` }}
            />
          </div>
        )}

        {updateInfo?.available && updateInfo.notes?.trim() && (
          <div className="pt-2.5 border-t border-line text-xs text-ink-2 whitespace-pre-wrap leading-relaxed max-h-28 scroll-y">
            {updateInfo.notes}
          </div>
        )}
      </div>
    </section>
  );

  const save = async (patch: Partial<VaultConfig>) => {
    try {
      const next = await api.updateConfig({ ...config, ...patch });
      onConfigSaved(next);
      onToast("设置已保存");
      return true;
    } catch (e) {
      onToast("保存失败", String(e));
      return false;
    }
  };

  const trustedProxies = config.trusted_local_proxies ?? [];

  const handleAddTrustedProxy = async () => {
    const raw = proxyInput.trim();
    if (!raw) return;
    const ok = await save({
      trusted_local_proxies: [...trustedProxies, raw],
    });
    if (ok) {
      setProxyInput("");
    }
  };

  const handleRemoveTrustedProxy = async (entry: string) => {
    await save({
      trusted_local_proxies: trustedProxies.filter((x) => x !== entry),
    });
  };

  const handleExport = async () => {
    if (exporting) return;
    if (backupPass.length < 8) {
      onToast("请输入至少 8 位备份密码");
      return;
    }
    setExporting(true);
    try {
      const json = await api.exportVaultBackup(backupPass);
      const blob = new Blob([json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `siphon-backup-${new Date().toISOString().slice(0, 10)}.siphon-vault`;
      a.click();
      URL.revokeObjectURL(url);
      setBackupPass("");
      onToast("已导出加密备份", ".siphon-vault");
    } catch (e) {
      onToast("导出失败", String(e));
    } finally {
      setExporting(false);
    }
  };

  const handleConfirmImport = async () => {
    if (!restoreJson.trim() || !backupPass) {
      onToast("请输入备份密码");
      throw new Error("missing");
    }
    const count = await api.importVaultBackup(restoreJson, backupPass, true);
    setRestoreJson("");
    setBackupPass("");
    onReload();
    onToast(`已恢复 ${count} 个条目`);
  };

  return (
    <section className="flex-1 min-w-0 bg-window scroll-y">
      <div className="max-w-[680px] mx-auto px-8 py-8 flex flex-col gap-7">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-ink">设置</h2>
          <p className="text-sm text-ink-2 mt-1">
            所有密钥都只保存在这台电脑上，并使用 AES-256 加密。
          </p>
        </div>

        {/* Surface update section at top when a new version is available */}
        {updateInfo?.available && renderUpdateSection()}

        {/* Security */}
        <section>
          <h3 className="text-md font-semibold text-ink mb-2.5">安全</h3>
          <div className="rounded-2xl bg-group">
            <div className="px-4 py-3.5 flex items-center justify-between gap-4 border-b border-line flex-wrap">
              <div>
                <div className="text-base font-medium text-ink">无操作自动锁定</div>
                <div className="text-xs text-ink-2 mt-0.5">
                  超过设定时间未使用，自动锁定保险库
                </div>
              </div>
              <GlassTabs
                aria-label="无操作自动锁定"
                size="sm"
                value={String(config.idle_lock_seconds)}
                onValueChange={(v) => save({ idle_lock_seconds: Number(v) })}
                options={[
                  { value: "300", label: "5 分" },
                  { value: "900", label: "15 分" },
                  { value: "1800", label: "30 分" },
                  { value: "3600", label: "1 小时" },
                  { value: "0", label: "从不" },
                ]}
              />
            </div>

            <div className="px-4 py-3.5 flex items-center justify-between gap-4 border-b border-line flex-wrap">
              <div>
                <div className="text-base font-medium text-ink">剪贴板自动清除</div>
                <div className="text-xs text-ink-2 mt-0.5">
                  复制密码或密钥后，倒计时结束自动清空剪贴板
                </div>
              </div>
              <GlassTabs
                aria-label="剪贴板自动清除"
                size="sm"
                value={String(config.clipboard_clear_seconds)}
                onValueChange={(v) =>
                  save({ clipboard_clear_seconds: Number(v) })
                }
                options={[
                  { value: "15", label: "15 秒" },
                  { value: "30", label: "30 秒" },
                  { value: "60", label: "60 秒" },
                  { value: "0", label: "从不" },
                ]}
              />
            </div>

            <div className="px-4 py-3.5 flex items-center justify-between gap-4 border-b border-line">
              <div className="min-w-0">
                <div className="text-base font-medium text-ink">
                  高风险命令强制确认
                </div>
                <div className="text-xs text-ink-2 mt-0.5 leading-relaxed">
                  AI 运行 shell、Python、Node 等可能绕过遮盖的命令时，一律弹窗请你确认
                </div>
              </div>
              <Switch
                checked={config.guard_high_risk_commands}
                onChange={(v) => save({ guard_high_risk_commands: v })}
                label=""
                size="sm"
                color="#3A3D44"
              />
            </div>

            <div className="px-4 py-3.5 border-b border-line flex flex-col gap-3">
              <div className="flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <div className="text-base font-medium text-ink">
                    信任本机回环代理
                  </div>
                  <div className="text-xs text-ink-2 mt-0.5 leading-relaxed">
                    当 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY 指向本机回环代理（127.0.0.1 / localhost / [::1]）时按凭据原策略放行，不再升级为高风险弹窗；外部代理或未命中白名单端口仍强制确认
                  </div>
                </div>
                <Switch
                  checked={config.trust_loopback_proxy}
                  onChange={(v) => save({ trust_loopback_proxy: v })}
                  label=""
                  size="sm"
                  color="#3A3D44"
                />
              </div>

              {config.trust_loopback_proxy && (
                <div className="pt-2.5 border-t border-line/60 flex flex-col gap-2">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <span className="text-xs font-medium text-ink-2">
                      受信任本机代理白名单（可选）
                    </span>
                    <span className="text-xs text-ink-3">
                      {trustedProxies.length === 0
                        ? "留空默认允许全部本机回环端口"
                        : `仅放行以下 ${trustedProxies.length} 个本机代理`}
                    </span>
                  </div>

                  {trustedProxies.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {trustedProxies.map((entry) => (
                        <span
                          key={entry}
                          className="inline-flex items-center gap-1 h-6 pl-2.5 pr-1.5 rounded-full bg-press text-xs font-mono text-ink"
                        >
                          <span>{entry}</span>
                          <button
                            type="button"
                            onClick={() => handleRemoveTrustedProxy(entry)}
                            aria-label={`移除 ${entry}`}
                            className="size-4 rounded-full inline-flex items-center justify-center text-ink-3 hover:text-ink hover:bg-black/5 dark:hover:bg-white/10 transition-colors"
                          >
                            <X className="size-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="flex items-center gap-2">
                    <label className="field h-8 flex-1 min-w-[200px] flex items-center px-3">
                      <input
                        value={proxyInput}
                        onChange={(e) => setProxyInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            handleAddTrustedProxy();
                          }
                        }}
                        placeholder="如 127.0.0.1:7890、localhost:7897 或 [::1]:7890"
                        className="flex-1 min-w-0 bg-transparent outline-none font-mono text-xs text-ink placeholder:text-ink-3"
                      />
                    </label>
                    <GlassButton
                      size="sm"
                      disabled={!proxyInput.trim()}
                      icon={<Plus className="size-3.5" />}
                      iconPosition="start"
                      onClick={handleAddTrustedProxy}
                    >
                      添加
                    </GlassButton>
                  </div>
                </div>
              )}
            </div>

            <div className="px-4 py-3.5 flex items-center justify-between gap-4 border-b border-line">
              <div className="min-w-0">
                <div className="text-base font-medium text-ink">
                  允许 AI 请求新增 / 修改凭据
                </div>
                <div className="text-xs text-ink-2 mt-0.5 leading-relaxed">
                  默认开启，AI 通过 MCP 请求新增或修改凭据前始终弹出风险确认（支持 15 分钟批量免确认，不提供删除）；关闭后进入只读模式，直接拒绝写入且不弹窗
                </div>
              </div>
              <Switch
                checked={config.allow_ai_write}
                onChange={(v) => save({ allow_ai_write: v })}
                label=""
                size="sm"
                color="#3A3D44"
              />
            </div>

            <div className="px-4 py-3.5 flex items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="text-base font-medium text-ink">
                  {isMac ? "使用 Touch ID / 系统钥匙串解锁" : "使用 Windows Hello 解锁"}
                </div>
                <div className="text-xs text-ink-2 mt-0.5 leading-relaxed">
                  关闭后将清除系统钥匙串缓存并强制仅使用主密码解锁（高敏环境推荐）
                </div>
              </div>
              <Switch
                checked={config.keychain_enabled}
                onChange={(v) => save({ keychain_enabled: v })}
                label=""
                size="sm"
                color="#3A3D44"
              />
            </div>
          </div>
        </section>

        {/* General, Appearance & Shortcut */}
        <section>
          <h3 className="text-md font-semibold text-ink mb-2.5">通用与快捷键</h3>
          <div className="rounded-2xl bg-group">
            <div className="px-4 py-3.5 flex items-center justify-between gap-4 border-b border-line">
              <div className="min-w-0">
                <div className="text-base font-medium text-ink">开机自动启动</div>
                <div className="text-xs text-ink-2 mt-0.5 leading-relaxed">
                  {autostart?.is_dev_mode
                    ? "开发模式不注册开机自启，避免影响正式版启动项"
                    : "登录系统后静默驻留后台并保持锁定，首次使用时按需解锁"}
                </div>
              </div>
              <Switch
                checked={autostart?.enabled ?? false}
                disabled={autostartBusy || !autostart || !autostart.supported}
                onChange={toggleAutostart}
                label=""
                size="sm"
                color="#3A3D44"
              />
            </div>

            <div className="px-4 py-3.5 flex items-center justify-between gap-4 border-b border-line">
              <div>
                <div className="text-base font-medium text-ink">外观主题</div>
                <div className="text-xs text-ink-2 mt-0.5">
                  切换浅色、深色或跟随系统
                </div>
              </div>
              <GlassTabs<ThemePref>
                aria-label="外观主题"
                size="sm"
                value={themePref}
                onValueChange={onThemeChange}
                options={[
                  { value: "system", label: "跟随系统" },
                  { value: "light", label: "浅色" },
                  { value: "dark", label: "深色" },
                ]}
              />
            </div>

            <div className="px-4 py-3.5 flex items-center justify-between gap-4">
              <div>
                <div className="text-base font-medium text-ink">全局呼出快捷键</div>
                <div className="text-xs text-ink-2 mt-0.5">
                  在任何应用下快速呼出或置顶 Siphon
                </div>
              </div>
              <div className="flex items-center gap-2">
                <label className="field h-8 w-44 flex items-center px-3">
                  <input
                    value={shortcut}
                    onChange={(e) => setShortcut(e.target.value)}
                    className="flex-1 min-w-0 bg-transparent outline-none font-mono text-xs text-ink"
                  />
                </label>
                <GlassButton size="sm" onClick={() => save({ shortcut })}>
                  应用
                </GlassButton>
              </div>
            </div>
          </div>
        </section>

        {/* Backup & Restore */}
        <section>
          <h3 className="text-md font-semibold text-ink mb-2.5">
            加密备份与恢复
          </h3>
          <div className="rounded-2xl bg-group p-4 flex flex-col gap-3">
            <div className="text-sm text-ink-2 leading-relaxed">
              导出为 <span className="font-mono text-ink">.siphon-vault</span> 加密文件，方便换电脑时离线迁移。
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              <label className="field h-8 flex-1 min-w-[200px] flex items-center px-3">
                <input
                  type="password"
                  value={backupPass}
                  onChange={(e) => setBackupPass(e.target.value)}
                  placeholder="设置备份密码（至少 8 位）"
                  className="flex-1 min-w-0 bg-transparent outline-none text-sm text-ink placeholder:text-ink-3"
                />
              </label>
              <GlassButton
                material="tinted"
                size="sm"
                disabled={exporting}
                icon={<Download className="size-3.5" />}
                iconPosition="start"
                onClick={handleExport}
                className={PRIMARY_BTN_CLS}
              >
                {exporting ? "导出中…" : "导出备份"}
              </GlassButton>
              <GlassButton
                size="sm"
                icon={<Upload className="size-3.5" />}
                iconPosition="start"
                onClick={() => fileRef.current?.click()}
              >
                导入备份
              </GlassButton>
              <input
                ref={fileRef}
                type="file"
                accept=".siphon-vault,.json"
                className="hidden"
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) {
                    setRestoreJson(await f.text());
                    setRestoreDialogOpen(true);
                  }
                }}
              />
            </div>
          </div>
        </section>

        {/* Update section at bottom when already up-to-date */}
        {!updateInfo?.available && renderUpdateSection()}
      </div>

      {/* Restore Backup Alert Dialog */}
      <GlassDialog alert open={restoreDialogOpen} onOpenChange={setRestoreDialogOpen}>
        <GlassDialogContent>
          <GlassDialogIcon className="text-ink">
            <ShieldCheck />
          </GlassDialogIcon>
          <GlassDialogTitle>从加密备份恢复条目？</GlassDialogTitle>
          <GlassDialogDescription>
            输入该备份文件的独立密码，校验通过后将合并恢复所有条目（相同引用名的条目将覆盖更新）。
          </GlassDialogDescription>
          <label className="field h-10 flex items-center px-3 w-full">
            <input
              type="password"
              autoFocus
              value={backupPass}
              onChange={(e) => setBackupPass(e.target.value)}
              placeholder="输入备份密码…"
              className="flex-1 min-w-0 bg-transparent outline-none text-base text-ink placeholder:text-ink-3"
            />
          </label>
          <GlassDialogFooter>
            <GlassDialogClose variant="quiet">取消</GlassDialogClose>
            <GlassDialogClose
              variant="solid"
              className={PRIMARY_DIALOG_CLOSE_CLS}
              action={handleConfirmImport}
            >
              确认恢复
            </GlassDialogClose>
          </GlassDialogFooter>
        </GlassDialogContent>
      </GlassDialog>
    </section>
  );
}
