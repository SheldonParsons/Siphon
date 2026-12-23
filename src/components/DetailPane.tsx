import { useEffect, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  FileKey2,
  FileText,
  HelpCircle,
  Info,
  KeyRound,
  MoreHorizontal,
  Paperclip,
  Pencil,
  Plus,
  RefreshCw,
  Server,
  Shield,
  Terminal,
  Trash2,
  User,
  X,
  Zap,
  Braces,
} from "lucide-react";
import {
  api,
  AttachmentMeta,
  AuditEntry,
  Category,
  ItemDetail,
  ItemMaskedDetail,
  ItemRecord,
  MaskedCustomField,
  TotpCode,
} from "@/lib/api";
import { fileBadgeLabel, formatFileSize } from "@/lib/files";
import {
  ACCESS_META,
  accessToBackend,
  AiAccess,
  CATEGORIES,
  formatRelativeTime,
  formatTtl,
  getAiAccess,
  lifecycleSummary,
  PLAIN_ICON_BTN_CLS,
  PRIMARY_BTN_CLS,
  slugifyRef,
} from "@/lib/ui";
import { ItemTile, RefChip } from "./BrandIcons";
import { GlassButton, GlassTabs } from "@/components/liquid-glass";
import {
  GlassDialog,
  GlassDialogClose,
  GlassDialogContent,
  GlassDialogDescription,
  GlassDialogFooter,
  GlassDialogIcon,
  GlassDialogTitle,
} from "@/components/liquid-glass/glass-dialog";
import {
  GlassDropdownMenu,
  GlassDropdownMenuContent,
  GlassDropdownMenuItem,
  GlassDropdownMenuSeparator,
  GlassDropdownMenuTrigger,
} from "@/components/liquid-glass/glass-dropdown-menu";

function CatMiniIcon({ category }: { category: Category }) {
  const cls = "size-3.5";
  switch (category) {
    case "login":
      return <User className={cls} />;
    case "api_key":
      return <KeyRound className={cls} />;
    case "token":
      return <Clock className={cls} />;
    case "totp":
      return <Shield className={cls} />;
    case "key_cert":
      return <FileKey2 className={cls} />;
    case "infra":
      return <Server className={cls} />;
    case "kv":
      return <Braces className={cls} />;
  }
}

interface Props {
  record: ItemRecord | null;
  existingHandles: string[];
  onEdit: (detail: ItemDetail) => void;
  onDelete: (id: string) => Promise<void>;
  onUpdated: (record: ItemRecord) => void;
  onCopy: (value: string, label: string, isSecret: boolean) => void;
  onSecretCopied: (clearSecs: number, label: string) => void;
  onToast: (msg: string, sub?: string) => void;
  onOpenAudit: () => void;
}

export function DetailPane({
  record,
  existingHandles,
  onEdit,
  onDelete,
  onUpdated,
  onCopy,
  onSecretCopied,
  onToast,
  onOpenAudit,
}: Props) {
  const [masked, setMasked] = useState<ItemMaskedDetail | null>(null);
  // On-demand plaintext cache keyed by backend fieldKey (`primary`, `cf:0`, `blob:...`), cleared when hidden or item switches
  const [revealedVals, setRevealedVals] = useState<Record<string, string>>({});
  const [expandedMultiline, setExpandedMultiline] = useState<Record<string, boolean>>({});
  const [totp, setTotp] = useState<TotpCode | null>(null);
  const [audits, setAudits] = useState<AuditEntry[]>([]);
  const [copiedRef, setCopiedRef] = useState(false);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));

  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [domainDialogOpen, setDomainDialogOpen] = useState(false);
  const [domainInput, setDomainInput] = useState("");
  const [aiDescDialogOpen, setAiDescDialogOpen] = useState(false);
  const [aiDescInput, setAiDescInput] = useState("");
  const [renewDialogOpen, setRenewDialogOpen] = useState(false);
  const [renewInput, setRenewInput] = useState("");
  const [savingPatch, setSavingPatch] = useState(false);

  useEffect(() => {
    setRevealedVals({});
    setExpandedMultiline({});
    setTotp(null);
    setAudits([]);
    if (!record) {
      setMasked(null);
      return;
    }
    let alive = true;
    api
      .getItemMasked(record.id)
      .then((d) => alive && setMasked(d))
      .catch(() => {});

    if (record.meta.handle) {
      const h = record.meta.handle;
      api
        .listAudits(40)
        .then((list) => {
          if (!alive) return;
          setAudits(list.filter((e) => e.handles.includes(h)).slice(0, 3));
        })
        .catch(() => {});
    }
    return () => {
      alive = false;
    };
  }, [record?.id, record?.updated_at]);

  // Live TOTP & Token TTL ticker
  useEffect(() => {
    if (!record) return;
    const needTotp = record.meta.has_totp || record.category === "totp";
    const needTick = needTotp || record.category === "token";
    if (!needTick) return;
    let alive = true;
    const poll = () => {
      setNowSec(Math.floor(Date.now() / 1000));
      if (needTotp) {
        api
          .getItemTotp(record.id)
          .then((t) => alive && setTotp(t))
          .catch(() => {});
      }
    };
    poll();
    const timer = setInterval(poll, 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [record?.id, record?.meta.has_totp, record?.category, record?.updated_at]);

  if (!record) {
    return (
      <section className="flex-1 min-w-0 bg-window grid place-items-center text-sm text-ink-3 select-none">
        选择一个条目查看详情
      </section>
    );
  }

  const meta = record.meta;
  const access = getAiAccess(record);
  const effectiveRef =
    meta.handle?.trim() || slugifyRef(meta.title, existingHandles, record.category);
  const ttl = record.category === "token" ? formatTtl(record.expires_at, meta.ttl_seconds, nowSec) : null;

  const patchAiMeta = async (
    patch: {
      aiVisible?: boolean;
      aiPolicy?: ItemRecord["ai_policy"];
      handle?: string | null;
      allowedDomains?: string[];
      aiDescription?: string | null;
    },
    toastTitle?: string,
    toastSub?: string
  ) => {
    if (savingPatch) return;
    setSavingPatch(true);
    try {
      const updated = await api.patchItemAiMeta({
        id: record.id,
        aiVisible: patch.aiVisible ?? record.ai_visible,
        aiPolicy: patch.aiPolicy ?? record.ai_policy,
        handle: patch.handle !== undefined ? patch.handle : (meta.handle ?? null),
        allowedDomains: patch.allowedDomains ?? meta.allowed_domains,
        aiDescription:
          patch.aiDescription !== undefined
            ? patch.aiDescription
            : (meta.ai_description ?? null),
      });
      onUpdated(updated);
      const refreshed = await api.getItemMasked(updated.id);
      setMasked(refreshed);
      if (toastTitle) onToast(toastTitle, toastSub);
    } catch (e) {
      onToast("保存失败", String(e));
    } finally {
      setSavingPatch(false);
    }
  };

  const handleAccessChange = (next: AiAccess) => {
    if (next === access) return;
    const mapped = accessToBackend(next);
    const needHandle = mapped.ai_visible && !meta.handle?.trim();
    const generated = needHandle
      ? slugifyRef(meta.title, existingHandles, record.category)
      : (meta.handle ?? null);
    patchAiMeta(
      {
        aiVisible: mapped.ai_visible,
        aiPolicy: mapped.ai_policy,
        handle: generated,
      },
      `AI 权限已切换为「${ACCESS_META[next].label}」`,
      needHandle ? `已自动生成引用名 {{${generated}}}` : undefined
    );
  };

  const handleSaveAiDesc = async () => {
    setAiDescDialogOpen(false);
    await patchAiMeta(
      { aiDescription: aiDescInput.trim() || null },
      "已更新给 AI 看的说明"
    );
  };

  const handleAddDomain = async () => {
    const clean = domainInput
      .trim()
      .replace(/^https?:\/\//i, "")
      .replace(/\/.*$/, "")
      .toLowerCase();
    if (!clean) return;
    if (meta.allowed_domains.includes(clean)) {
      setDomainInput("");
      setDomainDialogOpen(false);
      return;
    }
    setDomainDialogOpen(false);
    setDomainInput("");
    await patchAiMeta(
      { allowedDomains: [...meta.allowed_domains, clean] },
      "已添加允许发送的网站",
      clean
    );
  };

  const handleRemoveDomain = (domain: string) => {
    patchAiMeta(
      { allowedDomains: meta.allowed_domains.filter((d) => d !== domain) },
      "已移除网站",
      domain
    );
  };

  const handleQuickRenewFromClipboard = async () => {
    try {
      const clip = (await navigator.clipboard.readText()).trim();
      if (!clip) {
        setRenewInput("");
        setRenewDialogOpen(true);
        return;
      }
      const updated = await api.renewToken(record.id, clip);
      onUpdated(updated);
      setRevealedVals({});
      const refreshed = await api.getItemMasked(updated.id);
      setMasked(refreshed);
      onToast("已用剪贴板中的新 Token 续期", "有效期已重新开始计算");
    } catch {
      setRenewInput("");
      setRenewDialogOpen(true);
    }
  };

  const handleManualRenew = async () => {
    const val = renewInput.trim();
    if (!val) return;
    try {
      const updated = await api.renewToken(record.id, val);
      onUpdated(updated);
      setRevealedVals({});
      const refreshed = await api.getItemMasked(updated.id);
      setMasked(refreshed);
      setRenewInput("");
      setRenewDialogOpen(false);
      onToast("Token 已续期", "有效期已重新开始计算");
    } catch (e) {
      onToast("续期失败", String(e));
    }
  };

  const copyRef = () => {
    onCopy(`{{${effectiveRef}}}`, `已复制 {{${effectiveRef}}}`, false);
    setCopiedRef(true);
    setTimeout(() => setCopiedRef(false), 1400);
  };

  const toggleReveal = async (fieldKey: string) => {
    if (fieldKey in revealedVals) {
      setRevealedVals((prev) => {
        const next = { ...prev };
        delete next[fieldKey];
        return next;
      });
      return;
    }
    try {
      const plain = await api.revealItemField(record.id, fieldKey);
      setRevealedVals((prev) => ({ ...prev, [fieldKey]: plain }));
    } catch (e) {
      onToast("读取失败", String(e));
    }
  };

  const copyFromDaemon = async (fieldKey: string, label: string) => {
    try {
      const clearSecs = await api.copyItemField(record.id, fieldKey);
      onSecretCopied(clearSecs, label);
    } catch (e) {
      onToast("复制失败", String(e));
    }
  };

  const exportAttachment = async (blobId: string, filename: string) => {
    try {
      const path = await api.exportAttachmentFile(record.id, blobId);
      onToast(`已导出 ${filename}`, path);
    } catch (e) {
      onToast("导出失败", String(e));
    }
  };

  const renderMultilineFieldRow = (key: string, f: MaskedCustomField, idx: number) => {
    const label = f.key || `字段 ${idx + 1}`;
    const fieldKey = `cf:${idx}`;
    const plainValue = f.is_secret ? revealedVals[fieldKey] : f.display_value;
    const isExpanded = f.is_secret
      ? revealedVals[fieldKey] !== undefined
      : Boolean(expandedMultiline[key]);
    const summaryText = `${f.line_count ?? 1} 行 · ${formatFileSize(f.byte_size ?? 0)}`;

    const handleToggle = () => {
      if (f.is_secret) {
        toggleReveal(fieldKey);
      } else {
        setExpandedMultiline((prev) => ({ ...prev, [key]: !prev[key] }));
      }
    };

    return (
      <div key={key} className="group px-4 py-3 border-b border-line last:border-b-0">
        <div className="flex items-center gap-3">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-sm text-ink-2 font-mono">{label}</span>
              <span className="px-1.5 py-0.5 rounded bg-window border border-line text-[11px] text-ink-3 tabular">
                多行 · {summaryText}
              </span>
            </div>
            {!isExpanded && (
              <div className="text-xs text-ink-3 mt-1 truncate">
                {f.is_secret ? "保密多行内容已折叠，点击右侧眼睛展开查看" : "多行内容已折叠，点击展开查看"}
              </div>
            )}
          </div>
          <div className="flex items-center gap-0.5 opacity-70 group-hover:opacity-100 transition shrink-0">
            <button
              type="button"
              onClick={handleToggle}
              title={isExpanded ? "收起" : "展开查看"}
              aria-label={isExpanded ? "收起" : "展开查看"}
              className={PLAIN_ICON_BTN_CLS}
            >
              {f.is_secret ? (
                isExpanded ? <EyeOff className="size-4" /> : <Eye className="size-4" />
              ) : isExpanded ? (
                <ChevronDown className="size-4" />
              ) : (
                <ChevronRight className="size-4" />
              )}
            </button>
            <button
              type="button"
              onClick={() => copyFromDaemon(fieldKey, `已复制 ${label}`)}
              title="复制完整多行内容"
              aria-label="复制"
              className={PLAIN_ICON_BTN_CLS}
            >
              <Copy className="size-4" />
            </button>
          </div>
        </div>
        {isExpanded && plainValue !== undefined && (
          <pre className="mt-2.5 p-3 rounded-xl bg-window border border-line font-mono text-xs text-ink leading-relaxed max-h-56 overflow-auto whitespace-pre select-all">
            {plainValue}
          </pre>
        )}
      </div>
    );
  };

  const renderAttachmentRow = (att: AttachmentMeta, fieldLabel?: string) => {
    const previewKey = `blob:${att.blob_id}`;
    const previewText = revealedVals[previewKey];
    const canPreview = !att.is_binary && att.size <= 512 * 1024;
    const aiKey = fieldLabel || att.alias;
    const showAiHint = access !== "off" && att.ai_accessible && Boolean(aiKey);
    return (
      <div
        key={`att-${att.blob_id}`}
        className="group px-4 py-3 border-b border-line last:border-b-0"
      >
        <div className="flex items-start gap-3">
          <span className="size-9 rounded-lg bg-window border border-line grid place-items-center text-ink-2 shrink-0 mt-0.5">
            {att.is_binary ? <FileKey2 className="size-4" /> : <FileText className="size-4" />}
          </span>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              {fieldLabel && (
                <span className="text-sm text-ink-2 font-mono">{fieldLabel}</span>
              )}
              <span className="px-2 py-0.5 rounded-md bg-window border border-line font-mono text-xs text-ink truncate max-w-[260px]">
                {att.filename}
              </span>
              {!att.ai_accessible && access !== "off" && (
                <span className="px-1.5 py-0.5 rounded bg-window border border-line text-[11px] text-ink-3">
                  仅自己可见
                </span>
              )}
            </div>
            <div className="text-xs text-ink-3 mt-1 flex items-center gap-1.5 flex-wrap">
              <span>{fileBadgeLabel(att.filename, att.is_binary)}</span>
              <span>·</span>
              <span className="tabular">{formatFileSize(att.size)}</span>
              {att.sha256 && (
                <>
                  <span>·</span>
                  <span className="font-mono">{att.sha256}</span>
                </>
              )}
            </div>
            {showAiHint && aiKey && (
              <div className="mt-1.5 flex items-center gap-1.5 flex-wrap text-[11px] text-ink-3">
                <span>AI 引用：</span>
                <button
                  type="button"
                  onClick={() =>
                    onCopy(
                      `{{${effectiveRef}.${aiKey}.file}}`,
                      `已复制 {{${effectiveRef}.${aiKey}.file}}`,
                      false
                    )
                  }
                  className="font-mono px-1.5 py-0.5 rounded bg-window border border-line text-ink-2 hover:text-accent-ink hover:border-accent-line cursor-pointer transition"
                  title="点击复制临时文件引用（0600 落盘、用完即覆零销毁）"
                >
                  {`{{${effectiveRef}.${aiKey}.file}}`}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onCopy(
                      `{{${effectiveRef}.${aiKey}.base64}}`,
                      `已复制 {{${effectiveRef}.${aiKey}.base64}}`,
                      false
                    )
                  }
                  className="font-mono px-1.5 py-0.5 rounded bg-window border border-line text-ink-2 hover:text-accent-ink hover:border-accent-line cursor-pointer transition"
                  title="点击复制 Base64 环境变量引用"
                >
                  {`{{${effectiveRef}.${aiKey}.base64}}`}
                </button>
              </div>
            )}
          </div>
          <div className="flex items-center gap-0.5 opacity-70 group-hover:opacity-100 transition shrink-0">
            {canPreview && (
              <button
                type="button"
                onClick={() => toggleReveal(previewKey)}
                title={previewText !== undefined ? "隐藏内容" : "查看文本内容"}
                aria-label={previewText !== undefined ? "隐藏内容" : "查看文本内容"}
                className={PLAIN_ICON_BTN_CLS}
              >
                {previewText !== undefined ? (
                  <EyeOff className="size-4" />
                ) : (
                  <Eye className="size-4" />
                )}
              </button>
            )}
            <button
              type="button"
              onClick={() =>
                copyFromDaemon(
                  att.is_binary ? `blob_b64:${att.blob_id}` : `blob_text:${att.blob_id}`,
                  att.is_binary ? `已复制 ${att.filename} 的 Base64` : `已复制 ${att.filename} 内容`
                )
              }
              title={att.is_binary ? "复制 Base64" : "复制文件内容"}
              aria-label="复制"
              className={PLAIN_ICON_BTN_CLS}
            >
              <Copy className="size-4" />
            </button>
            <button
              type="button"
              onClick={() => exportAttachment(att.blob_id, att.filename)}
              title="导出原文件到下载目录（0600）"
              aria-label="导出文件"
              className={PLAIN_ICON_BTN_CLS}
            >
              <Download className="size-4" />
            </button>
          </div>
        </div>
        {previewText !== undefined && (
          <pre className="mt-2.5 p-3 rounded-xl bg-window border border-line font-mono text-xs text-ink leading-relaxed max-h-56 overflow-auto whitespace-pre select-all">
            {previewText}
          </pre>
        )}
      </div>
    );
  };

  const openExternal = (rawUrl: string) => {
    const full = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    api.openUrl(full).catch(() => onToast("打开链接失败"));
  };

  const renderFieldRow = (
    key: string,
    label: string,
    displayValue: string,
    opts?: {
      isSecret?: boolean;
      backendFieldKey?: string;
      mono?: boolean;
      url?: boolean;
      sub?: string;
    }
  ) => {
    const isSecret = opts?.isSecret ?? false;
    const mono = opts?.mono ?? true;
    const fieldKey = opts?.backendFieldKey;
    const plainValue = fieldKey ? revealedVals[fieldKey] : undefined;
    const shown = !isSecret || plainValue !== undefined;
    return (
      <div
        key={key}
        className="group min-h-[60px] px-4 py-2.5 flex items-center gap-3 border-b border-line last:border-b-0"
      >
        <div className="flex-1 min-w-0">
          <div className="text-sm text-ink-2 mb-0.5">{label}</div>
          <div
            className={`${
              mono ? "font-mono text-[14.5px] tracking-wide" : "text-base"
            } truncate text-ink`}
          >
            {shown ? (
              plainValue ?? displayValue
            ) : (
              <span className="text-ink-2 tracking-[0.12em]">
                {displayValue}
              </span>
            )}
          </div>
          {opts?.sub && (
            <div className="text-xs text-ink-3 mt-0.5">{opts.sub}</div>
          )}
        </div>
        <div className="flex items-center gap-0.5 opacity-60 group-hover:opacity-100 transition">
          {isSecret && fieldKey && (
            <button
              type="button"
              onClick={() => toggleReveal(fieldKey)}
              title={shown ? "隐藏" : "显示"}
              aria-label={shown ? "隐藏" : "显示"}
              className={PLAIN_ICON_BTN_CLS}
            >
              {shown ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
            </button>
          )}
          {opts?.url ? (
            <button
              type="button"
              onClick={() => openExternal(displayValue)}
              title="在浏览器打开"
              aria-label="在浏览器打开"
              className={PLAIN_ICON_BTN_CLS}
            >
              <ExternalLink className="size-4" />
            </button>
          ) : (
            <button
              type="button"
              onClick={() =>
                fieldKey
                  ? copyFromDaemon(fieldKey, `已复制 ${label}`)
                  : onCopy(displayValue, `已复制 ${label}`, false)
              }
              title={isSecret ? "复制（30 秒后自动清除剪贴板）" : "复制"}
              aria-label="复制"
              className={PLAIN_ICON_BTN_CLS}
            >
              <Copy className="size-4" />
            </button>
          )}
        </div>
      </div>
    );
  };

  const renderTotpRow = () => {
    const rem = totp?.remaining ?? 30;
    const period = totp?.period ?? 30;
    const C = 2 * Math.PI * 9;
    const codeStr = totp
      ? `${totp.code.slice(0, 3)} ${totp.code.slice(3)}`
      : "--- ---";
    return (
      <div
        key="totp-live"
        className="group min-h-[64px] px-4 py-2.5 flex items-center gap-3 border-b border-line last:border-b-0"
      >
        <div className="flex-1 min-w-0">
          <div className="text-sm text-ink-2 mb-0.5">两步验证码</div>
          <div className="font-mono text-[22px] font-semibold tracking-[0.14em] tabular text-ink">
            {codeStr}
          </div>
        </div>
        <span className="relative size-8 grid place-items-center shrink-0">
          <svg viewBox="0 0 22 22" className="absolute inset-0 -rotate-90">
            <circle
              cx="11"
              cy="11"
              r="9"
              fill="none"
              stroke="var(--c-line-strong)"
              strokeWidth="2"
            />
            <circle
              cx="11"
              cy="11"
              r="9"
              fill="none"
              stroke={rem <= 5 ? "var(--c-warn)" : "var(--c-accent)"}
              strokeWidth="2"
              strokeLinecap="round"
              strokeDasharray={C}
              strokeDashoffset={C * (1 - rem / period)}
              className="transition-[stroke-dashoffset] duration-300"
            />
          </svg>
          <span className="text-[11px] tabular text-ink-2">{rem}</span>
        </span>
        <div className="flex items-center gap-0.5 opacity-60 group-hover:opacity-100 transition">
          <button
            type="button"
            disabled={!totp}
            onClick={() => copyFromDaemon("totp", "已复制验证码")}
            title="复制验证码"
            aria-label="复制验证码"
            className={PLAIN_ICON_BTN_CLS}
          >
            <Copy className="size-4" />
          </button>
        </div>
      </div>
    );
  };

  const renderCredentials = () => {
    const rows: React.ReactNode[] = [];
    const primaryMasked = masked?.primary_masked ?? "";
    const customFields = masked?.custom_fields ?? [];

    switch (record.category) {
      case "api_key":
        if (primaryMasked) {
          rows.push(
            renderFieldRow("primary", "API Key", primaryMasked, {
              isSecret: true,
              backendFieldKey: "primary",
            })
          );
        }
        if (meta.provider) {
          rows.push(renderFieldRow("provider", "服务商", meta.provider, { mono: false }));
        }
        if (meta.url) {
          rows.push(renderFieldRow("url", "控制台网址", meta.url, { mono: false, url: true }));
        }
        break;

      case "login":
        if (meta.username) {
          rows.push(renderFieldRow("username", "用户名", meta.username, { mono: false }));
        }
        if (primaryMasked) {
          rows.push(
            renderFieldRow("primary", "密码", primaryMasked, {
              isSecret: true,
              backendFieldKey: "primary",
            })
          );
        }
        if (meta.has_totp) {
          rows.push(renderTotpRow());
        }
        if (meta.url) {
          rows.push(renderFieldRow("url", "登录网址", meta.url, { mono: false, url: true }));
        }
        break;

      case "totp":
        rows.push(renderTotpRow());
        if (meta.username) {
          rows.push(renderFieldRow("username", "账号", meta.username, { mono: false }));
        }
        if (meta.url) {
          rows.push(renderFieldRow("url", "网站", meta.url, { mono: false, url: true }));
        }
        break;

      case "key_cert": {
        const plainKey = revealedVals["primary"];
        const isBinary = Boolean(meta.is_binary);
        rows.push(
          <div key="key-cert-primary" className="px-4 py-3.5 border-b border-line last:border-b-0">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 flex-wrap mb-1">
                  <span className="text-sm text-ink-2">
                    {isBinary ? "二进制密钥 / 证书文件" : "私钥 / 证书正文"}
                  </span>
                  {meta.key_filename && (
                    <span className="px-2 py-0.5 rounded-md bg-window border border-line font-mono text-xs text-ink">
                      {meta.key_filename}
                    </span>
                  )}
                </div>
                <div className="text-sm font-medium text-ink">
                  {primaryMasked || (isBinary ? "二进制密钥" : "已保存私钥")}
                </div>
                {meta.key_fingerprint && (
                  <div className="mt-1 font-mono text-xs text-ink-3">
                    指纹：{meta.key_fingerprint}
                  </div>
                )}
              </div>
              <div className="flex items-center gap-0.5 shrink-0">
                {!isBinary && masked?.has_primary && (
                  <button
                    type="button"
                    onClick={() => toggleReveal("primary")}
                    title={plainKey !== undefined ? "隐藏原文" : "查看原文"}
                    aria-label={plainKey !== undefined ? "隐藏原文" : "查看原文"}
                    className={PLAIN_ICON_BTN_CLS}
                  >
                    {plainKey !== undefined ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                  </button>
                )}
                {masked?.has_primary && (
                  <button
                    type="button"
                    onClick={() =>
                      copyFromDaemon(
                        isBinary ? "primary_base64" : "primary",
                        isBinary ? "已复制 Base64" : "已复制私钥原文"
                      )
                    }
                    title={isBinary ? "复制 Base64" : "复制私钥原文"}
                    aria-label="复制"
                    className={PLAIN_ICON_BTN_CLS}
                  >
                    <Copy className="size-4" />
                  </button>
                )}
              </div>
            </div>
            {!isBinary && plainKey !== undefined && (
              <pre className="mt-3 p-3 rounded-xl bg-window border border-line font-mono text-xs text-ink leading-relaxed max-h-56 overflow-auto whitespace-pre select-all">
                {plainKey}
              </pre>
            )}
            {isBinary && (
              <div className="mt-2 text-xs text-ink-3">
                二进制文件不展示文本预览；可点右上角「复制 Base64」粘贴到 CI/Secrets，或「导出文件」还原原始文件。
              </div>
            )}
          </div>
        );

        if (meta.public_key) {
          rows.push(
            <div key="key-cert-pubkey" className="group px-4 py-3 border-b border-line last:border-b-0">
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="text-sm text-ink-2">对应公钥 / 证书</span>
                <button
                  type="button"
                  onClick={() => copyFromDaemon("public_key", "已复制公钥")}
                  title="复制公钥"
                  aria-label="复制公钥"
                  className={PLAIN_ICON_BTN_CLS}
                >
                  <Copy className="size-4" />
                </button>
              </div>
              <pre className="font-mono text-xs text-ink leading-relaxed max-h-24 overflow-auto whitespace-pre-wrap break-all select-all">
                {meta.public_key}
              </pre>
            </div>
          );
        }

        if (record.expires_at) {
          const expDate = new Date(record.expires_at * 1000).toISOString().slice(0, 10);
          const certTtl = formatTtl(record.expires_at, null, nowSec);
          rows.push(
            <div key="key-cert-expiry" className="px-4 py-3 border-b border-line last:border-b-0 flex items-center justify-between text-sm">
              <span className="text-ink-2">到期日期</span>
              <span className={`tabular font-medium ${certTtl.cls}`}>
                {expDate} · {certTtl.expired ? "已过期" : `还剩 ${certTtl.text}`}
              </span>
            </div>
          );
        }

        customFields.forEach((f, idx) => {
          const label = f.key.toLowerCase() === "passphrase" ? "密码短语 Passphrase" : f.key || `字段 ${idx + 1}`;
          rows.push(
            renderFieldRow(`kc-${idx}`, label, f.display_value, {
              isSecret: f.is_secret,
              backendFieldKey: f.is_secret ? `cf:${idx}` : undefined,
              mono: true,
            })
          );
        });
        break;
      }

      case "infra": {
        if (meta.host) {
          const addr = meta.port ? `${meta.host}:${meta.port}` : meta.host;
          const protoTag = meta.protocol ? meta.protocol.toUpperCase() : undefined;
          rows.push(
            renderFieldRow("host", protoTag ? `主机地址（${protoTag}）` : "主机地址", addr, {
              mono: true,
            })
          );
        }
        if (meta.username) {
          rows.push(renderFieldRow("username", "用户名", meta.username, { mono: false }));
        }
        if (primaryMasked) {
          rows.push(
            renderFieldRow("primary", "登录密码", primaryMasked, {
              isSecret: true,
              backendFieldKey: "primary",
            })
          );
        }
        if (masked?.has_ssh_key) {
          const plainSsh = revealedVals["ssh_key"];
          rows.push(
            <div key="infra-ssh-key" className="group px-4 py-3.5 border-b border-line last:border-b-0">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap mb-1">
                    <span className="text-sm text-ink-2">SSH 私钥</span>
                    {meta.ssh_key_filename && (
                      <span className="px-2 py-0.5 rounded-md bg-window border border-line font-mono text-xs text-ink">
                        {meta.ssh_key_filename}
                      </span>
                    )}
                  </div>
                  <div className="text-sm font-medium text-ink">
                    {masked.ssh_key_masked || "已保存 SSH 私钥"}
                  </div>
                  {access !== "off" && (
                    <div className="mt-1 text-xs text-ink-3">
                      AI 可用 <span className="font-mono text-ink-2">{`{{${effectiveRef}.file}}`}</span>{" "}
                      注入临时 0600 私钥文件（命令结束自动销毁）
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-0.5 opacity-70 group-hover:opacity-100 transition shrink-0">
                  <button
                    type="button"
                    onClick={() => toggleReveal("ssh_key")}
                    title={plainSsh !== undefined ? "隐藏私钥" : "查看私钥"}
                    aria-label={plainSsh !== undefined ? "隐藏私钥" : "查看私钥"}
                    className={PLAIN_ICON_BTN_CLS}
                  >
                    {plainSsh !== undefined ? (
                      <EyeOff className="size-4" />
                    ) : (
                      <Eye className="size-4" />
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => copyFromDaemon("ssh_key", "已复制 SSH 私钥")}
                    title="复制 SSH 私钥"
                    aria-label="复制 SSH 私钥"
                    className={PLAIN_ICON_BTN_CLS}
                  >
                    <Copy className="size-4" />
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        const path = await api.exportKeyFile(record.id);
                        onToast("已导出 SSH 私钥（0600）", path);
                      } catch (e) {
                        onToast("导出失败", String(e));
                      }
                    }}
                    title="导出 SSH 私钥文件（0600）"
                    aria-label="导出 SSH 私钥文件"
                    className={PLAIN_ICON_BTN_CLS}
                  >
                    <Download className="size-4" />
                  </button>
                </div>
              </div>
              {plainSsh !== undefined && (
                <pre className="mt-3 p-3 rounded-xl bg-window border border-line font-mono text-xs text-ink leading-relaxed max-h-56 overflow-auto whitespace-pre select-all">
                  {plainSsh}
                </pre>
              )}
            </div>
          );
          if (masked.has_ssh_passphrase) {
            rows.push(
              renderFieldRow("infra-passphrase", "私钥密码短语 Passphrase", "••••••••••••", {
                isSecret: true,
                backendFieldKey: "ssh_passphrase",
              })
            );
          }
          if (meta.public_key) {
            rows.push(
              <div key="infra-pubkey" className="group px-4 py-3 border-b border-line last:border-b-0">
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-sm text-ink-2">SSH 公钥</span>
                  <button
                    type="button"
                    onClick={() => copyFromDaemon("public_key", "已复制公钥")}
                    title="复制公钥"
                    aria-label="复制公钥"
                    className={PLAIN_ICON_BTN_CLS}
                  >
                    <Copy className="size-4" />
                  </button>
                </div>
                <pre className="font-mono text-xs text-ink leading-relaxed max-h-20 overflow-auto whitespace-pre-wrap break-all select-all">
                  {meta.public_key}
                </pre>
              </div>
            );
          }
        }
        if (masked?.has_auth_token && masked.auth_token_masked) {
          rows.push(
            renderFieldRow("infra-token", "连接串 / 访问令牌", masked.auth_token_masked, {
              isSecret: true,
              backendFieldKey: "auth_token",
            })
          );
        }
        if (meta.has_totp) {
          rows.push(renderTotpRow());
        }
        if (meta.jump_host) {
          rows.push(renderFieldRow("jump-host", "跳板机 / ProxyJump", meta.jump_host, { mono: true }));
        }
        if (meta.mac_address) {
          rows.push(renderFieldRow("mac", "MAC 地址", meta.mac_address, { mono: true }));
        }
        if (meta.asset_id) {
          rows.push(renderFieldRow("asset", "资产编号", meta.asset_id, { mono: true }));
        }
        if (meta.url) {
          rows.push(renderFieldRow("url", "管理网址", meta.url, { mono: false, url: true }));
        }
        break;
      }

      case "kv":
        if (primaryMasked) {
          rows.push(
            renderFieldRow("primary", "主密钥", primaryMasked, {
              isSecret: true,
              backendFieldKey: "primary",
            })
          );
        }
        customFields.forEach((f, idx) => {
          if (f.kind === "file" && f.blob_id) {
            const att = meta.attachments?.find((a) => a.blob_id === f.blob_id);
            if (att) {
              rows.push(renderAttachmentRow(att, f.key || `文件 ${idx + 1}`));
              return;
            }
          }
          if (f.kind === "multiline") {
            rows.push(renderMultilineFieldRow(`kv-${idx}`, f, idx));
            return;
          }
          rows.push(
            renderFieldRow(`kv-${idx}`, f.key || `字段 ${idx + 1}`, f.display_value, {
              isSecret: f.is_secret,
              backendFieldKey: f.is_secret ? `cf:${idx}` : undefined,
              mono: true,
            })
          );
        });
        break;

      case "token":
        if (primaryMasked) {
          rows.push(
            renderFieldRow("primary", "Token", primaryMasked, {
              isSecret: true,
              backendFieldKey: "primary",
            })
          );
        }
        if (meta.url) {
          rows.push(renderFieldRow("url", "网址", meta.url, { mono: false, url: true }));
        }
        if (ttl) {
          rows.push(
            <div key="token-ttl" className="px-4 py-3.5 border-b border-line last:border-b-0">
              <div className="flex items-center justify-between text-sm mb-2">
                <span className="text-ink-2">有效期</span>
                <span className={`tabular font-medium ${ttl.cls}`}>
                  {ttl.expired ? "已过期" : `还剩 ${ttl.text}`}
                </span>
              </div>
              <div className="h-1.5 rounded-full bg-press overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all ${
                    ttl.expired ? "bg-bad" : ttl.soon ? "bg-warn" : "bg-accent"
                  }`}
                  style={{ width: `${Math.round(ttl.pct * 100)}%` }}
                />
              </div>
              <div className="flex items-center gap-3 mt-3 flex-wrap">
                <GlassButton
                  size="sm"
                  icon={<RefreshCw className="size-3.5" />}
                  iconPosition="start"
                  onClick={handleQuickRenewFromClipboard}
                >
                  粘贴新 Token 并续期
                </GlassButton>
                <button
                  type="button"
                  onClick={() => {
                    setRenewInput("");
                    setRenewDialogOpen(true);
                  }}
                  className="text-xs text-ink-2 hover:text-ink hover:underline cursor-pointer"
                >
                  手动输入
                </button>
              </div>
            </div>
          );
        }
        break;
    }

    // Extra custom fields on categories that don't render customFields inline
    if (record.category !== "kv" && record.category !== "key_cert" && customFields.length) {
      customFields.forEach((f, idx) => {
        rows.push(
          renderFieldRow(`cf-${idx}`, f.key || `自定义字段 ${idx + 1}`, f.display_value, {
            isSecret: f.is_secret,
            backendFieldKey: f.is_secret ? `cf:${idx}` : undefined,
            mono: true,
          })
        );
      });
    }

    if (meta.notes?.trim()) {
      rows.push(
        <div
          key="notes"
          className="px-4 py-3 border-b border-line last:border-b-0"
        >
          <div className="text-sm text-ink-2 mb-1">备注</div>
          <div className="text-sm text-ink whitespace-pre-wrap leading-relaxed">
            {meta.notes}
          </div>
        </div>
      );
    }

    if (!rows.length) {
      return (
        <div className="px-4 py-5 text-sm text-ink-3 text-center">
          还没有填写凭据内容，点右上角「编辑」补充
        </div>
      );
    }
    return rows;
  };

  const aiSummary =
    access === "off"
      ? "AI 助手看不到这个条目，也无法使用它。"
      : access === "ask" ? (
          <>
            AI 助手可以用 <RefChip name={effectiveRef} /> 引用它；每次使用前，Siphon 会弹窗请你确认。
          </>
        ) : (
          <>
            AI 助手可以用 <RefChip name={effectiveRef} /> 直接使用它，但只会发往下面允许的网站。
          </>
        );

  return (
    <section className="flex-1 min-w-0 bg-window scroll-y">
      <div className="max-w-[680px] mx-auto px-8 pt-7 pb-10 flex flex-col gap-7">
        {/* Header */}
        <div className="flex items-start gap-4">
          <ItemTile title={meta.title} size={56} radius={15} />
          <div className="flex-1 min-w-0 pt-0.5">
            <h2 className="text-xl font-semibold tracking-tight text-ink truncate">
              {meta.title}
            </h2>
            <div className="mt-1 flex items-center gap-2 text-sm text-ink-2 flex-wrap">
              <span className="inline-flex items-center gap-1">
                <CatMiniIcon category={record.category} />
                {CATEGORIES[record.category].label}
              </span>
              <span className="text-ink-3">·</span>
              <span>{lifecycleSummary(record)}</span>
              <span className="text-ink-3">·</span>
              <span>更新于 {formatRelativeTime(record.updated_at)}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 pt-1 shrink-0">
            <GlassButton
              size="sm"
              icon={<Pencil className="size-3.5" />}
              iconPosition="start"
              onClick={async () => {
                const d = await api.getItemDetail(record.id);
                onEdit(d);
              }}
            >
              编辑
            </GlassButton>
            <GlassDropdownMenu>
              <GlassDropdownMenuTrigger asChild>
                <GlassButton
                  size="sm"
                  className="w-8 !px-0"
                  aria-label="更多操作"
                  title="更多"
                >
                  <MoreHorizontal className="size-4" />
                </GlassButton>
              </GlassDropdownMenuTrigger>
              <GlassDropdownMenuContent>
                {access !== "off" && (
                  <>
                    <GlassDropdownMenuItem onSelect={copyRef}>
                      复制 AI 引用名 {`{{${effectiveRef}}}`}
                    </GlassDropdownMenuItem>
                    <GlassDropdownMenuSeparator />
                  </>
                )}
                <GlassDropdownMenuItem
                  destructive
                  onSelect={() => setDeleteDialogOpen(true)}
                >
                  删除这个条目…
                </GlassDropdownMenuItem>
              </GlassDropdownMenuContent>
            </GlassDropdownMenu>
          </div>
        </div>

        {/* Token expiring / expired banner */}
        {ttl && ttl.soon && (
          <div
            className={`rounded-xl px-4 py-3 flex items-center gap-3 text-sm ${
              ttl.expired ? "bg-bad-soft" : "bg-warn-soft"
            }`}
          >
            <Clock
              className={`size-[18px] shrink-0 ${
                ttl.expired ? "text-bad" : "text-warn"
              }`}
            />
            <span className="flex-1 text-ink">
              {ttl.expired ? (
                "这个 Token 已经过期，AI 将无法使用。"
              ) : (
                <>
                  这个 Token 将在 <b className="tabular">{ttl.text}</b> 后过期，过期后 AI 将无法使用。
                </>
              )}
            </span>
            <GlassButton size="sm" onClick={handleQuickRenewFromClipboard}>
              现在续期
            </GlassButton>
          </div>
        )}

        {/* Section 1: Credentials */}
        <section>
          <div className="flex items-center mb-2.5">
            <h3 className="text-md font-semibold text-ink">凭据</h3>
            {record.category === "login" && meta.username && masked?.has_primary && (
              <button
                type="button"
                onClick={() => copyFromDaemon("login_bundle", "已复制账号和密码")}
                className="focus-glow ml-auto inline-flex items-center gap-1.5 text-sm text-ink-2 hover:text-ink px-2 py-1 -mr-2 rounded-lg hover:bg-hover transition cursor-pointer"
              >
                <Copy className="size-3.5" />
                复制账号和密码
              </button>
            )}
            {record.category === "kv" &&
              (masked?.custom_fields?.some((f) => f.kind !== "file") ?? false) && (
              <button
                type="button"
                onClick={() => copyFromDaemon("kv_env", "已复制为 .env 格式")}
                className="focus-glow ml-auto inline-flex items-center gap-1.5 text-sm text-ink-2 hover:text-ink px-2 py-1 -mr-2 rounded-lg hover:bg-hover transition cursor-pointer"
              >
                <Copy className="size-3.5" />
                复制为 .env
              </button>
            )}
            {record.category === "key_cert" && masked?.has_primary && (
              <div className="ml-auto flex items-center gap-1 -mr-2">
                <button
                  type="button"
                  onClick={() => copyFromDaemon("primary_base64", "已复制 Base64")}
                  className="focus-glow inline-flex items-center gap-1.5 text-sm text-ink-2 hover:text-ink px-2 py-1 rounded-lg hover:bg-hover transition cursor-pointer"
                >
                  <Copy className="size-3.5" />
                  复制 Base64
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      const savedPath = await api.exportKeyFile(record.id);
                      onToast("已导出文件（权限 0600）", savedPath);
                    } catch (e) {
                      onToast("导出失败", String(e));
                    }
                  }}
                  className="focus-glow inline-flex items-center gap-1.5 text-sm text-ink-2 hover:text-ink px-2 py-1 rounded-lg hover:bg-hover transition cursor-pointer"
                >
                  <Download className="size-3.5" />
                  导出文件
                </button>
              </div>
            )}
          </div>
          <div className="rounded-2xl bg-group">{renderCredentials()}</div>
        </section>

        {/* Section 1.5: Universal Encrypted Attachments */}
        {(() => {
          const generalAtts = (meta.attachments ?? []).filter((a) => !a.field_key);
          if (generalAtts.length === 0) return null;
          return (
            <section>
              <div className="flex items-center gap-2 mb-2.5">
                <Paperclip className="size-4 text-ink-2" />
                <h3 className="text-md font-semibold text-ink">
                  {record.category === "infra" ? "证书与配置文件" : "加密文件"}
                </h3>
                <span className="text-xs text-ink-3 tabular">
                  {generalAtts.length} 个文件 · 独立加密保存在 Siphon
                </span>
              </div>
              <div className="rounded-2xl bg-group">
                {generalAtts.map((att) => renderAttachmentRow(att))}
              </div>
            </section>
          );
        })()}

        {/* Section 2: AI Access */}
        <section>
          <div className="flex items-center gap-2 mb-2.5">
            <h3 className="text-md font-semibold text-ink">AI 使用权限</h3>
            <span className="group relative text-ink-3 cursor-help">
              <Info className="size-4" />
              <span className="hidden group-hover:block absolute left-6 -top-2 w-[300px] p-3 rounded-xl bg-window shadow-pop text-sm text-ink-2 leading-relaxed font-normal z-20">
                AI 助手（Claude Code、Cursor 等）只会看到「引用名」。真正的密钥在执行时由 Siphon 在本机填入，AI 的输出里如果出现密钥，也会被自动遮盖成{" "}
                <span className="redacted">[已遮盖]</span>。
              </span>
            </span>
          </div>

          <div className="rounded-2xl bg-group">
            <div className="p-4 flex items-start gap-3">
              <span
                className={`size-9 rounded-full grid place-items-center shrink-0 ${
                  access === "off"
                    ? "bg-press text-ink-3"
                    : access === "ask"
                      ? "bg-warn-soft text-warn"
                      : "bg-ok-soft text-ok"
                }`}
              >
                {access === "off" ? (
                  <EyeOff className="size-[18px]" />
                ) : access === "ask" ? (
                  <HelpCircle className="size-[18px]" />
                ) : (
                  <Zap className="size-[18px]" />
                )}
              </span>
              <div className="flex-1 min-w-0">
                <div className="text-base font-medium text-ink">
                  {ACCESS_META[access].label}
                </div>
                <div className="text-sm text-ink-2 mt-0.5 leading-relaxed">
                  {aiSummary}
                </div>
              </div>
            </div>

            <div className="px-4 pb-4">
              <GlassTabs<AiAccess>
                aria-label="AI 使用权限"
                size="sm"
                value={access}
                onValueChange={handleAccessChange}
                className="w-full [&>button]:flex-1"
                options={[
                  { value: "off", label: "不允许" },
                  { value: "ask", label: "每次询问我" },
                  { value: "auto", label: "自动允许" },
                ]}
              />
            </div>

            {access !== "off" && (
              <>
                <div className="border-t border-line px-4 py-3.5 flex items-center gap-3">
                  <div className="flex-1 min-w-0">
                    <div className="text-sm text-ink-2 mb-1">AI 引用名</div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <RefChip
                        name={effectiveRef}
                        copied={copiedRef}
                        onClick={copyRef}
                        title="点击复制引用名"
                      />
                      <span className="text-xs text-ink-3">
                        写在提示词或命令里，执行时自动替换为真实密钥
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={copyRef}
                    title="复制引用名"
                    aria-label="复制引用名"
                    className={PLAIN_ICON_BTN_CLS}
                  >
                    {copiedRef ? (
                      <Check className="size-4 text-ok" />
                    ) : (
                      <Copy className="size-4" />
                    )}
                  </button>
                </div>

                {record.category === "key_cert" && effectiveRef && (
                  <div className="border-t border-line px-4 py-3 flex items-center gap-3">
                    <div className="flex-1 min-w-0">
                      <div className="text-sm text-ink-2 mb-1">临时文件引用（供 ssh -i 等路径参数）</div>
                      <div className="flex items-center gap-2.5 flex-wrap">
                        <RefChip
                          name={`${effectiveRef}.file`}
                          onClick={() => onCopy(`{{${effectiveRef}.file}}`, "已复制临时文件引用", false)}
                          title="点击复制临时文件引用"
                        />
                        <span className="text-xs text-ink-3">
                          执行前写入 0600 临时文件，命令结束立即归零销毁
                        </span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => onCopy(`{{${effectiveRef}.file}}`, "已复制临时文件引用", false)}
                      title="复制临时文件引用"
                      aria-label="复制临时文件引用"
                      className={PLAIN_ICON_BTN_CLS}
                    >
                      <Copy className="size-4" />
                    </button>
                  </div>
                )}

                <div className="border-t border-line px-4 py-3.5">
                  <div className="text-sm text-ink-2 mb-2">只允许发送到这些网站</div>
                  <div className="flex flex-wrap gap-2">
                    {meta.allowed_domains.map((d) => (
                      <span
                        key={d}
                        className="h-7 pl-3 pr-2 rounded-full bg-window border border-line text-sm font-mono text-ink flex items-center gap-1.5"
                      >
                        {d}
                        <button
                          type="button"
                          onClick={() => handleRemoveDomain(d)}
                          aria-label={`移除 ${d}`}
                          className="text-ink-3 hover:text-ink cursor-pointer"
                        >
                          <X className="size-3.5" />
                        </button>
                      </span>
                    ))}
                    <button
                      type="button"
                      onClick={() => {
                        setDomainInput("");
                        setDomainDialogOpen(true);
                      }}
                      className="focus-glow h-7 px-3 rounded-full border border-dashed border-line-strong text-sm text-ink-2 hover:text-ink flex items-center gap-1 cursor-pointer"
                    >
                      <Plus className="size-3.5" />
                      添加网站
                    </button>
                  </div>
                  <div className="text-xs text-ink-3 mt-2">
                    {meta.allowed_domains.length === 0
                      ? "留空默认允许所有网站，不会自动回填；仅在手动添加后启用域名白名单拦截。"
                      : "仅允许发往上述网站；发往其他网站或命令未显式包含域名时会被拦截或要求确认。"}
                  </div>
                </div>

                <div className="group border-t border-line px-4 py-3.5 flex items-start gap-3">
                  <div className="flex-1 min-w-0">
                    <div className="text-sm text-ink-2 mb-1">给 AI 看的说明</div>
                    {meta.ai_description?.trim() ? (
                      <div className="text-sm text-ink whitespace-pre-wrap leading-relaxed">
                        {meta.ai_description}
                      </div>
                    ) : (
                      <div className="text-sm text-ink-3">
                        未填写说明，补充用途或限制条件可帮助 AI 准确判断何时使用它
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setAiDescInput(meta.ai_description ?? "");
                      setAiDescDialogOpen(true);
                    }}
                    title="编辑给 AI 看的说明"
                    aria-label="编辑给 AI 看的说明"
                    className={`${PLAIN_ICON_BTN_CLS} opacity-60 group-hover:opacity-100`}
                  >
                    <Pencil className="size-4" />
                  </button>
                </div>
              </>
            )}
          </div>
        </section>

        {/* Section 3: Recent Activity */}
        <section>
          <div className="flex items-center mb-2.5">
            <h3 className="text-md font-semibold text-ink">最近使用</h3>
            {audits.length > 0 && (
              <button
                type="button"
                onClick={onOpenAudit}
                className="ml-auto text-sm text-accent-ink hover:underline cursor-pointer"
              >
                查看全部
              </button>
            )}
          </div>
          {audits.length === 0 ? (
            <div className="rounded-2xl border border-dashed border-line-strong px-4 py-5 text-sm text-ink-3 text-center">
              还没有 AI 助手使用过它
            </div>
          ) : (
            <div className="rounded-2xl bg-group">
              {audits.map((a) => {
                const statusText =
                  a.redacted_count > 0
                    ? `输出中 ${a.redacted_count} 处密钥已遮盖`
                    : a.decision === "allowed"
                      ? "已允许使用"
                      : a.decision === "domain_blocked"
                        ? "已拦截：目标网站不在允许列表"
                        : "你拒绝了本次请求";
                return (
                  <div
                    key={a.id}
                    className="px-4 py-3 flex items-center gap-3 border-b border-line last:border-b-0"
                  >
                    <span className="size-8 rounded-full bg-window border border-line grid place-items-center text-ink-2 shrink-0">
                      <Terminal className="size-4" />
                    </span>
                    <div className="flex-1 min-w-0">
                      <div className="text-sm text-ink">
                        <span className="font-medium uppercase">{a.source}</span>
                        <span className="text-ink-2"> · {statusText}</span>
                      </div>
                      <div className="text-xs text-ink-3 font-mono truncate">
                        {a.command_summary}
                      </div>
                    </div>
                    <span className="text-xs text-ink-3 whitespace-nowrap">
                      {formatRelativeTime(a.timestamp)}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Delete Alert Dialog */}
      <GlassDialog alert open={deleteDialogOpen} onOpenChange={setDeleteDialogOpen}>
        <GlassDialogContent>
          <GlassDialogIcon className="text-bad">
            <Trash2 />
          </GlassDialogIcon>
          <GlassDialogTitle>删除「{meta.title}」？</GlassDialogTitle>
          <GlassDialogDescription>
            删除后无法撤销，本机加密库中的密钥内容也会一并清除。
          </GlassDialogDescription>
          <GlassDialogFooter>
            <GlassDialogClose variant="quiet">取消</GlassDialogClose>
            <GlassDialogClose
              variant="destructive"
              action={async () => {
                await onDelete(record.id);
              }}
            >
              删除
            </GlassDialogClose>
          </GlassDialogFooter>
        </GlassDialogContent>
      </GlassDialog>

      {/* Add Website Dialog */}
      <GlassDialog open={domainDialogOpen} onOpenChange={setDomainDialogOpen}>
        <GlassDialogContent className="!w-[420px] !p-6 !rounded-[24px] !gap-4">
          <GlassDialogTitle>添加允许发送的网站</GlassDialogTitle>
          <GlassDialogDescription>
            输入网站主机名（例如 api.openai.com），其他网站的请求会被直接拦截。
          </GlassDialogDescription>
          <label className="field h-10 flex items-center px-3">
            <input
              autoFocus
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  handleAddDomain();
                }
              }}
              placeholder="例如：api.openai.com"
              className="flex-1 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
            />
          </label>
          <div className="flex items-center justify-end gap-2.5 pt-1">
            <GlassButton size="md" onClick={() => setDomainDialogOpen(false)}>
              取消
            </GlassButton>
            <GlassButton
              material="tinted"
              size="md"
              onClick={handleAddDomain}
              className={PRIMARY_BTN_CLS}
            >
              添加
            </GlassButton>
          </div>
        </GlassDialogContent>
      </GlassDialog>

      {/* Edit AI Description Dialog */}
      <GlassDialog open={aiDescDialogOpen} onOpenChange={setAiDescDialogOpen}>
        <GlassDialogContent className="!w-[460px] !p-6 !rounded-[24px] !gap-4">
          <GlassDialogTitle>给 AI 看的说明</GlassDialogTitle>
          <GlassDialogDescription>
            AI 发现可用凭据时会读取这段说明，用来判断适用场景和遵守限制。请勿填写密码或密钥明文。
          </GlassDialogDescription>
          <label className="field flex px-3 py-2.5">
            <textarea
              autoFocus
              value={aiDescInput}
              onChange={(e) => setAiDescInput(e.target.value)}
              placeholder="例如：仅用于测试环境，禁止执行删除或扣费操作；对应模型 endpoint 为 ep-xxxx"
              className="w-full h-24 bg-transparent outline-none resize-none text-sm text-ink placeholder:text-ink-3 leading-relaxed"
            />
          </label>
          <div className="flex items-center justify-end gap-2.5 pt-1">
            <GlassButton size="md" onClick={() => setAiDescDialogOpen(false)}>
              取消
            </GlassButton>
            <GlassButton
              material="tinted"
              size="md"
              onClick={handleSaveAiDesc}
              className={PRIMARY_BTN_CLS}
            >
              保存
            </GlassButton>
          </div>
        </GlassDialogContent>
      </GlassDialog>

      {/* Manual Token Renew Dialog */}
      <GlassDialog open={renewDialogOpen} onOpenChange={setRenewDialogOpen}>
        <GlassDialogContent className="!w-[440px] !p-6 !rounded-[24px] !gap-4">
          <GlassDialogTitle>输入新 Token 并续期</GlassDialogTitle>
          <GlassDialogDescription>
            保存后将替换当前 Token，并重新开始计算有效期。
          </GlassDialogDescription>
          <label className="field h-10 flex items-center px-3">
            <input
              autoFocus
              type="password"
              value={renewInput}
              onChange={(e) => setRenewInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  handleManualRenew();
                }
              }}
              placeholder="粘贴新的 Token…"
              className="flex-1 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
            />
          </label>
          <div className="flex items-center justify-end gap-2.5 pt-1">
            <GlassButton size="md" onClick={() => setRenewDialogOpen(false)}>
              取消
            </GlassButton>
            <GlassButton
              material="tinted"
              size="md"
              onClick={handleManualRenew}
              className={PRIMARY_BTN_CLS}
            >
              保存并续期
            </GlassButton>
          </div>
        </GlassDialogContent>
      </GlassDialog>
    </section>
  );
}
