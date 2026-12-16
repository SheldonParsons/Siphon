import { ClipboardEvent, DragEvent, useRef, useState } from "react";
import {
  ArrowLeft,
  Braces,
  ChevronDown,
  ChevronRight,
  ClipboardPaste,
  Clock,
  Dices,
  Eye,
  EyeOff,
  FileKey2,
  HelpCircle,
  KeyRound,
  Lock,
  Plus,
  QrCode,
  Server,
  Shield,
  Trash2,
  Upload,
  User,
  X,
  Zap,
} from "lucide-react";
import {
  api,
  Category,
  CustomField,
  ItemDetail,
  ItemInput,
  ItemRecord,
  Lifecycle,
  TotpAlgorithm,
} from "@/lib/api";
import {
  ACCESS_META,
  accessToBackend,
  AiAccess,
  CATEGORIES,
  generateStrongPassword,
  getAiAccess,
  PLAIN_ICON_BTN_CLS,
  PRIMARY_BTN_CLS,
  randomAlnum6,
  slugifyRef,
} from "@/lib/ui";
import { RefChip } from "./BrandIcons";
import { GlassButton, GlassTabs } from "@/components/liquid-glass";
import { GlassDialog, GlassDialogContent } from "@/components/liquid-glass/glass-dialog";

interface Props {
  open: boolean;
  initial?: ItemDetail | null;
  existingHandles: string[];
  onOpenChange: (open: boolean) => void;
  onSaved: (rec: ItemRecord) => void;
}

const TTL_PRESETS = [
  { value: "3600", label: "1 小时", secs: 3600 },
  { value: "28800", label: "8 小时", secs: 28800 },
  { value: "86400", label: "24 小时", secs: 86400 },
  { value: "604800", label: "7 天", secs: 604800 },
  { value: "custom", label: "自定义", secs: 0 },
];

const CAT_GRID_PRIMARY: Category[] = [
  "api_key",
  "login",
  "token",
  "totp",
  "key_cert",
  "infra",
];

const MAX_KEY_BYTES = 256 * 1024;
const BINARY_KEY_EXTS = new Set(["p12", "pfx", "jks", "keystore", "der", "bin", "kdbx"]);

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function formatBytes(n: number): string {
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

function CatIcon({ cat, className = "size-5" }: { cat: Category; className?: string }) {
  switch (cat) {
    case "api_key":
      return <KeyRound className={className} />;
    case "login":
      return <User className={className} />;
    case "token":
      return <Clock className={className} />;
    case "totp":
      return <Shield className={className} />;
    case "key_cert":
      return <FileKey2 className={className} />;
    case "infra":
      return <Server className={className} />;
    case "kv":
      return <Braces className={className} />;
  }
}

export function ItemModal({
  open,
  initial,
  existingHandles,
  onOpenChange,
  onSaved,
}: Props) {
  const isEdit = Boolean(initial);
  const rec = initial?.record;
  const sec = initial?.secret;

  const [step, setStep] = useState<1 | 2>(isEdit ? 2 : 1);
  const [detectedNote, setDetectedNote] = useState<string | null>(null);
  const [smartVal, setSmartVal] = useState("");
  const [smartHint, setSmartHint] = useState<string | null>(null);

  const [category, setCategory] = useState<Category>(rec?.category ?? "api_key");
  // Default rotation reminder: "long_term" (no reminder) for all newly created items
  const [lifecycle, setLifecycle] = useState<Lifecycle>(rec?.lifecycle ?? "long_term");
  const [title, setTitle] = useState(rec?.meta.title ?? "");
  const [fixedSuffix] = useState(() => randomAlnum6());
  const lockedExistingHandle = rec?.meta.handle?.trim() || null;

  const [primary, setPrimary] = useState(sec?.primary ?? "");
  const [showPrimary, setShowPrimary] = useState(false);
  const [username, setUsername] = useState(rec?.meta.username ?? "");
  const [url, setUrl] = useState(rec?.meta.url ?? "");
  const [host, setHost] = useState(rec?.meta.host ?? "");
  const [port, setPort] = useState(rec?.meta.port ? String(rec.meta.port) : "22");
  const [macAddress, setMacAddress] = useState(rec?.meta.mac_address ?? "");
  const [assetId, setAssetId] = useState(rec?.meta.asset_id ?? "");

  // Token expiry (ONLY for category === "token")
  const initTtl = rec?.meta.ttl_seconds ?? 86400;
  const presetMatch = TTL_PRESETS.find((p) => p.secs === initTtl);
  const [ttlChoice, setTtlChoice] = useState(presetMatch ? presetMatch.value : "custom");
  const [customHours, setCustomHours] = useState(
    String(Math.max(1, Math.round(initTtl / 3600)))
  );

  // TOTP
  const [showLoginTotp, setShowLoginTotp] = useState(Boolean(sec?.totp?.secret));
  const [manualTotp, setManualTotp] = useState(Boolean(sec?.totp?.secret));
  const [totpSecret, setTotpSecret] = useState(sec?.totp?.secret ?? "");
  const [totpIssuer, setTotpIssuer] = useState(sec?.totp?.issuer ?? "");
  const [totpAlgo, setTotpAlgo] = useState<TotpAlgorithm>(sec?.totp?.algorithm ?? "SHA1");
  const [totpDigits, setTotpDigits] = useState(sec?.totp?.digits ?? 6);
  const [totpPeriod, setTotpPeriod] = useState(sec?.totp?.period ?? 30);
  const [qrStatus, setQrStatus] = useState<string | null>(null);

  // Key & Certificate fields
  const [keyFilename, setKeyFilename] = useState(rec?.meta.key_filename ?? "");
  const [isBinaryKey, setIsBinaryKey] = useState(Boolean(rec?.meta.is_binary));
  const [keyByteSize, setKeyByteSize] = useState(
    rec?.meta.key_bytes ?? (sec?.primary ? new TextEncoder().encode(sec.primary).length : 0)
  );
  const [publicKey, setPublicKey] = useState(rec?.meta.public_key ?? "");
  const [passphrase, setPassphrase] = useState(
    () => sec?.custom_fields?.find((f) => f.key.toLowerCase() === "passphrase")?.value ?? ""
  );
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [revealKeyEditor, setRevealKeyEditor] = useState(!isEdit);
  const [certExpiryDate, setCertExpiryDate] = useState(() => {
    if (rec?.category === "key_cert" && rec.expires_at) {
      const d = new Date(rec.expires_at * 1000);
      return d.toISOString().slice(0, 10);
    }
    return "";
  });

  // KV / custom fields (exclude passphrase when editing key_cert to avoid duplication)
  const [customFields, setCustomFields] = useState<CustomField[]>(() => {
    const base = sec?.custom_fields?.length
      ? rec?.category === "key_cert"
        ? sec.custom_fields.filter((f) => f.key.toLowerCase() !== "passphrase")
        : sec.custom_fields
      : [];
    if (base.length > 0) return base;
    return rec?.category === "kv" ? [{ key: "", value: "", is_secret: true }] : [];
  });

  // Default AI access: "auto" (auto-allow) for all newly created items
  const [aiAccess, setAiAccess] = useState<AiAccess>(
    rec ? getAiAccess(rec) : "auto"
  );
  const [domainsText, setDomainsText] = useState(
    (rec?.meta.allowed_domains ?? []).join(", ")
  );
  const [aiDescription, setAiDescription] = useState(
    rec?.meta.ai_description ?? ""
  );

  // Advanced collapsible (default collapsed)
  const [advOpen, setAdvOpen] = useState(false);
  const [notes, setNotes] = useState(rec?.meta.notes ?? "");

  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const qrFileRef = useRef<HTMLInputElement>(null);
  const envFileRef = useRef<HTMLInputElement>(null);
  const keyFileRef = useRef<HTMLInputElement>(null);
  const pubKeyFileRef = useRef<HTMLInputElement>(null);

  // Strictly read-only alphanumeric AI ref (`[a-z0-9]` + 6-char unique suffix)
  const otherHandles = existingHandles.filter((h) => h !== rec?.meta.handle);
  const computedRef =
    lockedExistingHandle ||
    slugifyRef(title, otherHandles, category, fixedSuffix);

  const pickCategory = (cat: Category) => {
    setCategory(cat);
    setLifecycle("long_term");
    if (cat === "kv" && customFields.length === 0) {
      setCustomFields([{ key: "", value: "", is_secret: true }]);
    }
    setStep(2);
  };

  const applyTotpParsed = (parsed: {
    secret: string;
    issuer?: string | null;
    account?: string | null;
    algorithm: TotpAlgorithm;
    digits: number;
    period: number;
  }) => {
    setTotpSecret(parsed.secret);
    if (parsed.issuer) setTotpIssuer(parsed.issuer);
    if (parsed.account && !username) setUsername(parsed.account);
    if (!title.trim() && (parsed.issuer || parsed.account)) {
      setTitle(parsed.issuer || parsed.account || "两步验证码");
    }
    setTotpAlgo(parsed.algorithm);
    setTotpDigits(parsed.digits);
    setTotpPeriod(parsed.period);
    setQrStatus("已自动识别二维码并解析配置");
  };

  const handleTotpText = async (val: string) => {
    setTotpSecret(val);
    if (val.trim().startsWith("otpauth://")) {
      try {
        const parsed = await api.parseOtpauth(val.trim());
        applyTotpParsed(parsed);
      } catch (e) {
        setQrStatus(`链接解析失败：${e}`);
      }
    }
  };

  const decodeQrFile = async (file: File, jumpToTotp = false) => {
    try {
      const bytes = Array.from(new Uint8Array(await file.arrayBuffer()));
      const parsed = await api.decodeTotpQr(bytes);
      applyTotpParsed(parsed);
      if (jumpToTotp) {
        setCategory("totp");
        setDetectedNote("已从二维码截图自动识别");
        setStep(2);
      }
    } catch (e) {
      const msg = `未能识别二维码：${e}`;
      setQrStatus(msg);
      setSmartHint(msg);
    }
  };

  const handleKeyFileImport = async (file: File, jumpToStep2 = false) => {
    if (file.size === 0) {
      setErr("所选文件为空");
      return;
    }
    if (file.size > MAX_KEY_BYTES) {
      const msg = `密钥文件超过上限（最大 ${MAX_KEY_BYTES / 1024} KB）`;
      setErr(msg);
      setSmartHint(msg);
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const ext = file.name.includes(".")
        ? file.name.split(".").pop()?.toLowerCase() ?? ""
        : "";
      let isBin = BINARY_KEY_EXTS.has(ext) || bytes.includes(0);
      let decodedText = "";
      if (!isBin) {
        try {
          decodedText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        } catch {
          isBin = true;
        }
      }
      setErr(null);
      setKeyFilename(file.name);
      setKeyByteSize(bytes.length);
      if (isBin) {
        setIsBinaryKey(true);
        setPrimary(bytesToBase64(bytes));
      } else {
        setIsBinaryKey(false);
        setPrimary(decodedText);
        setRevealKeyEditor(true);
      }
      if (!title.trim()) {
        setTitle(file.name);
      }
      if (jumpToStep2) {
        setCategory("key_cert");
        setLifecycle("long_term");
        setDetectedNote(
          isBin
            ? `已导入二进制密钥文件 ${file.name}（${formatBytes(bytes.length)}）`
            : `已导入密钥文件 ${file.name}（${formatBytes(bytes.length)}）`
        );
        setStep(2);
      }
    } catch (e) {
      setErr(`读取文件失败：${e}`);
    }
  };

  const handlePublicKeyFileImport = async (file: File) => {
    if (file.size > MAX_KEY_BYTES) {
      setErr(`公钥文件超过上限（最大 ${MAX_KEY_BYTES / 1024} KB）`);
      return;
    }
    try {
      const text = await file.text();
      setPublicKey(text);
      setErr(null);
    } catch (e) {
      setErr(`读取公钥文件失败：${e}`);
    }
  };

  const handleQrDrop = (e: DragEvent) => {
    e.preventDefault();
    const f = e.dataTransfer.files?.[0];
    if (!f) return;
    if (step === 1 && !f.type.startsWith("image/")) {
      handleKeyFileImport(f, true);
      return;
    }
    decodeQrFile(f, step === 1);
  };

  const handleQrPaste = (e: ClipboardEvent, jumpToTotp = false) => {
    for (const item of Array.from(e.clipboardData.items)) {
      if (item.type.startsWith("image/")) {
        const f = item.getAsFile();
        if (f) {
          e.preventDefault();
          decodeQrFile(f, jumpToTotp);
          return;
        }
      }
    }
  };

  const handleSmartInput = async (raw: string) => {
    setSmartVal(raw);
    const v = raw.trim();
    if (!v) {
      setSmartHint(null);
      return;
    }
    if (
      v.includes("-----BEGIN ") ||
      v.startsWith("untrusted comment:") ||
      (v.startsWith("{") && v.includes("\"private_key\""))
    ) {
      setSmartHint("识别为「私钥与证书」，正在打开…");
      setCategory("key_cert");
      setLifecycle("long_term");
      setIsBinaryKey(false);
      // Preserve exact raw pasted text including trailing newline for PEM / Minisign keys
      setPrimary(raw);
      setKeyByteSize(new TextEncoder().encode(raw).length);
      setRevealKeyEditor(true);
      if (!title.trim()) {
        if (v.includes("OPENSSH PRIVATE KEY")) setTitle("SSH 私钥");
        else if (v.startsWith("untrusted comment:")) setTitle("签名私钥");
        else if (v.includes("\"private_key\"")) setTitle("云服务账号 JSON");
        else if (v.includes("CERTIFICATE")) setTitle("TLS 证书");
        else setTitle("私钥");
      }
      setDetectedNote("已识别为多行私钥 / 证书并完整保留换行");
      setStep(2);
      return;
    }
    if (v.startsWith("otpauth://")) {
      setSmartHint("识别为「两步验证码」，正在打开…");
      try {
        const parsed = await api.parseOtpauth(v);
        applyTotpParsed(parsed);
        setCategory("totp");
        setDetectedNote("已根据粘贴内容自动识别");
        setStep(2);
      } catch (e) {
        setSmartHint(`链接格式有误：${e}`);
      }
      return;
    }
    if (/^(github_pat_|ghp_|gho_|ghu_)/.test(v)) {
      setSmartHint("识别为「临时 Token」，正在打开…");
      setCategory("token");
      setLifecycle("long_term");
      setPrimary(v);
      if (!title.trim()) setTitle("GitHub Token");
      if (!domainsText.trim()) setDomainsText("api.github.com");
      setDetectedNote("已根据粘贴内容自动识别");
      setStep(2);
      return;
    }
    if (/^(sk-|ak-|rk_|AKIA)/.test(v)) {
      setSmartHint("识别为「API Key」，正在打开…");
      setCategory("api_key");
      setLifecycle("long_term");
      setPrimary(v);
      if (!title.trim()) {
        if (v.startsWith("sk-")) {
          setTitle("OpenAI");
          if (!domainsText.trim()) setDomainsText("api.openai.com");
        } else if (v.startsWith("rk_")) {
          setTitle("Stripe");
          if (!domainsText.trim()) setDomainsText("api.stripe.com");
        } else if (v.startsWith("AKIA")) {
          setTitle("AWS");
        } else {
          setTitle("API Key");
        }
      }
      setDetectedNote("已根据粘贴内容自动识别");
      setStep(2);
      return;
    }
    if (v.includes("\n") && v.includes("=")) {
      const parsed = parseEnvText(v);
      if (parsed.length > 0) {
        setCategory("kv");
        setCustomFields(parsed);
        setDetectedNote(`已从粘贴内容拆分为 ${parsed.length} 个字段`);
        setStep(2);
      }
    }
  };

  const handleKvPaste = (e: ClipboardEvent<HTMLInputElement>, rowIdx: number) => {
    const text = e.clipboardData.getData("text");
    if (!text.includes("\n") || !text.includes("=")) return;
    const parsed = parseEnvText(text);
    if (parsed.length > 0) {
      e.preventDefault();
      setCustomFields((prev) => {
        const next = [...prev];
        next.splice(rowIdx, 1, ...parsed);
        return next;
      });
    }
  };

  const parseEnvText = (rawText: string): CustomField[] => {
    const secretKeyRe = /(key|secret|token|pass|pwd|auth|cred|private|sign|cookie|session)/i;
    return rawText
      .split(/\r?\n/)
      .map((line) => line.trim().replace(/^export\s+/, ""))
      .filter((line) => line && !line.startsWith("#") && line.includes("="))
      .map((line) => {
        const idx = line.indexOf("=");
        const key = line.slice(0, idx).trim();
        let val = line.slice(idx + 1).trim();
        if (
          (val.startsWith('"') && val.endsWith('"')) ||
          (val.startsWith("'") && val.endsWith("'"))
        ) {
          val = val.slice(1, -1);
        }
        return {
          key,
          value: val,
          is_secret: secretKeyRe.test(key),
        };
      })
      .filter((f) => Boolean(f.key));
  };

  const handleEnvFileImport = async (file: File) => {
    const parsed = parseEnvText(await file.text());
    if (parsed.length === 0) {
      setErr("未在文件中识别到有效的 KEY=VALUE 内容");
      return;
    }
    setErr(null);
    setCustomFields((prev) => {
      const nonEmpty = prev.filter((f) => f.key.trim() || f.value.trim());
      return [...nonEmpty, ...parsed];
    });
    if (!title.trim()) {
      const cleanName = file.name.replace(/^\.+/, "").replace(/\.env$/i, "") || "环境变量配置";
      setTitle(cleanName);
    }
  };

  const handleSave = async () => {
    if (saving) return;
    if (!title.trim()) {
      setErr("请填写名称");
      return;
    }
    if (category === "totp" && !totpSecret.trim()) {
      setErr("请拖入二维码截图或输入密钥");
      return;
    }
    if (category === "key_cert" && !primary) {
      setErr("请粘贴私钥内容或导入密钥文件");
      return;
    }

    const mappedAi = accessToBackend(aiAccess);
    // AI ref is immutable & strictly alphanumeric (`[a-z0-9]`) on new items
    const finalHandle = mappedAi.ai_visible
      ? computedRef
      : lockedExistingHandle;

    const domains = domainsText
      .split(/[,，\n\s]+/)
      .map((s) =>
        s
          .trim()
          .replace(/^https?:\/\//i, "")
          .replace(/\/.*$/, "")
          .toLowerCase()
      )
      .filter(Boolean);

    const hasTotp =
      (category === "totp" || (category === "login" && showLoginTotp)) &&
      Boolean(totpSecret.trim());

    let ttlSecs: number | null = null;
    let expiresAt: number | null = null;
    if (category === "token") {
      const preset = TTL_PRESETS.find((p) => p.value === ttlChoice && p.secs > 0);
      ttlSecs = preset ? preset.secs : Math.max(300, Math.round(Number(customHours || 24) * 3600));
      expiresAt = Math.floor(Date.now() / 1000) + ttlSecs;
    } else if (category === "key_cert" && certExpiryDate.trim()) {
      const parsedTs = Date.parse(`${certExpiryDate.trim()}T23:59:59Z`);
      if (!Number.isNaN(parsedTs)) {
        expiresAt = Math.floor(parsedTs / 1000);
      }
    }

    const cleanFields = customFields.filter((f) => f.key.trim() || f.value.trim());
    if (category === "key_cert" && passphrase) {
      cleanFields.unshift({ key: "passphrase", value: passphrase, is_secret: true });
    }

    const input: ItemInput = {
      id: rec?.id ?? null,
      category,
      lifecycle: category === "token" ? "short_term" : lifecycle,
      expires_at: expiresAt,
      ai_visible: mappedAi.ai_visible,
      ai_policy: mappedAi.ai_policy,
      meta: {
        title: title.trim(),
        handle: finalHandle,
        username: username.trim() || null,
        url: url.trim() || null,
        provider: rec?.meta.provider ?? null,
        host: category === "infra" ? host.trim() || null : null,
        port: category === "infra" && port.trim() ? Number(port) || null : null,
        mac_address: category === "infra" ? macAddress.trim() || null : null,
        asset_id: category === "infra" ? assetId.trim() || null : null,
        token_type: rec?.meta.token_type ?? null,
        tags: rec?.meta.tags ?? [],
        notes: notes.trim() || null,
        ai_description: aiDescription.trim() || null,
        allowed_domains: domains,
        has_totp: hasTotp,
        ttl_seconds: ttlSecs,
        custom_keys: cleanFields.map((f) => f.key.trim()).filter(Boolean),
        key_filename: category === "key_cert" ? keyFilename.trim() || null : null,
        key_format: category === "key_cert" ? rec?.meta.key_format ?? null : null,
        is_binary: category === "key_cert" ? isBinaryKey : false,
        public_key: category === "key_cert" ? publicKey.trim() || null : null,
        key_fingerprint: category === "key_cert" ? rec?.meta.key_fingerprint ?? null : null,
        key_bytes: category === "key_cert" ? keyByteSize || null : null,
        key_lines: category === "key_cert" ? rec?.meta.key_lines ?? null : null,
      },
      secret: {
        primary: category === "totp" ? null : primary || null,
        totp: hasTotp
          ? {
              secret: totpSecret.trim(),
              issuer: totpIssuer.trim() || null,
              account: username.trim() || null,
              digits: totpDigits,
              period: totpPeriod,
              algorithm: totpAlgo,
            }
          : null,
        custom_fields: cleanFields,
      },
    };

    setSaving(true);
    setErr(null);
    try {
      const saved = await api.upsertItem(input);
      onSaved(saved);
      onOpenChange(false);
    } catch (e) {
      setErr(String(e));
    } finally {
      setSaving(false);
    }
  };

  const renderTotpZone = () => (
    <div
      onDragOver={(e) => e.preventDefault()}
      onDrop={handleQrDrop}
      onPaste={(e) => handleQrPaste(e, false)}
      tabIndex={0}
      className="rounded-xl border-2 border-dashed border-line-strong bg-group px-4 py-4 flex flex-col gap-3 outline-none focus:border-accent-line"
    >
      <div className="flex items-center gap-3.5">
        <button
          type="button"
          onClick={() => qrFileRef.current?.click()}
          title="点击选择二维码图片"
          className="focus-glow size-11 rounded-xl bg-window border border-line hover:border-accent-line grid place-items-center text-ink-2 hover:text-ink shrink-0 transition cursor-pointer"
        >
          <QrCode className="size-6" />
        </button>
        <div className="flex-1 min-w-0">
          <div className="text-base font-medium text-ink">把二维码截图拖到这里</div>
          <div className="text-sm text-ink-2">
            或按 ⌘V 粘贴截图 / otpauth:// 链接，也可直接选择图片
          </div>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => qrFileRef.current?.click()}
            className="text-sm text-ink-2 hover:text-ink hover:underline whitespace-nowrap cursor-pointer"
          >
            选择图片
          </button>
          <button
            type="button"
            onClick={() => setManualTotp((m) => !m)}
            className="text-sm text-accent-ink hover:underline whitespace-nowrap cursor-pointer"
          >
            {manualTotp ? "收起输入" : "手动输入"}
          </button>
        </div>
        <input
          ref={qrFileRef}
          type="file"
          accept="image/*"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) decodeQrFile(f, false);
          }}
        />
      </div>

      {manualTotp && (
        <label className="field h-10 flex items-center gap-2 px-3">
          <input
            value={totpSecret}
            onChange={(e) => handleTotpText(e.target.value)}
            placeholder="粘贴密钥或 otpauth://totp/…"
            className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
          />
        </label>
      )}

      {qrStatus && (
        <div className="text-xs text-ok font-medium">{qrStatus}</div>
      )}
    </div>
  );

  const catInfo = CATEGORIES[category];
  const previewRef = computedRef;

  return (
    <GlassDialog open={open} onOpenChange={onOpenChange}>
      <GlassDialogContent className="!w-[640px] !max-w-[calc(100%-2rem)] !p-0 !gap-0 !rounded-[24px] overflow-visible!">
        <div
          className={`flex flex-col w-full rounded-[24px] bg-window text-ink overflow-hidden ${
            step === 2 ? "h-[600px] max-h-[calc(100dvh-3rem)]" : "max-h-[calc(100dvh-3rem)]"
          }`}
        >
          {/* Header */}
          <div className="shrink-0 px-7 pt-6 pb-4 flex items-start gap-3">
            {step === 2 && !isEdit && (
              <button
                type="button"
                onClick={() => {
                  setStep(1);
                  setDetectedNote(null);
                  setErr(null);
                }}
                aria-label="返回选择类型"
                className="focus-glow -ml-2 mt-0.5 size-8 rounded-full grid place-items-center text-ink-2 hover:bg-hover cursor-pointer"
              >
                <ArrowLeft className="size-5" />
              </button>
            )}
            <div className="flex-1 min-w-0">
              <h2 className="text-lg font-semibold tracking-tight text-ink">
                {step === 1
                  ? "新建条目"
                  : isEdit
                    ? `编辑${/^[A-Za-z]/.test(catInfo.label) ? " " : ""}${catInfo.label}`
                    : `新建${/^[A-Za-z]/.test(catInfo.label) ? " " : ""}${catInfo.label}`}
              </h2>
              <p className="text-sm text-ink-2 mt-0.5">
                {step === 1 ? (
                  "先选择要保存的类型，或者直接粘贴，Siphon 会自动识别。"
                ) : (
                  <>
                    {catInfo.desc}
                    {detectedNote && (
                      <>
                        {" · "}
                        <span className="text-accent-ink font-medium">{detectedNote}</span>
                      </>
                    )}
                  </>
                )}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onOpenChange(false)}
              aria-label="关闭"
              className="focus-glow size-8 rounded-full grid place-items-center text-ink-3 hover:bg-hover hover:text-ink cursor-pointer"
            >
              <X className="size-[18px]" />
            </button>
          </div>

          {step === 1 ? (
            /* ================= Step 1: Pick Type + Smart Paste ================= */
            <div
              className="px-7 pb-7 flex flex-col gap-5"
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleQrDrop}
              onPaste={(e) => handleQrPaste(e, true)}
            >
              <div>
                <label className="field h-12 flex items-center gap-3 px-4">
                  <ClipboardPaste className="size-5 text-ink-3 shrink-0" />
                  <input
                    autoFocus
                    value={smartVal}
                    onChange={(e) => handleSmartInput(e.target.value)}
                    placeholder="粘贴密钥、otpauth:// 链接或二维码截图…"
                    className="flex-1 min-w-0 bg-transparent outline-none text-base text-ink placeholder:text-ink-3"
                  />
                  <span className="kbd">⌘V</span>
                </label>
                <div className="mt-2 h-5 text-sm text-ink-3">
                  {smartHint ? (
                    <span className="text-accent-ink">{smartHint}</span>
                  ) : (
                    <>
                      试试粘贴 <span className="font-mono">sk-</span>、
                      <span className="font-mono">otpauth://</span>、
                      <span className="font-mono">-----BEGIN</span>，或直接拖入二维码 / 密钥文件
                    </>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                {CAT_GRID_PRIMARY.map((cat) => {
                  const info = CATEGORIES[cat];
                  return (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => pickCategory(cat)}
                      className="focus-glow group text-left rounded-2xl border border-line bg-window p-4 hover:border-accent-line hover:bg-accent-soft transition cursor-pointer"
                    >
                      <span className="size-10 rounded-xl bg-group grid place-items-center text-ink-2 group-hover:text-accent group-hover:bg-window transition">
                        <CatIcon cat={cat} className="size-5" />
                      </span>
                      <div className="text-base font-semibold text-ink mt-3">
                        {info.label}
                      </div>
                      <div className="text-sm text-ink-2 mt-0.5 leading-snug">
                        {info.desc}
                      </div>
                      <div className="text-xs text-ink-3 mt-1.5">{info.example}</div>
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                onClick={() => pickCategory("kv")}
                className="focus-glow group w-full text-left rounded-2xl border border-line bg-window px-4 py-3.5 hover:border-accent-line hover:bg-accent-soft transition cursor-pointer flex items-center gap-3.5"
              >
                <span className="size-10 rounded-xl bg-group grid place-items-center text-ink-2 group-hover:text-accent group-hover:bg-window transition shrink-0">
                  <CatIcon cat="kv" className="size-5" />
                </span>
                <div className="flex-1 min-w-0">
                  <div className="text-base font-semibold text-ink">
                    {CATEGORIES.kv.label}
                  </div>
                  <div className="text-sm text-ink-2 leading-snug">
                    {CATEGORIES.kv.desc}
                  </div>
                </div>
                <span className="text-xs text-ink-3 shrink-0">
                  {CATEGORIES.kv.example}
                </span>
              </button>
            </div>
          ) : (
            /* ================= Step 2: Tailored Form ================= */
            <>
              <div className="flex-1 min-h-0 scroll-y px-7 pb-6 flex flex-col gap-6">
                {/* Category-specific fields */}
                <div className="flex flex-col gap-5">
                  {category === "totp" && (
                    <div>
                      <div className="text-sm font-medium text-ink mb-1.5">
                        两步验证（二维码）
                      </div>
                      {renderTotpZone()}
                    </div>
                  )}

                  {/* Name (all categories) */}
                  <div>
                    <div className="text-sm font-medium text-ink mb-1.5">名称</div>
                    <label className="field h-10 flex items-center px-3">
                      <input
                        autoFocus={category !== "totp"}
                        value={title}
                        onChange={(e) => setTitle(e.target.value)}
                        placeholder={
                          category === "api_key"
                            ? "例如：OpenAI · 生产环境"
                            : category === "login"
                              ? "例如：公司邮箱"
                              : category === "token"
                                ? "例如：GitHub CI Token"
                                : category === "totp"
                                  ? "例如：AWS 控制台"
                                  : category === "key_cert"
                                    ? "例如：生产环境 SSH 私钥 / Tauri 更新私钥"
                                    : category === "infra"
                                      ? "例如：家里的 NAS"
                                      : "例如：Supabase 生产配置"
                        }
                        className="flex-1 min-w-0 bg-transparent outline-none text-base text-ink placeholder:text-ink-3"
                      />
                    </label>
                    <div className="text-xs text-ink-3 mt-1.5">
                      只给你自己看，方便以后搜索。
                    </div>
                  </div>

                  {/* API Key */}
                  {category === "api_key" && (
                    <>
                      <div>
                        <div className="text-sm font-medium text-ink mb-1.5">API Key</div>
                        <label className="field h-10 flex items-center gap-2 px-3">
                          <input
                            type={showPrimary ? "text" : "password"}
                            value={primary}
                            onChange={(e) => setPrimary(e.target.value)}
                            placeholder="粘贴密钥，例如 sk-…"
                            className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                          />
                          <button
                            type="button"
                            onClick={() => setShowPrimary((s) => !s)}
                            className={`${PLAIN_ICON_BTN_CLS} -mr-1`}
                            aria-label={showPrimary ? "隐藏" : "显示"}
                          >
                            {showPrimary ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                          </button>
                        </label>
                        <div className="text-xs text-ink-3 mt-1.5">
                          只保存在这台电脑上，使用 AES-256 加密。
                        </div>
                      </div>
                      <div>
                        <div className="flex items-baseline gap-2 mb-1.5">
                          <span className="text-sm font-medium text-ink">控制台网址</span>
                          <span className="text-xs text-ink-3">可选</span>
                        </div>
                        <label className="field h-10 flex items-center px-3">
                          <input
                            value={url}
                            onChange={(e) => setUrl(e.target.value)}
                            placeholder="https://"
                            className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                          />
                        </label>
                      </div>
                    </>
                  )}

                  {/* Login */}
                  {category === "login" && (
                    <>
                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <div className="text-sm font-medium text-ink mb-1.5">
                            用户名或邮箱
                          </div>
                          <label className="field h-10 flex items-center px-3">
                            <input
                              value={username}
                              onChange={(e) => setUsername(e.target.value)}
                              placeholder="name@example.com"
                              className="flex-1 min-w-0 bg-transparent outline-none text-base text-ink placeholder:text-ink-3"
                            />
                          </label>
                        </div>
                        <div>
                          <div className="text-sm font-medium text-ink mb-1.5">密码</div>
                          <label className="field h-10 flex items-center gap-1 px-3">
                            <input
                              type={showPrimary ? "text" : "password"}
                              value={primary}
                              onChange={(e) => setPrimary(e.target.value)}
                              placeholder="输入或生成密码"
                              className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                            />
                            <button
                              type="button"
                              onClick={() => {
                                setPrimary(generateStrongPassword(20));
                                setShowPrimary(true);
                              }}
                              title="生成强密码"
                              aria-label="生成强密码"
                              className={PLAIN_ICON_BTN_CLS}
                            >
                              <Dices className="size-4" />
                            </button>
                            <button
                              type="button"
                              onClick={() => setShowPrimary((s) => !s)}
                              aria-label={showPrimary ? "隐藏" : "显示"}
                              className={`${PLAIN_ICON_BTN_CLS} -mr-1`}
                            >
                              {showPrimary ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                            </button>
                          </label>
                        </div>
                      </div>

                      <div>
                        <div className="flex items-baseline gap-2 mb-1.5">
                          <span className="text-sm font-medium text-ink">登录网址</span>
                          <span className="text-xs text-ink-3">可选</span>
                        </div>
                        <label className="field h-10 flex items-center px-3">
                          <input
                            value={url}
                            onChange={(e) => setUrl(e.target.value)}
                            placeholder="https://"
                            className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                          />
                        </label>
                      </div>

                      {showLoginTotp ? (
                        <div>
                          <div className="flex items-center justify-between mb-1.5">
                            <span className="text-sm font-medium text-ink">
                              两步验证（二维码）
                            </span>
                            <button
                              type="button"
                              onClick={() => {
                                setShowLoginTotp(false);
                                setTotpSecret("");
                              }}
                              className="text-xs text-ink-3 hover:text-ink cursor-pointer"
                            >
                              移除
                            </button>
                          </div>
                          {renderTotpZone()}
                          <div className="text-xs text-ink-3 mt-1.5">
                            添加后，登录时可以直接复制 6 位验证码。
                          </div>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setShowLoginTotp(true)}
                          className="self-start h-9 px-3 -ml-1 rounded-lg text-sm text-accent-ink hover:bg-accent-soft flex items-center gap-1.5 cursor-pointer"
                        >
                          <Plus className="size-4" />
                          添加两步验证（可选）
                        </button>
                      )}
                    </>
                  )}

                  {/* Temporary Token (ONLY category with expiry!) */}
                  {category === "token" && (
                    <>
                      <div>
                        <div className="text-sm font-medium text-ink mb-1.5">Token</div>
                        <label className="field h-10 flex items-center gap-2 px-3">
                          <input
                            type={showPrimary ? "text" : "password"}
                            value={primary}
                            onChange={(e) => setPrimary(e.target.value)}
                            placeholder="粘贴 Token"
                            className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                          />
                          <button
                            type="button"
                            onClick={() => setShowPrimary((s) => !s)}
                            className={`${PLAIN_ICON_BTN_CLS} -mr-1`}
                            aria-label={showPrimary ? "隐藏" : "显示"}
                          >
                            {showPrimary ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                          </button>
                        </label>
                      </div>

                      <div>
                        <div className="text-sm font-medium text-ink mb-1.5">多久后过期</div>
                        <GlassTabs
                          aria-label="多久后过期"
                          size="md"
                          value={ttlChoice}
                          onValueChange={setTtlChoice}
                          className="w-full [&>button]:flex-1"
                          options={TTL_PRESETS.map((p) => ({
                            value: p.value,
                            label: p.label,
                          }))}
                        />
                        {ttlChoice === "custom" && (
                          <div className="mt-2.5 flex items-center gap-2">
                            <label className="field h-10 w-28 flex items-center px-3">
                              <input
                                type="number"
                                min={1}
                                value={customHours}
                                onChange={(e) => setCustomHours(e.target.value)}
                                className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink"
                              />
                            </label>
                            <span className="text-sm text-ink-2">小时后过期</span>
                          </div>
                        )}
                        <div className="text-xs text-ink-3 mt-1.5">
                          到期后 AI 会自动停止使用它，Siphon 会提醒你粘贴新的 Token。
                        </div>
                      </div>

                      <div>
                        <div className="flex items-baseline gap-2 mb-1.5">
                          <span className="text-sm font-medium text-ink">网址</span>
                          <span className="text-xs text-ink-3">可选</span>
                        </div>
                        <label className="field h-10 flex items-center px-3">
                          <input
                            value={url}
                            onChange={(e) => setUrl(e.target.value)}
                            placeholder="https://"
                            className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                          />
                        </label>
                      </div>
                    </>
                  )}

                  {/* Standalone TOTP (NO expiry field!) */}
                  {category === "totp" && (
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <div className="flex items-baseline gap-2 mb-1.5">
                          <span className="text-sm font-medium text-ink">账号</span>
                          <span className="text-xs text-ink-3">可选</span>
                        </div>
                        <label className="field h-10 flex items-center px-3">
                          <input
                            value={username}
                            onChange={(e) => setUsername(e.target.value)}
                            placeholder="name@example.com"
                            className="flex-1 min-w-0 bg-transparent outline-none text-base text-ink placeholder:text-ink-3"
                          />
                        </label>
                        <div className="text-xs text-ink-3 mt-1.5">
                          用于区分同一网站的多个账号。
                        </div>
                      </div>
                      <div>
                        <div className="flex items-baseline gap-2 mb-1.5">
                          <span className="text-sm font-medium text-ink">网站地址</span>
                          <span className="text-xs text-ink-3">可选</span>
                        </div>
                        <label className="field h-10 flex items-center px-3">
                          <input
                            value={url}
                            onChange={(e) => setUrl(e.target.value)}
                            placeholder="https://example.com"
                            className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                          />
                        </label>
                        <div className="text-xs text-ink-3 mt-1.5">
                          方便看验证码时一键打开登录页。
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Server & Devices */}
                  {category === "infra" && (
                    <>
                      <div className="grid grid-cols-[1fr_120px] gap-4">
                        <div>
                          <div className="text-sm font-medium text-ink mb-1.5">主机地址</div>
                          <label className="field h-10 flex items-center px-3">
                            <input
                              value={host}
                              onChange={(e) => setHost(e.target.value)}
                              placeholder="192.168.1.20 或 db.example.com"
                              className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                            />
                          </label>
                        </div>
                        <div>
                          <div className="text-sm font-medium text-ink mb-1.5">端口</div>
                          <label className="field h-10 flex items-center px-3">
                            <input
                              value={port}
                              onChange={(e) => setPort(e.target.value)}
                              placeholder="22"
                              className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                            />
                          </label>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <div className="text-sm font-medium text-ink mb-1.5">用户名</div>
                          <label className="field h-10 flex items-center px-3">
                            <input
                              value={username}
                              onChange={(e) => setUsername(e.target.value)}
                              placeholder="root"
                              className="flex-1 min-w-0 bg-transparent outline-none text-base text-ink placeholder:text-ink-3"
                            />
                          </label>
                        </div>
                        <div>
                          <div className="text-sm font-medium text-ink mb-1.5">
                            密码或私钥
                          </div>
                          <label className="field h-10 flex items-center gap-1 px-3">
                            <input
                              type={showPrimary ? "text" : "password"}
                              value={primary}
                              onChange={(e) => setPrimary(e.target.value)}
                              placeholder="输入密码或粘贴私钥"
                              className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                            />
                            <button
                              type="button"
                              onClick={() => setShowPrimary((s) => !s)}
                              aria-label={showPrimary ? "隐藏" : "显示"}
                              className={`${PLAIN_ICON_BTN_CLS} -mr-1`}
                            >
                              {showPrimary ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                            </button>
                          </label>
                        </div>
                      </div>
                    </>
                  )}

                  {/* Key & Certificate */}
                  {category === "key_cert" && (
                    <>
                      <div>
                        <div className="flex items-center justify-between gap-2 mb-1.5">
                          <span className="text-sm font-medium text-ink">
                            私钥 / 证书文件
                          </span>
                          <div className="flex items-center gap-3">
                            {!isBinaryKey && primary && (
                              <button
                                type="button"
                                onClick={() => setRevealKeyEditor((v) => !v)}
                                className="text-xs text-ink-2 hover:text-ink cursor-pointer"
                              >
                                {revealKeyEditor ? "隐藏明文" : "展开查看/编辑"}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => keyFileRef.current?.click()}
                              className="text-xs text-accent-ink hover:underline flex items-center gap-1 cursor-pointer"
                            >
                              <Upload className="size-3.5" />
                              导入文件（.pem / .key / .p12 / .json）
                            </button>
                          </div>
                          <input
                            ref={keyFileRef}
                            type="file"
                            className="hidden"
                            onChange={(e) => {
                              const f = e.target.files?.[0];
                              e.target.value = "";
                              if (f) handleKeyFileImport(f, false);
                            }}
                          />
                        </div>

                        <div
                          onDragOver={(e) => e.preventDefault()}
                          onDrop={(e) => {
                            e.preventDefault();
                            const f = e.dataTransfer.files?.[0];
                            if (f) handleKeyFileImport(f, false);
                          }}
                          className="rounded-xl border border-line bg-group/60 p-3 flex flex-col gap-2.5"
                        >
                          {isBinaryKey ? (
                            <div className="flex items-center justify-between gap-3 py-1 px-1">
                              <div className="flex items-center gap-3 min-w-0">
                                <span className="size-9 rounded-lg bg-window border border-line grid place-items-center text-ink-2 shrink-0">
                                  <FileKey2 className="size-4" />
                                </span>
                                <div className="min-w-0">
                                  <div className="text-sm font-medium text-ink truncate font-mono">
                                    {keyFilename || "二进制密钥文件"}
                                  </div>
                                  <div className="text-xs text-ink-3">
                                    二进制格式 · {formatBytes(keyByteSize)} · 底层 Base64 加密存储，支持导出原文件
                                  </div>
                                </div>
                              </div>
                              <button
                                type="button"
                                onClick={() => {
                                  setIsBinaryKey(false);
                                  setPrimary("");
                                  setKeyFilename("");
                                  setKeyByteSize(0);
                                  setRevealKeyEditor(true);
                                }}
                                className="text-xs text-ink-3 hover:text-bad cursor-pointer shrink-0"
                              >
                                清除
                              </button>
                            </div>
                          ) : !revealKeyEditor && primary ? (
                            <div className="flex items-center justify-between gap-3 py-1 px-1">
                              <div className="min-w-0">
                                <div className="text-sm font-medium text-ink font-mono truncate">
                                  {keyFilename || "已保存多行私钥"}
                                </div>
                                <div className="text-xs text-ink-3">
                                  {primary.split("\n").length} 行 · {formatBytes(keyByteSize || new TextEncoder().encode(primary).length)} · 已隐藏明文
                                </div>
                              </div>
                              <button
                                type="button"
                                onClick={() => setRevealKeyEditor(true)}
                                className="text-xs text-accent-ink hover:underline cursor-pointer shrink-0"
                              >
                                查看 / 修改
                              </button>
                            </div>
                          ) : (
                            <textarea
                              value={primary}
                              onChange={(e) => {
                                setIsBinaryKey(false);
                                setPrimary(e.target.value);
                                setKeyByteSize(new TextEncoder().encode(e.target.value).length);
                              }}
                              spellCheck={false}
                              rows={5}
                              placeholder={"粘贴多行私钥（如 -----BEGIN OPENSSH PRIVATE KEY----- / siphon.key / JSON），\n或直接把 .pem / .key / .p12 文件拖到这里"}
                              className="w-full bg-window rounded-lg border border-line px-3 py-2.5 outline-none focus:border-accent-line font-mono text-xs leading-relaxed text-ink placeholder:text-ink-3 whitespace-pre overflow-x-auto resize-y"
                            />
                          )}

                          <div className="flex items-center justify-between gap-2 text-xs text-ink-3">
                            <span className="truncate">
                              {keyFilename
                                ? `文件名：${keyFilename}`
                                : "完整保留换行符与原始字节，支持最大 256 KB"}
                            </span>
                            {keyFilename && !isBinaryKey && (
                              <input
                                value={keyFilename}
                                onChange={(e) => setKeyFilename(e.target.value)}
                                placeholder="导出文件名"
                                className="w-40 bg-window border border-line rounded px-2 py-0.5 font-mono text-xs text-ink outline-none"
                              />
                            )}
                          </div>
                        </div>
                      </div>

                      <div>
                        <div className="flex items-center justify-between gap-2 mb-1.5">
                          <div className="flex items-baseline gap-2">
                            <span className="text-sm font-medium text-ink">对应公钥 / 证书</span>
                            <span className="text-xs text-ink-3">可选 · 详情页默认明文方便复制</span>
                          </div>
                          <button
                            type="button"
                            onClick={() => pubKeyFileRef.current?.click()}
                            className="text-xs text-accent-ink hover:underline cursor-pointer"
                          >
                            导入公钥文件
                          </button>
                          <input
                            ref={pubKeyFileRef}
                            type="file"
                            className="hidden"
                            onChange={(e) => {
                              const f = e.target.files?.[0];
                              e.target.value = "";
                              if (f) handlePublicKeyFileImport(f);
                            }}
                          />
                        </div>
                        <label className="field flex px-3 py-2">
                          <textarea
                            value={publicKey}
                            onChange={(e) => setPublicKey(e.target.value)}
                            spellCheck={false}
                            rows={2}
                            placeholder="例如 ssh-ed25519 AAAA... 或 siphon.key.pub / .crt 证书"
                            className="w-full bg-transparent outline-none font-mono text-xs text-ink placeholder:text-ink-3 leading-relaxed resize-y"
                          />
                        </label>
                      </div>

                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <div className="flex items-baseline gap-2 mb-1.5">
                            <span className="text-sm font-medium text-ink">密码短语 Passphrase</span>
                            <span className="text-xs text-ink-3">可选</span>
                          </div>
                          <label className="field h-10 flex items-center gap-2 px-3">
                            <input
                              type={showPassphrase ? "text" : "password"}
                              value={passphrase}
                              onChange={(e) => setPassphrase(e.target.value)}
                              placeholder="如果私钥设置了保护密码"
                              className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
                            />
                            <button
                              type="button"
                              onClick={() => setShowPassphrase((v) => !v)}
                              className={`${PLAIN_ICON_BTN_CLS} -mr-1`}
                              aria-label={showPassphrase ? "隐藏" : "显示"}
                            >
                              {showPassphrase ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                            </button>
                          </label>
                        </div>

                        <div>
                          <div className="flex items-baseline gap-2 mb-1.5">
                            <span className="text-sm font-medium text-ink">到期日期</span>
                            <span className="text-xs text-ink-3">可选 · 用于证书提醒</span>
                          </div>
                          <label className="field h-10 flex items-center px-3">
                            <input
                              type="date"
                              value={certExpiryDate}
                              onChange={(e) => setCertExpiryDate(e.target.value)}
                              className="flex-1 min-w-0 bg-transparent outline-none text-sm text-ink"
                            />
                          </label>
                        </div>
                      </div>
                    </>
                  )}

                  {/* Other Secrets (KV) */}
                  {category === "kv" && (
                    <div>
                      <div className="flex items-center gap-2 mb-1.5">
                        <span className="text-sm font-medium text-ink">字段</span>
                        <span className="text-xs text-ink-3">
                          · 可粘贴或导入 .env 文件
                        </span>
                        <button
                          type="button"
                          onClick={() => envFileRef.current?.click()}
                          className="ml-auto inline-flex items-center gap-1 text-xs text-accent-ink hover:underline cursor-pointer"
                        >
                          <Upload className="size-3.5" />
                          导入 .env 文件
                        </button>
                        <input
                          ref={envFileRef}
                          type="file"
                          accept=".env,.env.*,.txt,text/plain"
                          className="hidden"
                          onChange={(e) => {
                            const f = e.target.files?.[0];
                            e.target.value = "";
                            if (f) handleEnvFileImport(f);
                          }}
                        />
                      </div>
                      <div className="rounded-xl bg-group p-2.5 flex flex-col gap-2">
                        {customFields.map((f, idx) => (
                          <div
                            key={idx}
                            className="grid grid-cols-[170px_1fr_auto_auto] gap-2 items-center"
                          >
                            <label className="field h-10 flex items-center px-3">
                              <input
                                value={f.key}
                                onPaste={(e) => handleKvPaste(e, idx)}
                                onChange={(e) =>
                                  setCustomFields((arr) =>
                                    arr.map((x, i) =>
                                      i === idx ? { ...x, key: e.target.value } : x
                                    )
                                  )
                                }
                                placeholder="名称"
                                className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
                              />
                            </label>
                            <label className="field h-10 flex items-center px-3">
                              <input
                                type={f.is_secret ? "password" : "text"}
                                value={f.value}
                                onPaste={(e) => handleKvPaste(e, idx)}
                                onChange={(e) =>
                                  setCustomFields((arr) =>
                                    arr.map((x, i) =>
                                      i === idx ? { ...x, value: e.target.value } : x
                                    )
                                  )
                                }
                                placeholder="值"
                                className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
                              />
                            </label>
                            <label
                              title="勾选后在界面中默认隐藏内容，复制后 30 秒自动清空剪贴板；不勾选则直接明文展示（落盘仍全部加密）"
                              className="flex items-center gap-1.5 text-xs text-ink-2 px-1 cursor-pointer select-none"
                            >
                              <input
                                type="checkbox"
                                checked={f.is_secret}
                                onChange={(e) =>
                                  setCustomFields((arr) =>
                                    arr.map((x, i) =>
                                      i === idx ? { ...x, is_secret: e.target.checked } : x
                                    )
                                  )
                                }
                                className="accent-[var(--c-accent)]"
                              />
                              保密
                            </label>
                            <button
                              type="button"
                              onClick={() =>
                                setCustomFields((arr) => arr.filter((_, i) => i !== idx))
                              }
                              aria-label="删除字段"
                              className={PLAIN_ICON_BTN_CLS}
                            >
                              <Trash2 className="size-3.5" />
                            </button>
                          </div>
                        ))}
                        <button
                          type="button"
                          onClick={() =>
                            setCustomFields((arr) => [
                              ...arr,
                              { key: "", value: "", is_secret: true },
                            ])
                          }
                          className="self-start h-8 px-2.5 rounded-lg text-sm text-accent-ink hover:bg-accent-soft flex items-center gap-1.5 cursor-pointer"
                        >
                          <Plus className="size-4" />
                          添加字段
                        </button>
                      </div>
                      <div className="text-xs text-ink-3 mt-1.5">
                        所有字段均加密保存；勾选「保密」表示在界面中默认隐藏并在复制 30 秒后自动清空剪贴板。
                      </div>
                    </div>
                  )}
                </div>

                <div className="h-px shrink-0 bg-line" />

                {/* AI Access Section */}
                <section className="flex flex-col gap-3">
                  <div>
                    <div className="text-md font-semibold text-ink">
                      AI 助手可以使用它吗？
                    </div>
                    <div className="text-sm text-ink-2 mt-0.5">
                      AI 永远看不到明文，只能通过「引用名」让 Siphon 代为填入。
                    </div>
                  </div>

                  <div className="grid grid-cols-3 gap-2.5">
                    {(["off", "ask", "auto"] as AiAccess[]).map((k) => {
                      const active = aiAccess === k;
                      const Icon =
                        k === "off" ? EyeOff : k === "ask" ? HelpCircle : Zap;
                      return (
                        <button
                          key={k}
                          type="button"
                          onClick={() => setAiAccess(k)}
                          className={`focus-glow text-left rounded-xl p-3.5 border transition cursor-pointer ${
                            active
                              ? "border-accent bg-accent-soft"
                              : "border-line hover:border-line-strong bg-window"
                          }`}
                        >
                          <div className="flex items-center gap-2">
                            <Icon
                              className={`size-[18px] ${
                                active ? "text-accent" : "text-ink-3"
                              }`}
                            />
                            <span className="text-base font-medium text-ink">
                              {ACCESS_META[k].label}
                            </span>
                            {k === "auto" && (
                              <span className="ml-auto text-[11px] text-accent-ink font-medium">
                                默认
                              </span>
                            )}
                          </div>
                          <div className="text-xs text-ink-2 mt-1.5 leading-relaxed">
                            {ACCESS_META[k].desc}
                          </div>
                        </button>
                      );
                    })}
                  </div>

                  {aiAccess !== "off" && (
                    <div className="flex flex-col gap-4 mt-1">
                      <div className="grid grid-cols-2 gap-4">
                        <div>
                          <div className="text-sm font-medium text-ink mb-1.5">
                            AI 引用名
                          </div>
                          <div className="h-10 rounded-[10px] bg-group border border-line px-3 flex items-center justify-between gap-2">
                            <RefChip name={previewRef} />
                            <span className="text-xs text-ink-3 whitespace-nowrap">
                              自动生成 · 不可修改
                            </span>
                          </div>
                          <div className="text-xs text-ink-3 mt-1.5 leading-relaxed">
                            {category === "key_cert"
                              ? "支持 {{引用名}}（正文）、{{引用名.file}}（0600 临时文件，命令结束自动销毁）与 {{引用名.base64}}。"
                              : "仅由英文、数字和下划线组成，执行时自动替换为真实密钥。"}
                          </div>
                        </div>

                        <div>
                          <div className="flex items-baseline gap-2 mb-1.5">
                            <span className="text-sm font-medium text-ink">
                              只允许发送到
                            </span>
                            <span className="text-xs text-ink-3">可选</span>
                          </div>
                          <label className="field h-10 flex items-center px-3">
                            <input
                              value={domainsText}
                              onChange={(e) => setDomainsText(e.target.value)}
                              placeholder="例如：api.openai.com"
                              className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[14px] text-ink placeholder:text-ink-3"
                            />
                          </label>
                          <div className="text-xs text-ink-3 mt-1.5 leading-relaxed">
                            其他网站的请求会被拦截，多个用逗号隔开。
                          </div>
                        </div>
                      </div>

                      <div>
                        <div className="flex items-baseline gap-2 mb-1.5">
                          <span className="text-sm font-medium text-ink">
                            给 AI 看的说明
                          </span>
                          <span className="text-xs text-ink-3">可选</span>
                        </div>
                        <label className="field flex px-3 py-2">
                          <textarea
                            value={aiDescription}
                            onChange={(e) => setAiDescription(e.target.value)}
                            placeholder="例如：仅用于测试环境，禁止执行删除或扣费操作；对应模型 endpoint 为 ep-xxxx"
                            className="w-full h-16 bg-transparent outline-none resize-none text-sm text-ink placeholder:text-ink-3 leading-relaxed"
                          />
                        </label>
                        <div className="text-xs text-ink-3 mt-1.5 leading-relaxed">
                          AI 发现凭据时会读取这段说明，用来判断何时使用它及遵守你的限制。切勿填写密码或密钥明文。
                        </div>
                      </div>
                    </div>
                  )}
                </section>

                <div className="h-px shrink-0 bg-line" />

                {/* More Options (collapsed by default) */}
                <section>
                  <button
                    type="button"
                    onClick={() => setAdvOpen((o) => !o)}
                    className="flex items-center gap-1.5 text-sm font-medium text-ink-2 hover:text-ink cursor-pointer"
                  >
                    {advOpen ? (
                      <ChevronDown className="size-4" />
                    ) : (
                      <ChevronRight className="size-4" />
                    )}
                    更多选项
                    <span className="font-normal text-ink-3">
                      {category === "totp" || (category === "login" && showLoginTotp)
                        ? "· 验证码高级设置、更换提醒、备注"
                        : "· 更换提醒、自定义字段、备注"}
                    </span>
                  </button>

                  {advOpen && (
                    <div className="mt-4 flex flex-col gap-5 pl-5">
                      {(category === "totp" || (category === "login" && showLoginTotp)) && (
                        <div className="flex flex-col gap-3 rounded-xl bg-group p-3.5">
                          <div>
                            <div className="text-sm font-medium text-ink">
                              验证码高级设置
                            </div>
                            <div className="text-xs text-ink-3 mt-0.5">
                              仅在服务提供方明确要求时调整，默认 SHA-1 · 6 位 · 30 秒。
                            </div>
                          </div>
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-xs text-ink-2">算法</span>
                            <GlassTabs<TotpAlgorithm>
                              aria-label="验证码算法"
                              size="sm"
                              value={totpAlgo}
                              onValueChange={setTotpAlgo}
                              options={[
                                { value: "SHA1", label: "SHA-1" },
                                { value: "SHA256", label: "SHA-256" },
                                { value: "SHA512", label: "SHA-512" },
                              ]}
                            />
                          </div>
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-xs text-ink-2">位数</span>
                            <GlassTabs
                              aria-label="验证码位数"
                              size="sm"
                              value={String(totpDigits)}
                              onValueChange={(v) => setTotpDigits(Number(v))}
                              options={[
                                { value: "6", label: "6 位" },
                                { value: "8", label: "8 位" },
                              ]}
                            />
                          </div>
                          <div className="flex items-center justify-between gap-3">
                            <span className="text-xs text-ink-2">周期</span>
                            <GlassTabs
                              aria-label="验证码周期"
                              size="sm"
                              value={String(totpPeriod)}
                              onValueChange={(v) => setTotpPeriod(Number(v))}
                              options={[
                                { value: "30", label: "30 秒" },
                                { value: "60", label: "60 秒" },
                              ]}
                            />
                          </div>
                        </div>
                      )}
                      {category !== "token" && category !== "totp" && (
                        <div>
                          <div className="text-sm font-medium text-ink mb-1.5">
                            多久提醒你更换一次
                          </div>
                          <GlassTabs<Lifecycle>
                            aria-label="多久提醒你更换一次"
                            size="md"
                            value={lifecycle}
                            onValueChange={setLifecycle}
                            className="w-full [&>button]:flex-1"
                            options={[
                              { value: "long_term", label: "不提醒" },
                              { value: "mid_term", label: "每 90 天" },
                              { value: "short_term", label: "每 30 天" },
                            ]}
                          />
                          <div className="text-xs text-ink-3 mt-1.5">
                            到期时在列表中标黄提醒。
                          </div>
                        </div>
                      )}

                      {category === "infra" && (
                        <div className="grid grid-cols-2 gap-4">
                          <div>
                            <div className="text-sm font-medium text-ink mb-1.5">
                              MAC 地址
                            </div>
                            <label className="field h-10 flex items-center px-3">
                              <input
                                value={macAddress}
                                onChange={(e) => setMacAddress(e.target.value)}
                                placeholder="AA:BB:CC:DD:EE:FF"
                                className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
                              />
                            </label>
                          </div>
                          <div>
                            <div className="text-sm font-medium text-ink mb-1.5">
                              资产编号
                            </div>
                            <label className="field h-10 flex items-center px-3">
                              <input
                                value={assetId}
                                onChange={(e) => setAssetId(e.target.value)}
                                placeholder="ASSET-001"
                                className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
                              />
                            </label>
                          </div>
                        </div>
                      )}

                      <div>
                        <div className="text-sm font-medium text-ink mb-1.5">
                          备注（仅自己可见）
                        </div>
                        <label className="field flex px-3 py-2">
                          <textarea
                            value={notes}
                            onChange={(e) => setNotes(e.target.value)}
                            placeholder="只有你能看到，永远不会提供给 AI"
                            className="w-full h-16 bg-transparent outline-none resize-none text-base text-ink placeholder:text-ink-3"
                          />
                        </label>
                      </div>

                      {category !== "kv" && (
                        <div className="flex flex-col gap-2">
                          {customFields.map((f, idx) => (
                            <div
                              key={idx}
                              className="grid grid-cols-[150px_1fr_auto_auto] gap-2 items-center"
                            >
                              <label className="field h-10 flex items-center px-3">
                                <input
                                  value={f.key}
                                  onChange={(e) =>
                                    setCustomFields((arr) =>
                                      arr.map((x, i) =>
                                        i === idx ? { ...x, key: e.target.value } : x
                                      )
                                    )
                                  }
                                  placeholder="字段名"
                                  className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
                                />
                              </label>
                              <label className="field h-10 flex items-center px-3">
                                <input
                                  type={f.is_secret ? "password" : "text"}
                                  value={f.value}
                                  onChange={(e) =>
                                    setCustomFields((arr) =>
                                      arr.map((x, i) =>
                                        i === idx ? { ...x, value: e.target.value } : x
                                      )
                                    )
                                  }
                                  placeholder="值"
                                  className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
                                />
                              </label>
                              <label className="flex items-center gap-1 text-xs text-ink-2 cursor-pointer">
                                <input
                                  type="checkbox"
                                  checked={f.is_secret}
                                  onChange={(e) =>
                                    setCustomFields((arr) =>
                                      arr.map((x, i) =>
                                        i === idx
                                          ? { ...x, is_secret: e.target.checked }
                                          : x
                                      )
                                    )
                                  }
                                  className="accent-[var(--c-accent)]"
                                />
                                保密
                              </label>
                              <button
                                type="button"
                                onClick={() =>
                                  setCustomFields((arr) =>
                                    arr.filter((_, i) => i !== idx)
                                  )
                                }
                                className={PLAIN_ICON_BTN_CLS}
                                aria-label="删除"
                              >
                                <Trash2 className="size-3.5" />
                              </button>
                            </div>
                          ))}
                          <button
                            type="button"
                            onClick={() =>
                              setCustomFields((arr) => [
                                ...arr,
                                { key: "", value: "", is_secret: true },
                              ])
                            }
                            className="self-start h-8 px-2.5 -ml-2.5 rounded-lg text-sm text-accent-ink hover:bg-accent-soft flex items-center gap-1.5 cursor-pointer"
                          >
                            <Plus className="size-4" />
                            添加自定义字段
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </section>

                {err && <p className="text-sm text-bad">{err}</p>}
              </div>

              {/* 72px Footer: right-aligned Cancel + Primary (never stretched 50/50!) */}
              <div className="shrink-0 h-[72px] px-7 border-t border-line flex items-center gap-3">
                <span className="text-xs text-ink-3 flex items-center gap-1.5">
                  <Lock className="size-3.5" />
                  只保存在这台电脑上
                </span>
                <span className="flex-1" />
                <GlassButton size="md" onClick={() => onOpenChange(false)}>
                  取消
                </GlassButton>
                <GlassButton
                  material="tinted"
                  size="md"
                  disabled={saving}
                  onClick={handleSave}
                  className={`${PRIMARY_BTN_CLS} min-w-[96px]`}
                >
                  {saving ? "保存中…" : isEdit ? "保存" : "创建"}
                </GlassButton>
              </div>
            </>
          )}
        </div>
      </GlassDialogContent>
    </GlassDialog>
  );
}
