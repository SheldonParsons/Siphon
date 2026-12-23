import { ClipboardEvent, DragEvent, useRef, useState } from "react";
import {
  AlignLeft,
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
  FileText,
  HelpCircle,
  KeyRound,
  Lock,
  LockOpen,
  Paperclip,
  Plus,
  QrCode,
  Server,
  Shield,
  Trash2,
  Type,
  Upload,
  User,
  X,
  Zap,
} from "lucide-react";
import {
  api,
  AttachmentMeta,
  BlobUpload,
  Category,
  CustomField,
  CustomFieldKind,
  ItemDetail,
  ItemInput,
  ItemRecord,
  Lifecycle,
  TotpAlgorithm,
} from "@/lib/api";
import {
  BINARY_EXTS,
  bytesToBase64,
  fileBadgeLabel,
  formatFileSize,
  MAX_ATTACHMENT_BYTES,
  MAX_ITEM_ATTACHMENTS_BYTES,
  readFileAsBlobUpload,
} from "@/lib/files";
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

const INFRA_PROTOCOLS = [
  { value: "ssh", label: "SSH", defaultPort: "22" },
  { value: "postgres", label: "PostgreSQL", defaultPort: "5432" },
  { value: "mysql", label: "MySQL", defaultPort: "3306" },
  { value: "redis", label: "Redis", defaultPort: "6379" },
  { value: "rdp", label: "RDP", defaultPort: "3389" },
  { value: "other", label: "其他", defaultPort: "" },
] as const;

const INFRA_DEFAULT_PORTS = new Set<string>(
  INFRA_PROTOCOLS.map((p) => p.defaultPort).filter(Boolean)
);

function suggestKvKeyFromFilename(filename: string): string {
  const clean = filename
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase()
    .slice(0, 32);
  return clean || "FILE_SECRET";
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
  const [protocol, setProtocol] = useState(rec?.meta.protocol ?? "ssh");
  const [jumpHost, setJumpHost] = useState(rec?.meta.jump_host ?? "");
  const [macAddress, setMacAddress] = useState(rec?.meta.mac_address ?? "");
  const [assetId, setAssetId] = useState(rec?.meta.asset_id ?? "");

  // Coexisting multi-auth fields for `infra` (all additive, none forced open on new item)
  const [showInfraPassword, setShowInfraPassword] = useState(() =>
    Boolean(rec?.category === "infra" && (rec.meta.username || sec?.primary) && (!sec?.ssh_key || sec?.primary))
  );
  const [infraSshKey, setInfraSshKey] = useState(sec?.ssh_key ?? "");
  const [infraSshFilename, setInfraSshFilename] = useState(rec?.meta.ssh_key_filename ?? "");
  const [infraSshPassphrase, setInfraSshPassphrase] = useState(sec?.ssh_passphrase ?? "");
  const [showInfraSshPassphrase, setShowInfraSshPassphrase] = useState(false);
  const [showInfraSsh, setShowInfraSsh] = useState(Boolean(sec?.ssh_key));
  const [revealInfraSshEditor, setRevealInfraSshEditor] = useState(!isEdit || !sec?.ssh_key);
  const [infraAuthToken, setInfraAuthToken] = useState(sec?.auth_token ?? "");
  const [showInfraTokenVal, setShowInfraTokenVal] = useState(false);
  const [showInfraToken, setShowInfraToken] = useState(Boolean(sec?.auth_token));

  // Token expiry (ONLY for category === "token")
  const initTtl = rec?.meta.ttl_seconds ?? 86400;
  const presetMatch = TTL_PRESETS.find((p) => p.secs === initTtl);
  const [ttlChoice, setTtlChoice] = useState(presetMatch ? presetMatch.value : "custom");
  const [customHours, setCustomHours] = useState(
    String(Math.max(1, Math.round(initTtl / 3600)))
  );

  // TOTP (shared by `totp`, `login`, and `infra`)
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

  // KV / custom fields (supports text / multiline / encrypted file)
  const [customFields, setCustomFields] = useState<CustomField[]>(() => {
    const base = sec?.custom_fields?.length
      ? rec?.category === "key_cert"
        ? sec.custom_fields.filter((f) => f.key.toLowerCase() !== "passphrase")
        : sec.custom_fields
      : [];
    const normalized: CustomField[] = base.map((f) => ({
      ...f,
      kind:
        f.kind ??
        (f.blob_id ? "file" : f.value.includes("\n") ? "multiline" : "text"),
    }));
    if (normalized.length > 0) return normalized;
    return rec?.category === "kv" ? [{ key: "", value: "", is_secret: true, kind: "text" }] : [];
  });
  const [revealedKvRows, setRevealedKvRows] = useState<Record<number, boolean>>({});
  const [kvFilePickRow, setKvFilePickRow] = useState<number | null>(null);

  // Encrypted attachments (`vault_blobs`): holds metadata for BOTH KV file fields & general attachments
  const [attachments, setAttachments] = useState<AttachmentMeta[]>(
    () => rec?.meta.attachments ?? []
  );
  const [pendingUploads, setPendingUploads] = useState<Record<string, BlobUpload>>({});
  const [showGeneralAttZone, setShowGeneralAttZone] = useState(() =>
    Boolean(rec?.meta.attachments?.some((a) => !a.field_key))
  );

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
  const infraSshFileRef = useRef<HTMLInputElement>(null);
  const kvFieldFileRef = useRef<HTMLInputElement>(null);
  const generalAttFileRef = useRef<HTMLInputElement>(null);

  // Strictly read-only alphanumeric AI ref (`[a-z0-9]` + 6-char unique suffix)
  const otherHandles = existingHandles.filter((h) => h !== rec?.meta.handle);
  const computedRef =
    lockedExistingHandle ||
    slugifyRef(title, otherHandles, category, fixedSuffix);

  const pickCategory = (cat: Category) => {
    setCategory(cat);
    setLifecycle("long_term");
    if (cat === "kv" && customFields.length === 0) {
      setCustomFields([{ key: "", value: "", is_secret: true, kind: "text" }]);
    }
    setStep(2);
  };

  const totalAttachmentsBytes = attachments.reduce((acc, a) => acc + a.size, 0);

  const attachKvFieldFile = async (rowIdx: number, file: File) => {
    try {
      const prevBlobId = customFields[rowIdx]?.blob_id ?? undefined;
      const prevSize = prevBlobId
        ? attachments.find((a) => a.blob_id === prevBlobId)?.size ?? 0
        : 0;
      if (totalAttachmentsBytes - prevSize + file.size > MAX_ITEM_ATTACHMENTS_BYTES) {
        setErr(
          `当前条目附件总大小超过上限（最大 ${MAX_ITEM_ATTACHMENTS_BYTES / (1024 * 1024)} MB）`
        );
        return;
      }
      const { upload, size, isBinary } = await readFileAsBlobUpload(file);
      const suggestedKey =
        customFields[rowIdx]?.key.trim() || suggestKvKeyFromFilename(file.name);
      setErr(null);
      setPendingUploads((prev) => {
        const next = { ...prev };
        if (prevBlobId) delete next[prevBlobId];
        next[upload.blob_id] = upload;
        return next;
      });
      setAttachments((prev) => [
        ...prev.filter((a) => a.blob_id !== prevBlobId),
        {
          blob_id: upload.blob_id,
          filename: upload.filename,
          size,
          sha256: "",
          is_binary: isBinary,
          field_key: suggestedKey,
          alias: null,
          ai_accessible: true,
        },
      ]);
      setCustomFields((prev) =>
        prev.map((x, i) =>
          i === rowIdx
            ? {
                ...x,
                key: suggestedKey,
                value: "",
                kind: "file",
                blob_id: upload.blob_id,
              }
            : x
        )
      );
    } catch (e) {
      setErr(String(e instanceof Error ? e.message : e));
    }
  };

  const addGeneralAttachmentFiles = async (files: FileList | File[]) => {
    let runningTotal = totalAttachmentsBytes;
    const newMetas: AttachmentMeta[] = [];
    const newUploads: Record<string, BlobUpload> = {};
    try {
      for (const file of Array.from(files)) {
        if (runningTotal + file.size > MAX_ITEM_ATTACHMENTS_BYTES) {
          throw new Error(
            `当前条目附件总大小超过上限（最大 ${MAX_ITEM_ATTACHMENTS_BYTES / (1024 * 1024)} MB）`
          );
        }
        const { upload, size, isBinary } = await readFileAsBlobUpload(file);
        runningTotal += size;
        newUploads[upload.blob_id] = upload;
        newMetas.push({
          blob_id: upload.blob_id,
          filename: upload.filename,
          size,
          sha256: "",
          is_binary: isBinary,
          field_key: null,
          alias: null,
          ai_accessible: true,
        });
      }
      if (newMetas.length > 0) {
        setErr(null);
        setShowGeneralAttZone(true);
        setPendingUploads((prev) => ({ ...prev, ...newUploads }));
        setAttachments((prev) => [...prev, ...newMetas]);
      }
    } catch (e) {
      setErr(String(e instanceof Error ? e.message : e));
    }
  };

  const removeAttachmentById = (blobId: string) => {
    setAttachments((prev) => prev.filter((a) => a.blob_id !== blobId));
    setPendingUploads((prev) => {
      const next = { ...prev };
      delete next[blobId];
      return next;
    });
  };

  const handleInfraSshFileImport = async (file: File) => {
    if (file.size === 0) {
      setErr("所选私钥文件为空");
      return;
    }
    if (file.size > MAX_ATTACHMENT_BYTES) {
      setErr(`私钥文件超过上限（最大 ${MAX_ATTACHMENT_BYTES / (1024 * 1024)} MB）`);
      return;
    }
    try {
      const text = await file.text();
      setInfraSshKey(text);
      setInfraSshFilename(file.name);
      setShowInfraSsh(true);
      setRevealInfraSshEditor(true);
      setErr(null);
    } catch (e) {
      setErr(`读取私钥文件失败：${e}`);
    }
  };

  const handleProtocolChange = (nextProto: string) => {
    setProtocol(nextProto);
    const preset = INFRA_PROTOCOLS.find((p) => p.value === nextProto);
    if (preset && preset.defaultPort && (!port.trim() || INFRA_DEFAULT_PORTS.has(port.trim()))) {
      setPort(preset.defaultPort);
    }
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
    if (file.size > MAX_ATTACHMENT_BYTES) {
      const msg = `密钥文件超过上限（最大 ${MAX_ATTACHMENT_BYTES / (1024 * 1024)} MB）`;
      setErr(msg);
      setSmartHint(msg);
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const ext = file.name.includes(".")
        ? file.name.split(".").pop()?.toLowerCase() ?? ""
        : "";
      let isBin = BINARY_EXTS.has(ext) || bytes.includes(0);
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
            ? `已导入二进制密钥文件 ${file.name}（${formatFileSize(bytes.length)}）`
            : `已导入密钥文件 ${file.name}（${formatFileSize(bytes.length)}）`
        );
        setStep(2);
      }
    } catch (e) {
      setErr(`读取文件失败：${e}`);
    }
  };

  const handlePublicKeyFileImport = async (file: File) => {
    if (file.size > MAX_ATTACHMENT_BYTES) {
      setErr(`公钥文件超过上限（最大 ${MAX_ATTACHMENT_BYTES / (1024 * 1024)} MB）`);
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
    if (/^(postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?):\/\//i.test(v)) {
      try {
        const parsed = new URL(v);
        const scheme = parsed.protocol.replace(":", "").toLowerCase();
        const proto = scheme.startsWith("postgres")
          ? "postgres"
          : scheme.startsWith("mysql")
            ? "mysql"
            : scheme.startsWith("redis")
              ? "redis"
              : "other";
        setCategory("infra");
        setLifecycle("long_term");
        setProtocol(proto);
        if (parsed.hostname) setHost(parsed.hostname);
        if (parsed.port) {
          setPort(parsed.port);
        } else {
          const def = INFRA_PROTOCOLS.find((p) => p.value === proto)?.defaultPort ?? "";
          if (def) setPort(def);
        }
        if (parsed.username) setUsername(decodeURIComponent(parsed.username));
        if (parsed.password) setPrimary(decodeURIComponent(parsed.password));
        if (parsed.username || parsed.password) setShowInfraPassword(true);
        setInfraAuthToken(v);
        setShowInfraToken(true);
        if (!title.trim()) {
          setTitle(`${proto.toUpperCase()} · ${parsed.hostname || "连接"}`);
        }
        setDetectedNote("已识别为数据库连接串并自动拆分主机与账号");
        setStep(2);
        return;
      } catch {
        // Fall through to other matchers
      }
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

  const handleKvKeyPaste = (e: ClipboardEvent<HTMLInputElement>, rowIdx: number) => {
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

  const handleKvValuePaste = (e: ClipboardEvent<HTMLInputElement>, rowIdx: number) => {
    const text = e.clipboardData.getData("text");
    if (!text.includes("\n")) return;
    // If the key is empty and pasted text looks like multi-line .env, split into rows;
    // otherwise smoothly upgrade this single row into a multi-line textarea preserving newlines!
    if (!customFields[rowIdx]?.key.trim() && text.includes("=")) {
      const parsed = parseEnvText(text);
      if (parsed.length > 1) {
        e.preventDefault();
        setCustomFields((prev) => {
          const next = [...prev];
          next.splice(rowIdx, 1, ...parsed);
          return next;
        });
        return;
      }
    }
    e.preventDefault();
    setCustomFields((prev) =>
      prev.map((x, i) => (i === rowIdx ? { ...x, value: text, kind: "multiline" } : x))
    );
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
          kind: (val.includes("\n") ? "multiline" : "text") as CustomFieldKind,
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
      (category === "totp" || ((category === "login" || category === "infra") && showLoginTotp)) &&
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

    const cleanFields: CustomField[] = customFields
      .filter((f) => {
        if (f.kind === "file") return Boolean(f.blob_id);
        return Boolean(f.key.trim() || f.value.trim());
      })
      .map((f) => ({
        key: f.key.trim() || (f.kind === "file" ? "FILE_SECRET" : ""),
        value: f.kind === "file" ? "" : f.value,
        is_secret: f.is_secret,
        kind: f.kind ?? (f.value.includes("\n") ? "multiline" : "text"),
        blob_id: f.kind === "file" ? (f.blob_id ?? null) : null,
      }));
    if (category === "key_cert" && passphrase) {
      cleanFields.unshift({
        key: "passphrase",
        value: passphrase,
        is_secret: true,
        kind: "text",
        blob_id: null,
      });
    }

    // Reconcile AttachmentMeta: keep general attachments (`!field_key`) + active KV file field attachments
    const activeFieldBlobIds = new Set(
      cleanFields.filter((f) => f.kind === "file" && f.blob_id).map((f) => f.blob_id as string)
    );
    const finalAttachments: AttachmentMeta[] = attachments
      .filter((a) => !a.field_key || activeFieldBlobIds.has(a.blob_id))
      .map((a) => {
        if (a.field_key) {
          const cf = cleanFields.find((f) => f.blob_id === a.blob_id);
          return { ...a, field_key: cf?.key || a.field_key };
        }
        return a;
      });
    const activeBlobSet = new Set(finalAttachments.map((a) => a.blob_id));
    const blobUploads: BlobUpload[] = Object.values(pendingUploads).filter((u) =>
      activeBlobSet.has(u.blob_id)
    );

    const hasInfraPwd = category === "infra" && showInfraPassword;
    const hasInfraSsh = category === "infra" && showInfraSsh && Boolean(infraSshKey.trim());
    const hasInfraTok = category === "infra" && showInfraToken && Boolean(infraAuthToken.trim());
    const effectiveUsername =
      category === "infra" && !hasInfraPwd && !hasInfraSsh ? null : username.trim() || null;
    const effectivePrimary =
      category === "totp"
        ? null
        : category === "infra" && !hasInfraPwd
          ? null
          : primary || null;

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
        username: effectiveUsername,
        url: url.trim() || null,
        provider: rec?.meta.provider ?? null,
        host: category === "infra" ? host.trim() || null : null,
        port: category === "infra" && port.trim() ? Number(port) || null : null,
        protocol: category === "infra" ? protocol || null : null,
        jump_host: category === "infra" ? jumpHost.trim() || null : null,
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
        public_key:
          category === "key_cert" || (category === "infra" && hasInfraSsh)
            ? publicKey.trim() || null
            : null,
        key_fingerprint: category === "key_cert" ? rec?.meta.key_fingerprint ?? null : null,
        key_bytes: category === "key_cert" ? keyByteSize || null : null,
        key_lines: category === "key_cert" ? rec?.meta.key_lines ?? null : null,
        has_ssh_key: hasInfraSsh,
        ssh_key_filename: hasInfraSsh ? infraSshFilename.trim() || null : null,
        has_auth_token: hasInfraTok,
        attachments: finalAttachments,
      },
      secret: {
        primary: effectivePrimary,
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
        ssh_key: hasInfraSsh ? infraSshKey : null,
        ssh_passphrase: hasInfraSsh && infraSshPassphrase ? infraSshPassphrase : null,
        auth_token: hasInfraTok ? infraAuthToken : null,
      },
      blob_uploads: blobUploads,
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

                  {/* Server & Devices (coexisting multi-auth) */}
                  {category === "infra" && (
                    <>
                      <div>
                        <div className="flex items-baseline gap-2 mb-1.5">
                          <span className="text-sm font-medium text-ink">协议 / 类型</span>
                          <span className="text-xs text-ink-3">可选 · 切换时自动填充默认端口</span>
                        </div>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          {INFRA_PROTOCOLS.map((p) => {
                            const active = protocol === p.value;
                            return (
                              <button
                                key={p.value}
                                type="button"
                                onClick={() => handleProtocolChange(p.value)}
                                className={`h-8 px-3 rounded-lg text-xs font-medium border transition cursor-pointer ${
                                  active
                                    ? "border-accent bg-accent-soft text-accent-ink"
                                    : "border-line bg-window text-ink-2 hover:border-line-strong hover:text-ink"
                                }`}
                              >
                                {p.label}
                              </button>
                            );
                          })}
                        </div>
                      </div>

                      <div className="grid grid-cols-[1fr_116px] gap-4">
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

                      {/* Additive Auth Methods Section */}
                      <div className="flex flex-col gap-3">
                        <div className="flex items-baseline gap-2">
                          <span className="text-sm font-medium text-ink">登录方式</span>
                          <span className="text-xs text-ink-3">
                            按需添加，同一台服务器可叠加多种方式
                          </span>
                        </div>

                        {/* 1. Username + Password card */}
                        {showInfraPassword && (
                          <div className="rounded-xl border border-line bg-group/60 p-3.5 flex flex-col gap-2.5">
                            <div className="flex items-center justify-between">
                              <span className="text-sm font-medium text-ink">账号密码</span>
                              <button
                                type="button"
                                onClick={() => {
                                  setShowInfraPassword(false);
                                  setPrimary("");
                                  if (!showInfraSsh) setUsername("");
                                }}
                                className="text-xs text-ink-3 hover:text-bad cursor-pointer"
                              >
                                移除
                              </button>
                            </div>
                            <div className="grid grid-cols-2 gap-3">
                              <label className="field h-10 flex items-center px-3 bg-window">
                                <input
                                  value={username}
                                  onChange={(e) => setUsername(e.target.value)}
                                  placeholder="用户名（如 root / postgres）"
                                  className="flex-1 min-w-0 bg-transparent outline-none text-sm text-ink placeholder:text-ink-3"
                                />
                              </label>
                              <label className="field h-10 flex items-center gap-1 px-3 bg-window">
                                <input
                                  type={showPrimary ? "text" : "password"}
                                  value={primary}
                                  onChange={(e) => setPrimary(e.target.value)}
                                  placeholder="登录密码"
                                  className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[13.5px] text-ink placeholder:text-ink-3"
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
                                  {showPrimary ? (
                                    <EyeOff className="size-4" />
                                  ) : (
                                    <Eye className="size-4" />
                                  )}
                                </button>
                              </label>
                            </div>
                          </div>
                        )}

                        {/* 2. SSH Private Key card */}
                        {showInfraSsh && (
                          <div
                            onDragOver={(e) => e.preventDefault()}
                            onDrop={(e) => {
                              e.preventDefault();
                              const f = e.dataTransfer.files?.[0];
                              if (f) handleInfraSshFileImport(f);
                            }}
                            className="rounded-xl border border-line bg-group/60 p-3.5 flex flex-col gap-3"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 min-w-0">
                                <FileKey2 className="size-4 text-ink-2 shrink-0" />
                                <span className="text-sm font-medium text-ink">SSH 私钥</span>
                                {infraSshFilename && (
                                  <span className="px-2 py-0.5 rounded-md bg-window border border-line font-mono text-[11px] text-ink-2 truncate">
                                    {infraSshFilename}
                                  </span>
                                )}
                              </div>
                              <div className="flex items-center gap-3 shrink-0">
                                <button
                                  type="button"
                                  onClick={() => infraSshFileRef.current?.click()}
                                  className="text-xs text-accent-ink hover:underline flex items-center gap-1 cursor-pointer"
                                >
                                  <Upload className="size-3.5" />
                                  选择私钥文件
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setShowInfraSsh(false);
                                    setInfraSshKey("");
                                    setInfraSshFilename("");
                                    setInfraSshPassphrase("");
                                  }}
                                  className="text-xs text-ink-3 hover:text-bad cursor-pointer"
                                >
                                  移除
                                </button>
                                <input
                                  ref={infraSshFileRef}
                                  type="file"
                                  className="hidden"
                                  onChange={(e) => {
                                    const f = e.target.files?.[0];
                                    e.target.value = "";
                                    if (f) handleInfraSshFileImport(f);
                                  }}
                                />
                              </div>
                            </div>

                            {!showInfraPassword && (
                              <label className="field h-9 flex items-center px-3 bg-window">
                                <input
                                  value={username}
                                  onChange={(e) => setUsername(e.target.value)}
                                  placeholder="SSH 用户名（如 root / ubuntu / deploy）"
                                  className="flex-1 min-w-0 bg-transparent outline-none text-sm text-ink placeholder:text-ink-3"
                                />
                              </label>
                            )}

                            {!revealInfraSshEditor && infraSshKey ? (
                              <div className="flex items-center justify-between gap-3 rounded-lg bg-window border border-line px-3 py-2">
                                <div className="text-xs text-ink-2">
                                  已保存私钥 · {infraSshKey.split("\n").length} 行 ·{" "}
                                  {formatFileSize(new TextEncoder().encode(infraSshKey).length)}
                                </div>
                                <button
                                  type="button"
                                  onClick={() => setRevealInfraSshEditor(true)}
                                  className="text-xs text-accent-ink hover:underline cursor-pointer"
                                >
                                  查看 / 修改
                                </button>
                              </div>
                            ) : (
                              <textarea
                                value={infraSshKey}
                                onChange={(e) => setInfraSshKey(e.target.value)}
                                spellCheck={false}
                                rows={4}
                                placeholder={"粘贴多行 SSH 私钥（-----BEGIN OPENSSH PRIVATE KEY-----），或直接拖入 .pem / id_ed25519 文件"}
                                className="w-full bg-window rounded-lg border border-line px-3 py-2 outline-none focus:border-accent-line font-mono text-xs leading-relaxed text-ink placeholder:text-ink-3 whitespace-pre overflow-x-auto resize-y"
                              />
                            )}

                            <div className="grid grid-cols-2 gap-3">
                              <label className="field h-9 flex items-center gap-1 px-2.5 bg-window">
                                <input
                                  type={showInfraSshPassphrase ? "text" : "password"}
                                  value={infraSshPassphrase}
                                  onChange={(e) => setInfraSshPassphrase(e.target.value)}
                                  placeholder="私钥密码短语 Passphrase（可选）"
                                  className="flex-1 min-w-0 bg-transparent outline-none font-mono text-xs text-ink placeholder:text-ink-3"
                                />
                                <button
                                  type="button"
                                  onClick={() => setShowInfraSshPassphrase((v) => !v)}
                                  className={`${PLAIN_ICON_BTN_CLS} -mr-1`}
                                  aria-label={showInfraSshPassphrase ? "隐藏" : "显示"}
                                >
                                  {showInfraSshPassphrase ? (
                                    <EyeOff className="size-3.5" />
                                  ) : (
                                    <Eye className="size-3.5" />
                                  )}
                                </button>
                              </label>
                              <label className="field h-9 flex items-center px-2.5 bg-window">
                                <input
                                  value={publicKey}
                                  onChange={(e) => setPublicKey(e.target.value)}
                                  placeholder="对应公钥 ssh-ed25519…（可选）"
                                  className="flex-1 min-w-0 bg-transparent outline-none font-mono text-xs text-ink placeholder:text-ink-3"
                                />
                              </label>
                            </div>

                            <div className="text-xs text-ink-3 truncate">
                              {infraSshFilename
                                ? `已从文件 ${infraSshFilename} 导入，直接加密保存在 Siphon（原文件可删除）`
                                : "支持直接粘贴多行私钥或拖入私钥文件，均加密保存在 Siphon"}
                            </div>
                          </div>
                        )}

                        {/* 3. Connection URI / Access Token card */}
                        {showInfraToken && (
                          <div className="rounded-xl border border-line bg-group/60 p-3.5 flex flex-col gap-2">
                            <div className="flex items-center justify-between">
                              <span className="text-sm font-medium text-ink">连接串 / 访问令牌</span>
                              <button
                                type="button"
                                onClick={() => {
                                  setShowInfraToken(false);
                                  setInfraAuthToken("");
                                }}
                                className="text-xs text-ink-3 hover:text-bad cursor-pointer"
                              >
                                移除
                              </button>
                            </div>
                            <label className="field h-10 flex items-center gap-1 px-3 bg-window">
                              <input
                                type={showInfraTokenVal ? "text" : "password"}
                                value={infraAuthToken}
                                onChange={(e) => setInfraAuthToken(e.target.value)}
                                placeholder="例如 postgres://user:pass@host:5432/db 或管理 Token"
                                className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[13.5px] text-ink placeholder:text-ink-3"
                              />
                              <button
                                type="button"
                                onClick={() => setShowInfraTokenVal((v) => !v)}
                                className={`${PLAIN_ICON_BTN_CLS} -mr-1`}
                                aria-label={showInfraTokenVal ? "隐藏" : "显示"}
                              >
                                {showInfraTokenVal ? (
                                  <EyeOff className="size-4" />
                                ) : (
                                  <Eye className="size-4" />
                                )}
                              </button>
                            </label>
                          </div>
                        )}

                        {/* 4. TOTP card (bastion / PAM 2FA) */}
                        {showLoginTotp && (
                          <div>
                            <div className="flex items-center justify-between mb-1.5">
                              <span className="text-sm font-medium text-ink">
                                两步验证（堡垒机 / PAM 动态码）
                              </span>
                              <button
                                type="button"
                                onClick={() => {
                                  setShowLoginTotp(false);
                                  setTotpSecret("");
                                }}
                                className="text-xs text-ink-3 hover:text-bad cursor-pointer"
                              >
                                移除
                              </button>
                            </div>
                            {renderTotpZone()}
                          </div>
                        )}

                        {/* 5. TLS / Client Certificate / Network Config card */}
                        {(() => {
                          const infraFiles = attachments.filter((a) => !a.field_key);
                          if (!showGeneralAttZone && infraFiles.length === 0) return null;
                          return (
                            <div
                              onDragOver={(e) => e.preventDefault()}
                              onDrop={(e) => {
                                e.preventDefault();
                                if (e.dataTransfer.files?.length) {
                                  addGeneralAttachmentFiles(e.dataTransfer.files);
                                }
                              }}
                              className="rounded-xl border border-line bg-group/60 p-3.5 flex flex-col gap-2"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <div className="flex items-center gap-2 min-w-0">
                                  <Paperclip className="size-3.5 text-ink-2 shrink-0" />
                                  <span className="text-sm font-medium text-ink">
                                    TLS / 连接证书
                                  </span>
                                  <span className="text-xs text-ink-3 truncate">
                                    如数据库 ca.crt、mTLS 客户端证书、.ovpn、kubeconfig
                                  </span>
                                </div>
                                <div className="flex items-center gap-3 shrink-0">
                                  <button
                                    type="button"
                                    onClick={() => generalAttFileRef.current?.click()}
                                    className="text-xs text-accent-ink hover:underline cursor-pointer"
                                  >
                                    + 选择文件
                                  </button>
                                  {infraFiles.length === 0 && (
                                    <button
                                      type="button"
                                      onClick={() => setShowGeneralAttZone(false)}
                                      className="text-xs text-ink-3 hover:text-bad cursor-pointer"
                                    >
                                      移除
                                    </button>
                                  )}
                                </div>
                              </div>

                              {infraFiles.length === 0 ? (
                                <button
                                  type="button"
                                  onClick={() => generalAttFileRef.current?.click()}
                                  className="w-full rounded-lg border border-dashed border-line-strong bg-window/70 hover:bg-window px-3 py-3 text-xs text-ink-2 flex items-center justify-center gap-2 transition cursor-pointer"
                                >
                                  <Upload className="size-3.5 text-ink-3" />
                                  点击选择或拖入证书/配置文件（最大 10 MB，加密存在 Siphon）
                                </button>
                              ) : (
                                <div className="flex flex-col gap-1.5">
                                  {infraFiles.map((att) => (
                                    <div
                                      key={att.blob_id}
                                      className="rounded-lg bg-window border border-line/80 px-3 py-2 flex items-center gap-2.5"
                                    >
                                      <span className="size-7 rounded-md bg-group grid place-items-center text-ink-2 shrink-0">
                                        {att.is_binary ? (
                                          <FileKey2 className="size-3.5" />
                                        ) : (
                                          <FileText className="size-3.5" />
                                        )}
                                      </span>
                                      <div className="flex-1 min-w-0">
                                        <div className="text-xs font-medium font-mono text-ink truncate">
                                          {att.filename}
                                        </div>
                                        <div className="text-[11px] text-ink-3">
                                          {fileBadgeLabel(att.filename, att.is_binary)} ·{" "}
                                          {formatFileSize(att.size)} · 加密保存在 Siphon
                                        </div>
                                      </div>
                                      {aiAccess !== "off" && (
                                        <button
                                          type="button"
                                          onClick={() =>
                                            setAttachments((prev) =>
                                              prev.map((a) =>
                                                a.blob_id === att.blob_id
                                                  ? { ...a, ai_accessible: !a.ai_accessible }
                                                  : a
                                              )
                                            )
                                          }
                                          className={`h-6 px-2 rounded-md text-[11px] border transition cursor-pointer shrink-0 ${
                                            att.ai_accessible
                                              ? "border-accent-line bg-accent-soft text-accent-ink"
                                              : "border-line bg-group text-ink-3 hover:text-ink"
                                          }`}
                                        >
                                          {att.ai_accessible ? "AI 可引用" : "仅自己可见"}
                                        </button>
                                      )}
                                      <button
                                        type="button"
                                        onClick={() => removeAttachmentById(att.blob_id)}
                                        aria-label="移除文件"
                                        className="size-6 rounded-md grid place-items-center text-ink-3 hover:text-bad hover:bg-hover cursor-pointer shrink-0"
                                      >
                                        <X className="size-3.5" />
                                      </button>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          );
                        })()}

                        <input
                          ref={generalAttFileRef}
                          type="file"
                          multiple
                          className="hidden"
                          onChange={(e) => {
                            if (e.target.files?.length) {
                              addGeneralAttachmentFiles(e.target.files);
                            }
                            e.target.value = "";
                          }}
                        />

                        {/* Equal-tier additive login method triggers */}
                        {(!showInfraPassword ||
                          !showInfraSsh ||
                          !showLoginTotp ||
                          !showInfraToken ||
                          (!showGeneralAttZone && !attachments.some((a) => !a.field_key))) && (
                          <div className="flex items-center gap-2 flex-wrap">
                            {!showInfraPassword && (
                              <button
                                type="button"
                                onClick={() => setShowInfraPassword(true)}
                                className="h-8 px-3 rounded-lg border border-dashed border-line-strong text-xs font-medium text-ink-2 hover:text-accent-ink hover:border-accent-line hover:bg-accent-soft inline-flex items-center gap-1.5 transition cursor-pointer"
                              >
                                <Plus className="size-3.5" />
                                账号密码
                              </button>
                            )}
                            {!showInfraSsh && (
                              <button
                                type="button"
                                onClick={() => {
                                  setShowInfraSsh(true);
                                  setRevealInfraSshEditor(true);
                                }}
                                className="h-8 px-3 rounded-lg border border-dashed border-line-strong text-xs font-medium text-ink-2 hover:text-accent-ink hover:border-accent-line hover:bg-accent-soft inline-flex items-center gap-1.5 transition cursor-pointer"
                              >
                                <Plus className="size-3.5" />
                                SSH 私钥
                              </button>
                            )}
                            {!showInfraToken && (
                              <button
                                type="button"
                                onClick={() => setShowInfraToken(true)}
                                className="h-8 px-3 rounded-lg border border-dashed border-line-strong text-xs font-medium text-ink-2 hover:text-accent-ink hover:border-accent-line hover:bg-accent-soft inline-flex items-center gap-1.5 transition cursor-pointer"
                              >
                                <Plus className="size-3.5" />
                                连接串 / 令牌
                              </button>
                            )}
                            {!showLoginTotp && (
                              <button
                                type="button"
                                onClick={() => setShowLoginTotp(true)}
                                className="h-8 px-3 rounded-lg border border-dashed border-line-strong text-xs font-medium text-ink-2 hover:text-accent-ink hover:border-accent-line hover:bg-accent-soft inline-flex items-center gap-1.5 transition cursor-pointer"
                              >
                                <Plus className="size-3.5" />
                                两步验证
                              </button>
                            )}
                            {!showGeneralAttZone && !attachments.some((a) => !a.field_key) && (
                              <button
                                type="button"
                                onClick={() => {
                                  setShowGeneralAttZone(true);
                                  setTimeout(() => generalAttFileRef.current?.click(), 0);
                                }}
                                title="用于数据库 CA 证书、双向 TLS 客户端证书、VPN .ovpn 或 kubeconfig（与 SSH 登录私钥区分）"
                                className="h-8 px-3 rounded-lg border border-dashed border-line-strong text-xs font-medium text-ink-2 hover:text-accent-ink hover:border-accent-line hover:bg-accent-soft inline-flex items-center gap-1.5 transition cursor-pointer"
                              >
                                <Plus className="size-3.5" />
                                TLS / 连接证书
                              </button>
                            )}
                          </div>
                        )}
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
                                    二进制格式 · {formatFileSize(keyByteSize)} · 底层 Base64 加密存储，支持导出原文件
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
                                  {primary.split("\n").length} 行 · {formatFileSize(keyByteSize || new TextEncoder().encode(primary).length)} · 已隐藏明文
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
                                : "完整保留换行符与原始字节，支持最大 10 MB"}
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

                  {/* Other Secrets (KV): refined 3-state cards (single-line / multiline / encrypted file) */}
                  {category === "kv" && (
                    <div>
                      <div className="flex items-center gap-2 mb-2">
                        <span className="text-sm font-medium text-ink">字段</span>
                        <span className="text-xs text-ink-3">
                          · 支持单行、多行文本（如 Base64 / PEM）与加密文件（如 .p8 / .p12）
                        </span>
                        <button
                          type="button"
                          onClick={() => envFileRef.current?.click()}
                          className="ml-auto inline-flex items-center gap-1 text-xs text-accent-ink hover:underline cursor-pointer shrink-0"
                        >
                          <Upload className="size-3.5" />
                          导入 .env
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
                        <input
                          ref={kvFieldFileRef}
                          type="file"
                          className="hidden"
                          onChange={(e) => {
                            const f = e.target.files?.[0];
                            e.target.value = "";
                            if (f && kvFilePickRow !== null) {
                              attachKvFieldFile(kvFilePickRow, f);
                            }
                            setKvFilePickRow(null);
                          }}
                        />
                      </div>
                      <div className="rounded-xl bg-group/80 p-2.5 flex flex-col gap-2">
                        {customFields.map((f, idx) => {
                          const kind: CustomFieldKind =
                            f.kind ?? (f.blob_id ? "file" : f.value.includes("\n") ? "multiline" : "text");
                          const linkedAtt = f.blob_id
                            ? attachments.find((a) => a.blob_id === f.blob_id)
                            : undefined;
                          const isMultilineRevealed =
                            !isEdit || !f.is_secret || !f.value || Boolean(revealedKvRows[idx]);

                          const setRowKind = (nextKind: CustomFieldKind) => {
                            if (nextKind === "file") {
                              setKvFilePickRow(idx);
                              kvFieldFileRef.current?.click();
                              return;
                            }
                            if (f.blob_id) {
                              removeAttachmentById(f.blob_id);
                            }
                            setCustomFields((arr) =>
                              arr.map((x, i) =>
                                i === idx
                                  ? {
                                      ...x,
                                      kind: nextKind,
                                      blob_id: null,
                                      value: nextKind === "text" ? x.value.replace(/\r?\n/g, " ") : x.value,
                                    }
                                  : x
                              )
                            );
                          };

                          const rowToolbar = (
                            <div className="flex items-center gap-0.5 shrink-0">
                              <button
                                type="button"
                                onClick={() =>
                                  setRowKind(kind === "multiline" ? "text" : "multiline")
                                }
                                title={kind === "multiline" ? "切回单行文本" : "切换多行文本（支持换行）"}
                                className={`size-7 rounded-lg grid place-items-center transition cursor-pointer ${
                                  kind === "multiline"
                                    ? "bg-accent-soft text-accent-ink"
                                    : "text-ink-3 hover:text-ink hover:bg-hover"
                                }`}
                              >
                                {kind === "multiline" ? (
                                  <Type className="size-3.5" />
                                ) : (
                                  <AlignLeft className="size-3.5" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() => setRowKind("file")}
                                title={kind === "file" ? "替换加密文件" : "改为存入加密文件（.p8 / .p12 等）"}
                                className={`size-7 rounded-lg grid place-items-center transition cursor-pointer ${
                                  kind === "file"
                                    ? "bg-accent-soft text-accent-ink"
                                    : "text-ink-3 hover:text-ink hover:bg-hover"
                                }`}
                              >
                                <Paperclip className="size-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  const nextSecret = !f.is_secret;
                                  setCustomFields((arr) =>
                                    arr.map((x, i) =>
                                      i === idx ? { ...x, is_secret: nextSecret } : x
                                    )
                                  );
                                  if (nextSecret) {
                                    setRevealedKvRows((prev) => ({ ...prev, [idx]: false }));
                                  }
                                }}
                                title={
                                  f.is_secret
                                    ? "已开启保密（界面默认隐藏，点击切为明文展示）"
                                    : "当前明文展示（点击开启保密隐藏）"
                                }
                                className={`size-7 rounded-lg grid place-items-center transition cursor-pointer ${
                                  f.is_secret
                                    ? "text-accent-ink bg-accent-soft/70 hover:bg-accent-soft"
                                    : "text-ink-3 hover:text-ink hover:bg-hover"
                                }`}
                              >
                                {f.is_secret ? (
                                  <Lock className="size-3.5" />
                                ) : (
                                  <LockOpen className="size-3.5" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  if (f.blob_id) removeAttachmentById(f.blob_id);
                                  setCustomFields((arr) => arr.filter((_, i) => i !== idx));
                                }}
                                aria-label="删除字段"
                                title="删除字段"
                                className="size-7 rounded-lg grid place-items-center text-ink-3 hover:text-bad hover:bg-hover transition cursor-pointer"
                              >
                                <Trash2 className="size-3.5" />
                              </button>
                            </div>
                          );

                          if (kind === "text") {
                            return (
                              <div
                                key={idx}
                                className="rounded-xl bg-window border border-line/80 px-2.5 py-1.5 flex items-center gap-2 focus-within:border-accent-line transition"
                              >
                                <input
                                  value={f.key}
                                  onPaste={(e) => handleKvKeyPaste(e, idx)}
                                  onChange={(e) =>
                                    setCustomFields((arr) =>
                                      arr.map((x, i) =>
                                        i === idx ? { ...x, key: e.target.value } : x
                                      )
                                    )
                                  }
                                  placeholder="字段名（如 KEY_ID）"
                                  className="w-[156px] shrink-0 bg-transparent outline-none font-mono text-[13px] text-ink placeholder:text-ink-3 border-r border-line/70 pr-2"
                                />
                                <input
                                  type={f.is_secret ? "password" : "text"}
                                  value={f.value}
                                  onPaste={(e) => handleKvValuePaste(e, idx)}
                                  onChange={(e) =>
                                    setCustomFields((arr) =>
                                      arr.map((x, i) =>
                                        i === idx ? { ...x, value: e.target.value } : x
                                      )
                                    )
                                  }
                                  placeholder="值（粘贴多行内容自动展开）"
                                  className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[13px] text-ink placeholder:text-ink-3"
                                />
                                {rowToolbar}
                              </div>
                            );
                          }

                          if (kind === "multiline") {
                            const lineCnt = f.value ? f.value.split("\n").length : 0;
                            const byteCnt = f.value
                              ? new TextEncoder().encode(f.value).length
                              : 0;
                            const isMaskedInTextarea =
                              f.is_secret && !revealedKvRows[idx];
                            return (
                              <div
                                key={idx}
                                className="rounded-xl bg-window border border-line/80 overflow-hidden focus-within:border-accent-line transition"
                              >
                                <div className="px-3 py-2 border-b border-line/60 flex items-center gap-2 bg-group/30">
                                  <input
                                    value={f.key}
                                    onPaste={(e) => handleKvKeyPaste(e, idx)}
                                    onChange={(e) =>
                                      setCustomFields((arr) =>
                                        arr.map((x, i) =>
                                          i === idx ? { ...x, key: e.target.value } : x
                                        )
                                      )
                                    }
                                    placeholder="字段名（如 APPLE_CERT_BASE64）"
                                    className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[13px] font-medium text-ink placeholder:text-ink-3"
                                  />
                                  {byteCnt > 0 && (
                                    <span className="text-[11px] text-ink-3 tabular shrink-0">
                                      {lineCnt} 行 · {formatFileSize(byteCnt)}
                                    </span>
                                  )}
                                  {f.is_secret && (
                                    <button
                                      type="button"
                                      onClick={() =>
                                        setRevealedKvRows((prev) => ({
                                          ...prev,
                                          [idx]: !prev[idx],
                                        }))
                                      }
                                      title={
                                        revealedKvRows[idx]
                                          ? "遮罩内容（保持保密标记）"
                                          : "临时明文查看/校对（保持保密标记）"
                                      }
                                      className="size-7 rounded-lg grid place-items-center text-ink-3 hover:text-ink hover:bg-hover transition cursor-pointer shrink-0"
                                    >
                                      {revealedKvRows[idx] ? (
                                        <EyeOff className="size-3.5" />
                                      ) : (
                                        <Eye className="size-3.5" />
                                      )}
                                    </button>
                                  )}
                                  {rowToolbar}
                                </div>
                                <div className="p-2.5">
                                  {!isMultilineRevealed ? (
                                    <div className="flex items-center justify-between gap-3 rounded-lg bg-group/70 px-3 py-2">
                                      <span className="text-xs text-ink-2">
                                        已隐藏保密多行内容 · {lineCnt} 行 · {formatFileSize(byteCnt)}
                                      </span>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          setRevealedKvRows((prev) => ({ ...prev, [idx]: true }))
                                        }
                                        className="text-xs text-accent-ink hover:underline cursor-pointer"
                                      >
                                        展开查看 / 编辑
                                      </button>
                                    </div>
                                  ) : (
                                    <textarea
                                      value={f.value}
                                      onChange={(e) =>
                                        setCustomFields((arr) =>
                                          arr.map((x, i) =>
                                            i === idx ? { ...x, value: e.target.value } : x
                                          )
                                        )
                                      }
                                      spellCheck={false}
                                      rows={4}
                                      style={
                                        isMaskedInTextarea
                                          ? ({ WebkitTextSecurity: "disc" } as React.CSSProperties)
                                          : undefined
                                      }
                                      placeholder="粘贴多行 Base64、PEM、JSON 或配置内容，完整保留换行符"
                                      className="w-full rounded-lg bg-group/50 border border-line/70 px-3 py-2 outline-none focus:border-accent-line font-mono text-xs leading-relaxed text-ink placeholder:text-ink-3 whitespace-pre overflow-x-auto resize-y"
                                    />
                                  )}
                                </div>
                              </div>
                            );
                          }

                          // kind === "file"
                          return (
                            <div
                              key={idx}
                              onDragOver={(e) => e.preventDefault()}
                              onDrop={(e) => {
                                e.preventDefault();
                                const file = e.dataTransfer.files?.[0];
                                if (file) attachKvFieldFile(idx, file);
                              }}
                              className="rounded-xl bg-window border border-line/80 overflow-hidden focus-within:border-accent-line transition"
                            >
                              <div className="px-3 py-2 border-b border-line/60 flex items-center gap-2 bg-group/30">
                                <input
                                  value={f.key}
                                  onChange={(e) => {
                                    const nextKey = e.target.value;
                                    setCustomFields((arr) =>
                                      arr.map((x, i) => (i === idx ? { ...x, key: nextKey } : x))
                                    );
                                    if (f.blob_id) {
                                      setAttachments((prev) =>
                                        prev.map((a) =>
                                          a.blob_id === f.blob_id ? { ...a, field_key: nextKey } : a
                                        )
                                      );
                                    }
                                  }}
                                  placeholder="字段名（如 AUTH_KEY_P8）"
                                  className="flex-1 min-w-0 bg-transparent outline-none font-mono text-[13px] font-medium text-ink placeholder:text-ink-3"
                                />
                                <span className="px-1.5 py-0.5 rounded bg-group text-[11px] text-ink-3 shrink-0">
                                  加密文件
                                </span>
                                {rowToolbar}
                              </div>
                              <div className="p-2.5">
                                {linkedAtt ? (
                                  <div className="rounded-lg bg-group/60 border border-line/70 px-3 py-2 flex items-center gap-3">
                                    <span className="size-8 rounded-lg bg-window border border-line grid place-items-center text-ink-2 shrink-0">
                                      <FileKey2 className="size-4" />
                                    </span>
                                    <div className="flex-1 min-w-0">
                                      <div className="text-xs font-medium font-mono text-ink truncate">
                                        {linkedAtt.filename}
                                      </div>
                                      <div className="text-[11px] text-ink-3 mt-0.5">
                                        {fileBadgeLabel(linkedAtt.filename, linkedAtt.is_binary)} ·{" "}
                                        {formatFileSize(linkedAtt.size)} · 加密保存在 Siphon（原文件可删除）
                                      </div>
                                    </div>
                                    {aiAccess !== "off" && (
                                      <button
                                        type="button"
                                        onClick={() =>
                                          setAttachments((prev) =>
                                            prev.map((a) =>
                                              a.blob_id === linkedAtt.blob_id
                                                ? { ...a, ai_accessible: !a.ai_accessible }
                                                : a
                                            )
                                          )
                                        }
                                        title={
                                          linkedAtt.ai_accessible
                                            ? "允许 AI 通过临时文件/Base64 引用此文件（点击关闭）"
                                            : "仅自己可见，禁止 AI 访问此文件（点击开启）"
                                        }
                                        className={`h-6 px-2 rounded-md text-[11px] border transition cursor-pointer shrink-0 ${
                                          linkedAtt.ai_accessible
                                            ? "border-accent-line bg-accent-soft text-accent-ink"
                                            : "border-line bg-window text-ink-3 hover:text-ink"
                                        }`}
                                      >
                                        {linkedAtt.ai_accessible ? "AI 可引用" : "仅自己可见"}
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setKvFilePickRow(idx);
                                        kvFieldFileRef.current?.click();
                                      }}
                                      className="text-xs text-accent-ink hover:underline shrink-0 cursor-pointer"
                                    >
                                      替换
                                    </button>
                                  </div>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setKvFilePickRow(idx);
                                      kvFieldFileRef.current?.click();
                                    }}
                                    className="w-full rounded-lg border border-dashed border-line-strong bg-group/40 hover:bg-group/80 px-3 py-3 text-xs text-ink-2 flex items-center justify-center gap-2 transition cursor-pointer"
                                  >
                                    <Upload className="size-3.5 text-ink-3" />
                                    点击选择或拖入文件（.p8 / .p12 / .pem / .json，最大 10 MB）
                                  </button>
                                )}
                              </div>
                            </div>
                          );
                        })}

                        <div className="flex items-center gap-2 pt-0.5">
                          <button
                            type="button"
                            onClick={() =>
                              setCustomFields((arr) => [
                                ...arr,
                                { key: "", value: "", is_secret: true, kind: "text" },
                              ])
                            }
                            className="h-8 px-2.5 rounded-lg text-xs font-medium text-accent-ink hover:bg-accent-soft inline-flex items-center gap-1.5 cursor-pointer"
                          >
                            <Plus className="size-3.5" />
                            添加文本字段
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              const nextIdx = customFields.length;
                              setCustomFields((arr) => [
                                ...arr,
                                { key: "", value: "", is_secret: true, kind: "file", blob_id: null },
                              ]);
                              setKvFilePickRow(nextIdx);
                              setTimeout(() => kvFieldFileRef.current?.click(), 0);
                            }}
                            className="h-8 px-2.5 rounded-lg text-xs font-medium text-ink-2 hover:text-ink hover:bg-hover inline-flex items-center gap-1.5 cursor-pointer"
                          >
                            <Paperclip className="size-3.5" />
                            添加加密文件字段
                          </button>
                        </div>
                      </div>
                      <div className="text-xs text-ink-3 mt-1.5">
                        所有字段与文件均 AES-256 加密保存在本地；文件字段支持 AI 用{" "}
                        <span className="font-mono">{"{{引用名.字段.file}}"}</span> 或{" "}
                        <span className="font-mono">{"{{引用名.字段.base64}}"}</span> 零明文引用。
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
                            留空默认允许所有网站（不会自动回填）；手动填写后，发往其他网站的请求会被拦截，多个用逗号隔开。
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
                      {category === "totp" || ((category === "login" || category === "infra") && showLoginTotp)
                        ? "· 验证码高级设置、更换提醒、备注"
                        : category === "infra"
                          ? "· 跳板机、MAC 地址、更换提醒、备注"
                          : "· 更换提醒、自定义字段、备注"}
                    </span>
                  </button>

                  {advOpen && (
                    <div className="mt-4 flex flex-col gap-5 pl-5">
                      {(category === "totp" ||
                        ((category === "login" || category === "infra") && showLoginTotp)) && (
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
                        <>
                          <div>
                            <div className="flex items-baseline gap-2 mb-1.5">
                              <span className="text-sm font-medium text-ink">
                                跳板机 / ProxyJump
                              </span>
                              <span className="text-xs text-ink-3">可选 · 用于内网 SSH 跳板</span>
                            </div>
                            <label className="field h-10 flex items-center px-3">
                              <input
                                value={jumpHost}
                                onChange={(e) => setJumpHost(e.target.value)}
                                placeholder="例如：jump@bastion.example.com:2222"
                                className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm text-ink placeholder:text-ink-3"
                              />
                            </label>
                          </div>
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
                        </>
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
