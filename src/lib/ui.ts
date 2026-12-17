import type { AiPolicy, Category, ItemRecord, Lifecycle } from "./api";

export type AiAccess = "off" | "ask" | "auto";

export const PRIMARY_BTN_CLS =
  "bg-[#1C1C1E] text-white dark:bg-[#F2F2F4] dark:text-[#111113]";

export const PRIMARY_DIALOG_CLOSE_CLS =
  "!bg-[#1C1C1E] !text-white hover:!brightness-110 dark:!bg-[#F2F2F4] dark:!text-[#111113] dark:hover:!brightness-95";

export const PLAIN_ICON_BTN_CLS =
  "focus-glow size-8 shrink-0 rounded-full grid place-items-center text-ink-2 hover:text-ink hover:bg-hover transition cursor-pointer";

export const CATEGORIES: Record<
  Category,
  { label: string; desc: string; example: string }
> = {
  api_key: {
    label: "API Key",
    desc: "调用 OpenAI、火山方舟、Stripe 等服务",
    example: "如 sk-… / ak-…",
  },
  login: {
    label: "账号密码",
    desc: "网站、后台、邮箱的登录账号",
    example: "可附带两步验证",
  },
  token: {
    label: "临时 Token",
    desc: "有过期时间的访问令牌或 Cookie",
    example: "到期自动提醒续期",
  },
  totp: {
    label: "两步验证码",
    desc: "每 30 秒刷新一次的 6 位动态码",
    example: "拖入二维码即可",
  },
  key_cert: {
    label: "私钥与证书",
    desc: "SSH 私钥、签名密钥、.pem / .p12 / JSON",
    example: "支持文件导入与导出",
  },
  infra: {
    label: "服务器与设备",
    desc: "SSH、数据库、跳板机与设备凭据",
    example: "密码、SSH 私钥、2FA、连接串",
  },
  kv: {
    label: "其他密钥",
    desc: "组合配置：单行 / 多行文本与加密文件",
    example: ".env、Base64、.p8 / .p12",
  },
};

export const ACCESS_META: Record<
  AiAccess,
  { label: string; desc: string }
> = {
  off: {
    label: "不允许",
    desc: "AI 助手完全看不到这个条目。",
  },
  ask: {
    label: "每次询问我",
    desc: "每次使用前弹窗，你点头才允许。",
  },
  auto: {
    label: "自动允许",
    desc: "直接填入，只发往下面允许的网站。",
  },
};

export const ROTATION_META: Record<Lifecycle, string> = {
  long_term: "不提醒",
  mid_term: "每 90 天",
  short_term: "每 30 天",
};

export function getAiAccess(rec: Pick<ItemRecord, "ai_visible" | "ai_policy">): AiAccess {
  if (!rec.ai_visible || rec.ai_policy === "deny") return "off";
  if (rec.ai_policy === "silent") return "auto";
  return "ask";
}

export function accessToBackend(access: AiAccess): {
  ai_visible: boolean;
  ai_policy: AiPolicy;
} {
  if (access === "off") return { ai_visible: false, ai_policy: "deny" };
  if (access === "auto") return { ai_visible: true, ai_policy: "silent" };
  return { ai_visible: true, ai_policy: "confirm" };
}

export function extractHost(raw?: string | null): string | null {
  if (!raw?.trim()) return null;
  try {
    const u = new URL(raw.includes("://") ? raw.trim() : `https://${raw.trim()}`);
    return u.hostname || null;
  } catch {
    return null;
  }
}

export function itemSubtitle(rec: ItemRecord): string {
  const typeLabel = CATEGORIES[rec.category].label;
  const m = rec.meta;
  let info: string | null = null;
  if (rec.category === "infra") {
    if (m.host) info = m.port ? `${m.host}:${m.port}` : m.host;
    else info = m.username || m.asset_id || m.mac_address || null;
  } else if (rec.category === "login") {
    info = m.username || extractHost(m.url) || m.provider || null;
  } else if (rec.category === "totp") {
    info = m.username || m.provider || extractHost(m.url) || null;
  } else if (rec.category === "key_cert") {
    info = m.key_filename || m.key_format || (m.is_binary ? "二进制证书" : "私钥");
  } else if (rec.category === "kv") {
    if (m.custom_keys.length > 0) info = `${m.custom_keys.length} 个字段`;
    else info = m.provider || extractHost(m.url) || null;
  } else {
    info =
      m.provider ||
      extractHost(m.url) ||
      m.allowed_domains[0] ||
      m.username ||
      (m.handle ? `{{${m.handle}}}` : null);
  }
  return info ? `${typeLabel} · ${info}` : typeLabel;
}

export function lifecycleSummary(rec: ItemRecord): string {
  if (rec.category === "token") return "临时有效";
  if (rec.category === "totp") return "每 30 秒刷新";
  if (rec.lifecycle === "long_term") return "不提醒更换";
  if (rec.lifecycle === "mid_term") return "每 90 天更换";
  return "每 30 天更换";
}

export function formatRelativeTime(tsSec: number): string {
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - tsSec);
  if (diff < 60) return "刚刚";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  if (diff < 172800) return "昨天";
  if (diff < 2592000) return `${Math.floor(diff / 86400)} 天前`;
  const d = new Date(tsSec * 1000);
  return `${d.getMonth() + 1} 月 ${d.getDate()} 日`;
}

export function formatTtl(
  expiresAt?: number | null,
  ttlSeconds?: number | null,
  nowSec = Math.floor(Date.now() / 1000)
): {
  text: string;
  short: string;
  cls: string;
  pct: number;
  expired: boolean;
  soon: boolean;
} {
  if (!expiresAt) {
    return { text: "未设置过期时间", short: "长期", cls: "text-ink-3", pct: 1, expired: false, soon: false };
  }
  const rem = expiresAt - nowSec;
  if (rem <= 0) {
    return { text: "已过期", short: "已过期", cls: "text-bad", pct: 0, expired: true, soon: true };
  }
  const total = ttlSeconds && ttlSeconds > 0 ? ttlSeconds : Math.max(rem, 3600);
  const pct = Math.max(0.03, Math.min(1, rem / total));
  const soon = rem < 3600;
  const cls = soon ? "text-warn" : "text-ink-2";

  if (rem >= 86400) {
    const d = Math.floor(rem / 86400);
    const h = Math.floor((rem % 86400) / 3600);
    return {
      text: h > 0 ? `${d} 天 ${h} 小时` : `${d} 天`,
      short: `${d}d${h > 0 ? `${h}h` : ""}`,
      cls,
      pct,
      expired: false,
      soon,
    };
  }
  if (rem >= 3600) {
    const h = Math.floor(rem / 3600);
    const m = Math.floor((rem % 3600) / 60);
    return {
      text: `${h} 小时 ${m} 分钟`,
      short: `${h}h ${m}m`,
      cls,
      pct,
      expired: false,
      soon,
    };
  }
  const m = Math.floor(rem / 60);
  const s = rem % 60;
  return {
    text: `${m} 分 ${String(s).padStart(2, "0")} 秒`,
    short: `${m}m ${String(s).padStart(2, "0")}s`,
    cls,
    pct,
    expired: false,
    soon,
  };
}

export function maskSecret(value?: string | null): string {
  if (!value) return "••••••••••••";
  if (value.length <= 8) return "•".repeat(Math.max(8, value.length));
  return `${"•".repeat(12)}${value.slice(-4)}`;
}

const ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789";

export function randomAlnum6(): string {
  const arr = new Uint32Array(6);
  crypto.getRandomValues(arr);
  return Array.from(arr, (n) => ALNUM[n % ALNUM.length]).join("");
}

export function categoryAlnumPrefix(cat: Category): string {
  switch (cat) {
    case "api_key":
      return "apikey";
    case "login":
      return "login";
    case "token":
      return "token";
    case "totp":
      return "totp";
    case "key_cert":
      return "key";
    case "infra":
      return "server";
    case "kv":
      return "secret";
  }
}

/**
 * Generate a strictly ASCII (`[a-z0-9_]`) unique AI reference with a 6-char random suffix
 * (e.g. `github_7k4p2m` or `apikey_7k4p2m`). Never produces Chinese or special symbols.
 */
export function slugifyRef(
  title: string,
  existingHandles: string[] = [],
  category: Category = "api_key",
  fixedSuffix?: string
): string {
  const raw = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 24)
    .replace(/_+$/, "");
  const catPre = categoryAlnumPrefix(category);
  const prefix =
    raw.length >= 2 && /^[a-z]/.test(raw)
      ? raw
      : raw.length > 0
        ? `${catPre}_${raw}`.slice(0, 24).replace(/_+$/, "")
        : catPre;

  const taken = new Set(existingHandles.map((h) => h.toLowerCase()));
  const firstSuffix = (fixedSuffix || randomAlnum6())
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "")
    .slice(0, 6)
    .padEnd(6, "0");

  const primary = `${prefix}_${firstSuffix}`;
  if (!taken.has(primary)) return primary;

  for (let i = 0; i < 32; i++) {
    const candidate = `${prefix}_${randomAlnum6()}`;
    if (!taken.has(candidate)) return candidate;
  }
  return `${prefix}_${Date.now().toString(36).replace(/[^a-z0-9]/g, "").slice(-6)}`;
}

export function generateStrongPassword(len = 20): string {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*-_";
  const arr = new Uint32Array(len);
  crypto.getRandomValues(arr);
  return Array.from(arr, (n) => chars[n % chars.length]).join("");
}

export function formatIdleLock(sec: number): string {
  if (sec <= 0) return "已关闭自动锁定";
  if (sec < 3600) return `${Math.round(sec / 60)} 分钟无操作后自动锁定`;
  return `${Math.round(sec / 3600)} 小时无操作后自动锁定`;
}
