import { BlobUpload } from "./api";

export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
export const MAX_ITEM_ATTACHMENTS_BYTES = 30 * 1024 * 1024;

export const BINARY_EXTS = new Set([
  "p12",
  "pfx",
  "jks",
  "keystore",
  "der",
  "bin",
  "kdbx",
  "pdf",
  "png",
  "jpg",
  "jpeg",
  "webp",
  "gif",
  "zip",
  "gz",
  "tar",
  "7z",
  "mobileprovision",
  "cer",
]);

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function formatFileSize(n: number): string {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

export function newBlobId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fileBadgeLabel(filename: string, isBinary?: boolean): string {
  const ext = filename.includes(".") ? filename.split(".").pop()?.toLowerCase() ?? "" : "";
  switch (ext) {
    case "p8":
      return "P8 私钥";
    case "p12":
    case "pfx":
      return "PKCS#12";
    case "pem":
    case "key":
      return "PEM 密钥";
    case "crt":
    case "cer":
      return "证书";
    case "mobileprovision":
      return "描述文件";
    case "jks":
    case "keystore":
      return "Keystore";
    case "ovpn":
    case "conf":
      return "网络配置";
    case "json":
      return "JSON";
    case "pdf":
      return "PDF";
    case "png":
    case "jpg":
    case "jpeg":
    case "webp":
      return "图片";
    case "txt":
    case "env":
      return "文本";
    default:
      if (ext && ext.length <= 6) return ext.toUpperCase();
      return isBinary ? "二进制" : "文件";
  }
}

export async function readFileAsBlobUpload(
  file: File,
  existingBlobId?: string
): Promise<{ upload: BlobUpload; size: number; isBinary: boolean }> {
  if (file.size === 0) {
    throw new Error(`文件「${file.name}」为空`);
  }
  if (file.size > MAX_ATTACHMENT_BYTES) {
    throw new Error(
      `文件「${file.name}」超过单文件上限（最大 ${MAX_ATTACHMENT_BYTES / (1024 * 1024)} MB）`
    );
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const ext = file.name.includes(".") ? file.name.split(".").pop()?.toLowerCase() ?? "" : "";
  let isBinary = BINARY_EXTS.has(ext) || bytes.includes(0);
  if (!isBinary) {
    try {
      new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      isBinary = true;
    }
  }
  const blob_id = existingBlobId || newBlobId();
  return {
    upload: {
      blob_id,
      filename: file.name,
      data_base64: bytesToBase64(bytes),
      is_binary: isBinary,
    },
    size: bytes.length,
    isBinary,
  };
}
