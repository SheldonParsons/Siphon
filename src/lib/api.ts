import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";

export type Category = "login" | "api_key" | "token" | "totp" | "key_cert" | "infra" | "kv";
export type Lifecycle = "long_term" | "mid_term" | "short_term";
export type AiPolicy = "deny" | "confirm" | "silent";
export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpConfig {
  secret: string;
  issuer?: string | null;
  account?: string | null;
  digits: number;
  period: number;
  algorithm: TotpAlgorithm;
}

export type CustomFieldKind = "text" | "multiline" | "file";

export interface CustomField {
  key: string;
  value: string;
  is_secret: boolean;
  kind?: CustomFieldKind;
  blob_id?: string | null;
}

export interface AttachmentMeta {
  blob_id: string;
  filename: string;
  size: number;
  sha256: string;
  is_binary?: boolean;
  field_key?: string | null;
  alias?: string | null;
  ai_accessible: boolean;
}

export interface BlobUpload {
  blob_id: string;
  filename: string;
  data_base64: string;
  is_binary: boolean;
}

export interface ItemMeta {
  title: string;
  handle?: string | null;
  username?: string | null;
  url?: string | null;
  provider?: string | null;
  host?: string | null;
  port?: number | null;
  mac_address?: string | null;
  asset_id?: string | null;
  token_type?: string | null;
  tags: string[];
  notes?: string | null;
  ai_description?: string | null;
  allowed_domains: string[];
  has_totp: boolean;
  ttl_seconds?: number | null;
  custom_keys: string[];
  key_filename?: string | null;
  key_format?: string | null;
  is_binary?: boolean;
  public_key?: string | null;
  key_fingerprint?: string | null;
  key_bytes?: number | null;
  key_lines?: number | null;
  protocol?: string | null;
  jump_host?: string | null;
  has_ssh_key?: boolean;
  ssh_key_filename?: string | null;
  has_auth_token?: boolean;
  attachments?: AttachmentMeta[];
}

export interface ItemSecret {
  primary?: string | null;
  totp?: TotpConfig | null;
  custom_fields: CustomField[];
  ssh_key?: string | null;
  ssh_passphrase?: string | null;
  auth_token?: string | null;
}

export interface ItemRecord {
  id: string;
  category: Category;
  lifecycle: Lifecycle;
  expires_at?: number | null;
  ai_visible: boolean;
  ai_policy: AiPolicy;
  created_at: number;
  updated_at: number;
  meta: ItemMeta;
}

export interface ItemDetail {
  record: ItemRecord;
  secret: ItemSecret;
}

export interface ItemInput {
  id?: string | null;
  category: Category;
  lifecycle: Lifecycle;
  expires_at?: number | null;
  ai_visible: boolean;
  ai_policy: AiPolicy;
  meta: ItemMeta;
  secret: ItemSecret;
  blob_uploads?: BlobUpload[];
}

export interface MaskedCustomField {
  key: string;
  display_value: string;
  is_secret: boolean;
  kind: CustomFieldKind;
  blob_id?: string | null;
  line_count?: number | null;
  byte_size?: number | null;
}

export interface ItemMaskedDetail {
  record: ItemRecord;
  has_primary: boolean;
  primary_masked?: string | null;
  has_ssh_key: boolean;
  ssh_key_masked?: string | null;
  has_ssh_passphrase: boolean;
  has_auth_token: boolean;
  auth_token_masked?: string | null;
  custom_fields: MaskedCustomField[];
}

export interface VaultConfig {
  idle_lock_seconds: number;
  clipboard_clear_seconds: number;
  shortcut: string;
  keychain_enabled: boolean;
  guard_high_risk_commands: boolean;
  trust_loopback_proxy: boolean;
  trusted_local_proxies: string[];
  allow_ai_write: boolean;
  auto_start?: boolean;
  auto_start_initialized?: boolean;
}

export interface AutostartStatus {
  supported: boolean;
  enabled: boolean;
  is_dev_mode: boolean;
}

export interface BootstrapState {
  initialized: boolean;
  locked: boolean;
  is_dev_mode: boolean;
  unlock_reason?: string | null;
  config: VaultConfig;
  records: ItemRecord[];
}

export interface TotpCode {
  code: string;
  remaining: number;
  period: number;
}

export interface AuditEntry {
  id: string;
  timestamp: number;
  source: string;
  command_summary: string;
  handles: string[];
  decision: "allowed" | "denied" | "domain_blocked";
  redacted_count: number;
  exit_code?: number | null;
}

export interface IntegrationSnippets {
  siphon_bin_path: string;
  cli_installed: boolean;
  cli_installed_path?: string | null;
  cli_in_path: boolean;
  agent_prompt: string;
  claude_code_mcp: string;
  cursor_mcp: string;
  codex_mcp_toml: string;
  agent_rules: string;
  cli_command: string;
}

export interface ApprovalRequest {
  kind: "exec" | "ai_write";
  source: string;
  command_summary: string;
  handles: string[];
  target_domains: string[];
  reason: string;
  allow_grace: boolean;
  tofu_domains: string[];
  has_ai_plaintext: boolean;
  write_details: string[];
  grace_minutes: number;
}

export interface UpdateInfo {
  available: boolean;
  configured: boolean;
  current_version: string;
  latest_version?: string | null;
  notes?: string | null;
  pub_date?: string | null;
}

export interface UpdateProgress {
  downloaded: number;
  total?: number | null;
  stage: "downloading" | "installing";
}

export const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/i.test(navigator.platform);
export const kbdText = (k: string) =>
  isMac ? k : k.replace(/⌘⇧/g, "Ctrl+Shift+").replace(/⌘/g, "Ctrl+").replace(/⌥/g, "Alt+");

export const api = {
  getBootstrapState: () => invoke<BootstrapState>("get_bootstrap_state"),
  initVault: (password: string) => invoke<BootstrapState>("init_vault", { password }),
  unlockVault: (password: string) => invoke<BootstrapState>("unlock_vault", { password }),
  unlockWithKeychain: () => invoke<BootstrapState>("unlock_with_keychain"),
  lockVault: () => invoke<void>("lock_vault"),
  getItemMasked: (id: string) => invoke<ItemMaskedDetail>("get_item_masked", { id }),
  revealItemField: (id: string, fieldKey: string) =>
    invoke<string>("reveal_item_field", { id, fieldKey }),
  copyItemField: (id: string, fieldKey: string) =>
    invoke<number>("copy_item_field", { id, fieldKey }),
  exportKeyFile: (id: string) => invoke<string>("export_key_file", { id }),
  exportAttachmentFile: (id: string, blobId: string) =>
    invoke<string>("export_attachment_file", { id, blobId }),
  patchItemAiMeta: (params: {
    id: string;
    aiVisible: boolean;
    aiPolicy: AiPolicy;
    handle: string | null;
    allowedDomains: string[];
    aiDescription: string | null;
  }) => invoke<ItemRecord>("patch_item_ai_meta", params),
  getItemDetail: (id: string) => invoke<ItemDetail>("get_item_detail", { id }),
  upsertItem: (input: ItemInput) => invoke<ItemRecord>("upsert_item", { input }),
  deleteItem: (id: string) => invoke<boolean>("delete_item", { id }),
  renewToken: (id: string, newToken: string, ttlOverride?: number) =>
    invoke<ItemRecord>("renew_token", { id, newToken, ttlOverride: ttlOverride ?? null }),
  getItemTotp: (id: string) => invoke<TotpCode>("get_item_totp", { id }),
  parseOtpauth: (uri: string) => invoke<TotpConfig>("parse_otpauth", { uri }),
  decodeTotpQr: (imageBytes: number[]) => invoke<TotpConfig>("decode_totp_qr", { imageBytes }),
  copySecret: (value: string, isSecret: boolean) => invoke<void>("copy_secret", { value, isSecret }),
  updateConfig: (config: VaultConfig) => invoke<VaultConfig>("update_config", { config }),
  getAutostartStatus: () => invoke<AutostartStatus>("get_autostart_status"),
  setAutostartEnabled: (enabled: boolean) =>
    invoke<AutostartStatus>("set_autostart_enabled", { enabled }),
  listAudits: (limit = 150) => invoke<AuditEntry[]>("list_audits", { limit }),
  installCliToPath: () => invoke<string>("install_cli_to_path"),
  getIntegrationSnippets: (includeHandles = true) =>
    invoke<IntegrationSnippets>("get_integration_snippets", { includeHandles }),
  exportVaultBackup: (backupPassword: string) =>
    invoke<string>("export_vault_backup", { backupPassword }),
  importVaultBackup: (backupJson: string, backupPassword: string, overwriteExisting: boolean) =>
    invoke<number>("import_vault_backup", { backupJson, backupPassword, overwriteExisting }),
  getPendingApproval: () => invoke<ApprovalRequest | null>("get_pending_approval"),
  resolveApproval: (
    decision: "deny" | "allow_once" | "allow_10m" | "allow_always" | "trust_domains"
  ) => invoke<void>("resolve_approval", { decision }),
  openUrl: (url: string) => invoke<void>("plugin:opener|open_url", { url }),
  checkForUpdate: () => invoke<UpdateInfo>("check_for_update"),
  installUpdate: () => invoke<void>("install_update"),
};

export type ThemePref = "system" | "dark" | "light";
const THEME_KEY = "siphon.theme";

export function loadThemePref(): ThemePref {
  const v = localStorage.getItem(THEME_KEY);
  return v === "dark" || v === "light" || v === "system" ? v : "system";
}

function setDomTheme(mode: "dark" | "light") {
  document.documentElement.dataset.theme = mode;
  document.documentElement.classList.toggle("dark", mode === "dark");
}

export async function applyTheme(pref: ThemePref): Promise<void> {
  localStorage.setItem(THEME_KEY, pref);
  if (pref !== "system") {
    setDomTheme(pref);
    return;
  }
  try {
    const sys = await getCurrentWindow().theme();
    setDomTheme(sys === "light" ? "light" : "dark");
  } catch {
    const dark = window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? true;
    setDomTheme(dark ? "dark" : "light");
  }
}

export function subscribeSystemTheme(getPref: () => ThemePref): () => void {
  let unlisten: (() => void) | null = null;
  getCurrentWindow()
    .onThemeChanged(({ payload }) => {
      if (getPref() === "system") {
        setDomTheme(payload === "light" ? "light" : "dark");
      }
    })
    .then((fn) => {
      unlisten = fn;
    })
    .catch(() => {});
  return () => {
    unlisten?.();
  };
}
