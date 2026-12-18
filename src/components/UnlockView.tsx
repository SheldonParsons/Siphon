import { FormEvent, useState } from "react";
import { ChevronRight, Fingerprint, KeyRound } from "lucide-react";
import { api, BootstrapState, isMac } from "@/lib/api";
import { AppIcon } from "./BrandIcons";
import { GlassButton } from "@/components/liquid-glass";

interface Props {
  initialized: boolean;
  keychainEnabled: boolean;
  unlockReason?: string | null;
  onUnlocked: (state: BootstrapState) => void;
}

export function UnlockView({ initialized, keychainEnabled, unlockReason, onUnlocked }: Props) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [bioBusy, setBioBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const handleSubmit = async (e?: FormEvent) => {
    e?.preventDefault();
    if (busy) return;
    if (!password) {
      setErr("请输入主密码");
      return;
    }
    if (!initialized && password.length < 8) {
      setErr("主密码至少需要 8 位字符");
      return;
    }
    if (!initialized && password !== confirm) {
      setErr("两次输入的主密码不一致");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const next = initialized
        ? await api.unlockVault(password)
        : await api.initVault(password);
      onUnlocked(next);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBusy(false);
    }
  };

  const handleKeychain = async () => {
    if (bioBusy || busy) return;
    setBioBusy(true);
    setErr(null);
    try {
      const next = await api.unlockWithKeychain();
      if (!next.locked) {
        onUnlocked(next);
      } else {
        setErr(
          isMac
            ? "钥匙串中还没有缓存密钥，请先用主密码解锁一次"
            : "系统凭据管理器中还没有缓存密钥，请先用主密码解锁一次"
        );
      }
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
    } finally {
      setBioBusy(false);
    }
  };

  return (
    <div className="flex-1 w-full bg-window flex flex-col items-center justify-center px-6 select-none">
      <div className="size-[72px] mb-5">
        <AppIcon className="size-full" />
      </div>

      <h1 className="text-xl font-semibold tracking-tight text-ink">
        {initialized ? "Siphon 已锁定" : "创建你的本地保险库"}
      </h1>
      <p className="text-sm text-ink-2 mt-1 mb-5 text-center">
        {initialized
          ? isMac
            ? "输入主密码，或使用 Touch ID 解锁"
            : "输入主密码，或使用 Windows Hello 解锁"
          : "设置一个主密码，所有密钥将使用 AES-256 加密保存在本机"}
      </p>

      {initialized && unlockReason && (
        <div className="mb-5 max-w-[340px] rounded-xl bg-group border border-line px-3.5 py-2 text-xs text-ink-2 text-center leading-relaxed">
          {unlockReason}
        </div>
      )}

      <form onSubmit={handleSubmit} className="w-[300px] flex flex-col gap-3">
        <label className="field h-11 flex items-center gap-2 pl-4 pr-1.5">
          <input
            type="password"
            autoFocus
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
              setErr(null);
            }}
            placeholder={initialized ? "主密码" : "设置主密码（至少 8 位）"}
            className="flex-1 min-w-0 bg-transparent outline-none text-base text-ink placeholder:text-ink-3"
          />
          {initialized && (
            <button
              type="submit"
              disabled={busy}
              aria-label="解锁"
              className="focus-glow size-8 shrink-0 rounded-full grid place-items-center bg-accent text-on-accent hover:opacity-90 active:scale-95 transition disabled:opacity-40 cursor-pointer"
            >
              <ChevronRight className="size-4" strokeWidth={2.2} />
            </button>
          )}
        </label>

        {!initialized && (
          <>
            <label className="field h-11 flex items-center gap-2 px-4">
              <input
                type="password"
                value={confirm}
                onChange={(e) => {
                  setConfirm(e.target.value);
                  setErr(null);
                }}
                placeholder="再次输入主密码"
                className="flex-1 min-w-0 bg-transparent outline-none text-base text-ink placeholder:text-ink-3"
              />
            </label>
            <GlassButton
              type="submit"
              material="tinted"
              size="md"
              disabled={busy}
              className="w-full bg-[#1C1C1E] text-white dark:bg-[#F2F2F4] dark:text-[#111113]"
            >
              {busy ? "正在创建…" : "创建保险库"}
            </GlassButton>
          </>
        )}

        {err && <p className="text-xs text-bad text-center px-1">{err}</p>}

        {initialized && keychainEnabled && (
          <GlassButton
            size="md"
            disabled={bioBusy || busy}
            onClick={handleKeychain}
            icon={isMac ? <Fingerprint className="size-4" /> : <KeyRound className="size-4" />}
            iconPosition="start"
            className="w-full"
          >
            {bioBusy
              ? isMac
                ? "等待 Touch ID 验证…"
                : "等待 Windows Hello 验证…"
              : isMac
                ? "使用 Touch ID"
                : "使用 Windows Hello"}
          </GlassButton>
        )}
      </form>

      <div className="mt-8 text-xs text-ink-3">
        忘记主密码将无法恢复数据 · 所有内容仅保存在这台电脑上
      </div>
    </div>
  );
}
