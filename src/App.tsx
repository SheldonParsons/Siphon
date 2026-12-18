import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  ArrowUpDown,
  Braces,
  ChevronDown,
  Clock,
  FileKey2,
  KeyRound,
  LayoutGrid,
  List,
  Lock,
  Minus,
  Moon,
  Plug,
  Plus,
  Search,
  Server,
  Settings,
  Shield,
  Square,
  Sun,
  User,
  X,
} from "lucide-react";
import {
  api,
  applyTheme,
  BootstrapState,
  Category,
  isMac,
  ItemDetail,
  ItemRecord,
  kbdText,
  loadThemePref,
  subscribeSystemTheme,
  ThemePref,
  UpdateInfo,
} from "@/lib/api";
import {
  CATEGORIES,
  formatIdleLock,
  formatTtl,
  getAiAccess,
  itemSubtitle,
  PLAIN_ICON_BTN_CLS,
  PRIMARY_BTN_CLS,
} from "@/lib/ui";
import { ItemTile, PipeGlyph, SiphonLockup } from "./components/BrandIcons";
import { DetailPane } from "./components/DetailPane";
import { AuditView, GuideView, SettingsView } from "./components/GuideAuditSettings";
import { ItemModal } from "./components/ItemModal";
import { UnlockView } from "./components/UnlockView";
import { GlassButton } from "@/components/liquid-glass";
import { GlassToaster, toast } from "@/components/liquid-glass/glass-toast";

type NavId = "all" | Category | "guide" | "audit" | "settings";

const ITEM_NAV: Array<{ id: "all" | Category; label: string }> = [
  { id: "all", label: "全部" },
  { id: "login", label: CATEGORIES.login.label },
  { id: "api_key", label: CATEGORIES.api_key.label },
  { id: "token", label: CATEGORIES.token.label },
  { id: "totp", label: CATEGORIES.totp.label },
  { id: "key_cert", label: CATEGORIES.key_cert.label },
  { id: "infra", label: CATEGORIES.infra.label },
  { id: "kv", label: CATEGORIES.kv.label },
];

function NavIcon({ id }: { id: "all" | Category }) {
  const cls = "size-[17px]";
  switch (id) {
    case "all":
      return <LayoutGrid className={cls} />;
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

export function App() {
  const [boot, setBoot] = useState<BootstrapState | null>(null);
  const [themePref, setThemePref] = useState<ThemePref>(() => loadThemePref());
  const [nav, setNav] = useState<NavId>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [sortBy, setSortBy] = useState<"updated" | "name">("updated");
  const [hasAuditAlert, setHasAuditAlert] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const updateCheckedRef = useRef(false);
  const [modal, setModal] = useState<{
    open: boolean;
    detail?: ItemDetail | null;
    key: number;
  }>({ open: false, key: 0 });
  const [clipEnd, setClipEnd] = useState(0);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const searchRef = useRef<HTMLInputElement>(null);

  const showToast = useCallback((msg: string, sub?: string) => {
    toast(msg, sub ? { description: sub } : undefined);
  }, []);

  const refresh = useCallback(async () => {
    try {
      const state = await api.getBootstrapState();
      setBoot(state);
      if (!state.locked) {
        if (state.records.length > 0) {
          setSelectedId((prev) =>
            prev && state.records.some((r) => r.id === prev)
              ? prev
              : state.records[0].id
          );
        }
        api
          .listAudits(30)
          .then((list) =>
            setHasAuditAlert(
              list.some((e) => e.decision !== "allowed" || e.redacted_count > 0)
            )
          )
          .catch(() => {});
      }
    } catch (e) {
      showToast("无法连接本地保险库", String(e));
    }
  }, [showToast]);

  useEffect(() => {
    applyTheme(themePref);
    const unsub = subscribeSystemTheme(() => loadThemePref());
    refresh();
    const onFocus = () => {
      refresh();
    };
    window.addEventListener("focus", onFocus);
    let unlistenChanged: (() => void) | null = null;
    let unlistenUnlock: (() => void) | null = null;
    listen("siphon://vault-changed", () => {
      refresh();
    })
      .then((fn) => {
        unlistenChanged = fn;
      })
      .catch(() => {});
    listen("siphon://unlock-requested", () => {
      refresh();
    })
      .then((fn) => {
        unlistenUnlock = fn;
      })
      .catch(() => {});
    return () => {
      unsub();
      unlistenChanged?.();
      unlistenUnlock?.();
      window.removeEventListener("focus", onFocus);
    };
  }, []);

  useEffect(() => {
    const id = window.setInterval(
      () => setNowSec(Math.floor(Date.now() / 1000)),
      1000
    );
    return () => window.clearInterval(id);
  }, []);

  // Silent one-shot background update check after unlock (no popup, only red dot on Settings)
  useEffect(() => {
    if (!boot || boot.locked || updateCheckedRef.current) return;
    updateCheckedRef.current = true;
    const timer = window.setTimeout(() => {
      api
        .checkForUpdate()
        .then(setUpdateInfo)
        .catch(() => {});
    }, 2500);
    return () => window.clearTimeout(timer);
  }, [boot?.locked]);

  const records = boot?.records ?? [];
  const existingHandles = useMemo(
    () =>
      records
        .map((r) => r.meta.handle)
        .filter((h): h is string => Boolean(h?.trim())),
    [records]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = records.filter((r) => {
      if (
        nav !== "all" &&
        nav !== "guide" &&
        nav !== "audit" &&
        nav !== "settings" &&
        r.category !== nav
      ) {
        return false;
      }
      if (!q) return true;
      const hay = [
        r.meta.title,
        r.meta.handle ?? "",
        r.meta.username ?? "",
        r.meta.url ?? "",
        r.meta.provider ?? "",
        r.meta.host ?? "",
        r.meta.mac_address ?? "",
        r.meta.key_filename ?? "",
        r.meta.key_format ?? "",
        r.meta.notes ?? "",
        ...r.meta.allowed_domains,
        ...r.meta.tags,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
    return [...list].sort((a, b) =>
      sortBy === "name"
        ? a.meta.title.localeCompare(b.meta.title, "zh-CN")
        : b.updated_at - a.updated_at
    );
  }, [records, nav, query, sortBy]);

  const activeRecord = useMemo(
    () => filtered.find((r) => r.id === selectedId) ?? filtered[0] ?? null,
    [filtered, selectedId]
  );

  const handleSecretCopied = useCallback((clearSecs: number, label: string) => {
    if (clearSecs > 0) {
      setClipEnd(Date.now() + clearSecs * 1000);
      toast.success(label, { description: `${clearSecs} 秒后自动清除剪贴板` });
    } else {
      toast.success(label);
    }
  }, []);

  const handleCopy = useCallback(
    async (value: string, label: string, isSecret: boolean) => {
      try {
        await api.copySecret(value, isSecret);
        const secs = isSecret ? boot?.config.clipboard_clear_seconds ?? 30 : 0;
        if (secs > 0) {
          setClipEnd(Date.now() + secs * 1000);
          toast.success(label, { description: `${secs} 秒后自动清除剪贴板` });
        } else {
          toast.success(label);
        }
      } catch (e) {
        toast.error("复制失败", { description: String(e) });
      }
    },
    [boot?.config.clipboard_clear_seconds]
  );

  const handleLock = useCallback(async () => {
    await api.lockVault().catch(() => {});
    setBoot((b) => (b ? { ...b, locked: true, records: [] } : b));
    setSelectedId(null);
  }, []);

  const handleThemeChange = useCallback((next: ThemePref) => {
    setThemePref(next);
    applyTheme(next);
  }, []);

  const toggleLightDark = () => {
    const isDarkNow =
      document.documentElement.dataset.theme === "dark" ||
      document.documentElement.classList.contains("dark");
    handleThemeChange(isDarkNow ? "light" : "dark");
  };

  // Global keyboard shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = isMac ? e.metaKey : e.ctrlKey;
      if (boot?.locked) return;
      if (mod && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchRef.current?.focus();
        searchRef.current?.select();
        return;
      }
      if (mod && e.key.toLowerCase() === "n") {
        e.preventDefault();
        setModal((m) => ({ open: true, detail: null, key: m.key + 1 }));
        return;
      }
      if (mod && e.key.toLowerCase() === "l") {
        e.preventDefault();
        handleLock();
        return;
      }
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || modal.open) return;
      if (
        (e.key === "ArrowDown" || e.key === "ArrowUp") &&
        filtered.length > 0 &&
        !["guide", "audit", "settings"].includes(nav)
      ) {
        e.preventDefault();
        const idx = filtered.findIndex((r) => r.id === activeRecord?.id);
        const nextIdx =
          e.key === "ArrowDown"
            ? (idx + 1) % filtered.length
            : (idx - 1 + filtered.length) % filtered.length;
        setSelectedId(filtered[nextIdx].id);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [boot?.locked, modal.open, filtered, activeRecord?.id, nav, handleLock]);

  const clipRemaining = Math.max(0, Math.ceil((clipEnd - nowSec * 1000) / 1000));
  const isDarkDom =
    typeof document !== "undefined" &&
    (document.documentElement.dataset.theme === "dark" ||
      document.documentElement.classList.contains("dark"));

  const countFor = (id: "all" | Category) =>
    id === "all"
      ? records.length
      : records.filter((r) => r.category === id).length;

  const listTitle =
    ITEM_NAV.find((n) => n.id === nav)?.label ?? "全部";

  const onRecordSaved = (saved: ItemRecord) => {
    setBoot((prev) => {
      if (!prev) return prev;
      const exists = prev.records.some((r) => r.id === saved.id);
      const nextRecords = exists
        ? prev.records.map((r) => (r.id === saved.id ? saved : r))
        : [saved, ...prev.records];
      return { ...prev, records: nextRecords };
    });
    setSelectedId(saved.id);
    if (["guide", "audit", "settings"].includes(nav)) {
      setNav("all");
    }
    toast.success("已保存", { description: "已加密保存在本机" });
  };

  const onRecordUpdated = (updated: ItemRecord) => {
    setBoot((prev) =>
      prev
        ? {
            ...prev,
            records: prev.records.map((r) =>
              r.id === updated.id ? updated : r
            ),
          }
        : prev
    );
  };

  const onRecordDeleted = async (id: string) => {
    await api.deleteItem(id);
    setBoot((prev) =>
      prev
        ? { ...prev, records: prev.records.filter((r) => r.id !== id) }
        : prev
    );
    toast.success("已删除条目");
  };

  return (
    <div className="w-screen h-screen bg-window text-ink flex flex-col overflow-hidden select-none">
      {/* ================= Toolbar (52px, plain bg-sidebar + 1px hairline) ================= */}
      <header
        data-tauri-drag-region
        className={`h-[52px] shrink-0 flex items-center gap-3 pr-4 bg-sidebar border-b border-line ${
          isMac ? "pl-[84px]" : "pl-4"
        }`}
      >
        <div
          data-tauri-drag-region
          className="w-[172px] shrink-0 flex items-center"
        >
          <SiphonLockup className="h-6 w-auto text-ink" />
        </div>

        {boot && !boot.locked && (
          <label className="field h-8 w-[360px] max-w-[38vw] flex items-center gap-2 px-3 text-ink-3">
            <Search className="size-4 shrink-0" />
            <input
              ref={searchRef}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                if (["guide", "audit", "settings"].includes(nav)) {
                  setNav("all");
                }
              }}
              placeholder="搜索名称、网站、AI 引用名"
              className="flex-1 min-w-0 bg-transparent outline-none text-sm text-ink placeholder:text-ink-3"
            />
            {query ? (
              <button
                type="button"
                onClick={() => setQuery("")}
                aria-label="清空搜索"
                className="text-ink-3 hover:text-ink cursor-pointer"
              >
                <X className="size-3.5" />
              </button>
            ) : (
              <span className="kbd">{kbdText("⌘K")}</span>
            )}
          </label>
        )}

        <div className="ml-auto flex items-center gap-2">
          {clipRemaining > 0 && (
            <span className="h-7 px-2.5 rounded-full bg-group border border-line text-xs text-ink-2 tabular flex items-center">
              {clipRemaining}s 后清空剪贴板
            </span>
          )}

          <GlassButton
            size="sm"
            className="w-8 !px-0"
            onClick={toggleLightDark}
            aria-label={isDarkDom ? "切换浅色模式" : "切换深色模式"}
            title={isDarkDom ? "切换浅色模式" : "切换深色模式"}
          >
            {isDarkDom ? <Sun className="size-4" /> : <Moon className="size-4" />}
          </GlassButton>

          {boot && !boot.locked && (
            <>
              <GlassButton
                size="sm"
                className="w-8 !px-0"
                onClick={handleLock}
                aria-label="立即锁定"
                title={`立即锁定 ${kbdText("⌘L")}`}
              >
                <Lock className="size-4" />
              </GlassButton>
              <GlassButton
                material="tinted"
                size="sm"
                icon={<Plus className="size-4" />}
                iconPosition="start"
                onClick={() =>
                  setModal((m) => ({ open: true, detail: null, key: m.key + 1 }))
                }
                title={`新建条目 ${kbdText("⌘N")}`}
                className={PRIMARY_BTN_CLS}
              >
                新建
              </GlassButton>
            </>
          )}

          {!isMac && (
            <div className="flex items-center gap-1 ml-2 pl-2 border-l border-line">
              <button
                type="button"
                aria-label="最小化"
                onClick={() => getCurrentWindow().minimize()}
                className={PLAIN_ICON_BTN_CLS}
              >
                <Minus className="size-3.5" />
              </button>
              <button
                type="button"
                aria-label="最大化"
                onClick={() => getCurrentWindow().toggleMaximize()}
                className={PLAIN_ICON_BTN_CLS}
              >
                <Square className="size-3" />
              </button>
              <button
                type="button"
                aria-label="关闭"
                onClick={() => getCurrentWindow().close()}
                className={`${PLAIN_ICON_BTN_CLS} hover:!text-bad`}
              >
                <X className="size-3.5" />
              </button>
            </div>
          )}
        </div>
      </header>

      {/* Dev mode banner (debug_assertions only) */}
      {boot?.is_dev_mode && (
        <div className="h-7 shrink-0 px-4 bg-warn-soft border-b border-line text-xs text-warn flex items-center justify-center gap-2">
          <span>开发模式（Siphon-Dev 独立隔离库）· 与正式版完全隔离，可并行调试</span>
        </div>
      )}

      {/* ================= Main Body ================= */}
      <div className="flex-1 min-h-0 flex">
        {!boot ? (
          <div className="flex-1 bg-window" />
        ) : boot.locked ? (
          <UnlockView
            initialized={boot.initialized}
            keychainEnabled={boot.config.keychain_enabled}
            unlockReason={boot.unlock_reason}
            onUnlocked={(state) => {
              setBoot(state);
              setSelectedId(state.records[0]?.id ?? null);
              toast.success("已解锁");
            }}
          />
        ) : (
          <>
            {/* ================= Sidebar (224px, left-aligned, plain bg-sidebar) ================= */}
            <aside className="w-[224px] shrink-0 bg-sidebar border-r border-line flex flex-col px-3 py-4 gap-5">
              <div className="-mb-1 h-9 px-2.5 rounded-lg flex items-center gap-2 text-[13.5px] font-medium text-ink">
                <Lock className="size-4 text-ink-3 shrink-0" />
                <span className="flex-1 text-left truncate">个人保险库</span>
                <ChevronDown className="size-3.5 text-ink-3 shrink-0" />
              </div>

              <div>
                <div className="px-2.5 mb-1.5 text-xs font-medium text-ink-3">
                  条目
                </div>
                <div className="flex flex-col gap-0.5">
                  {ITEM_NAV.map((item) => {
                    const active = nav === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => setNav(item.id)}
                        className={`focus-glow w-full h-8 px-2.5 rounded-lg flex items-center gap-2.5 text-[13.5px] transition cursor-pointer ${
                          active
                            ? "bg-press text-ink font-medium"
                            : "text-ink-2 hover:bg-hover hover:text-ink"
                        }`}
                      >
                        <span className={active ? "text-accent" : "text-ink-3"}>
                          <NavIcon id={item.id} />
                        </span>
                        <span className="flex-1 text-left truncate">
                          {item.label}
                        </span>
                        <span className="text-xs text-ink-3 tabular">
                          {countFor(item.id)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div>
                <div className="px-2.5 mb-1.5 text-xs font-medium text-ink-3">
                  AI 助手
                </div>
                <div className="flex flex-col gap-0.5">
                  <button
                    type="button"
                    onClick={() => setNav("guide")}
                    className={`focus-glow w-full h-8 px-2.5 rounded-lg flex items-center gap-2.5 text-[13.5px] transition cursor-pointer ${
                      nav === "guide"
                        ? "bg-press text-ink font-medium"
                        : "text-ink-2 hover:bg-hover hover:text-ink"
                    }`}
                  >
                    <span
                      className={
                        nav === "guide" ? "text-accent" : "text-ink-3"
                      }
                    >
                      <Plug className="size-[17px]" />
                    </span>
                    <span className="flex-1 text-left">连接 AI 助手</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setNav("audit")}
                    className={`focus-glow w-full h-8 px-2.5 rounded-lg flex items-center gap-2.5 text-[13.5px] transition cursor-pointer ${
                      nav === "audit"
                        ? "bg-press text-ink font-medium"
                        : "text-ink-2 hover:bg-hover hover:text-ink"
                    }`}
                  >
                    <span
                      className={
                        nav === "audit" ? "text-accent" : "text-ink-3"
                      }
                    >
                      <List className="size-[17px]" />
                    </span>
                    <span className="flex-1 text-left">使用记录</span>
                    {hasAuditAlert && (
                      <span className="size-1.5 rounded-full bg-warn" />
                    )}
                  </button>
                </div>
              </div>

              <div className="mt-auto">
                <button
                  type="button"
                  onClick={() => setNav("settings")}
                  className={`focus-glow w-full h-8 px-2.5 rounded-lg flex items-center gap-2.5 text-[13.5px] transition cursor-pointer ${
                    nav === "settings"
                      ? "bg-press text-ink font-medium"
                      : "text-ink-2 hover:bg-hover hover:text-ink"
                  }`}
                >
                  <span
                    className={
                      nav === "settings" ? "text-accent" : "text-ink-3"
                    }
                  >
                    <Settings className="size-[17px]" />
                  </span>
                  <span className="flex-1 text-left">设置</span>
                  {updateInfo?.available && (
                    <span
                      title={`发现新版本 v${updateInfo.latest_version ?? ""}`}
                      className="size-1.5 rounded-full bg-bad shrink-0"
                    />
                  )}
                </button>

                <div className="mt-3 mx-2.5 pt-3 border-t border-line text-xs text-ink-3 leading-relaxed">
                  <Lock className="size-3 inline -mt-0.5 mr-1" />
                  已加密保存在本机
                  <br />
                  {formatIdleLock(boot.config.idle_lock_seconds)}
                </div>
              </div>
            </aside>

            {/* ================= Center + Detail ================= */}
            {nav === "guide" ? (
              <GuideView onCopy={handleCopy} onToast={showToast} />
            ) : nav === "audit" ? (
              <AuditView />
            ) : nav === "settings" ? (
              <SettingsView
                config={boot.config}
                themePref={themePref}
                updateInfo={updateInfo}
                onUpdateInfo={setUpdateInfo}
                onConfigSaved={(c) =>
                  setBoot((b) => (b ? { ...b, config: c } : b))
                }
                onThemeChange={handleThemeChange}
                onReload={refresh}
                onToast={showToast}
              />
            ) : (
              <>
                {/* Item List (300px, plain bg-list) */}
                <section className="w-[300px] shrink-0 bg-list border-r border-line flex flex-col">
                  <div className="h-12 shrink-0 px-4 flex items-center gap-2">
                    <span className="text-base font-semibold text-ink">
                      {listTitle}
                    </span>
                    <span className="text-sm text-ink-3 tabular">
                      {filtered.length}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setSortBy((s) => (s === "updated" ? "name" : "updated"))
                      }
                      title={
                        sortBy === "updated"
                          ? "当前排序：最近更新（点击按名称排序）"
                          : "当前排序：按名称（点击按最近更新排序）"
                      }
                      aria-label="切换排序方式"
                      className={`${PLAIN_ICON_BTN_CLS} ml-auto`}
                    >
                      <ArrowUpDown className="size-4" />
                    </button>
                  </div>

                  <div className="scroll-y flex-1 px-2 pb-3 flex flex-col gap-0.5">
                    {filtered.map((rec) => {
                      const selected = rec.id === activeRecord?.id;
                      const access = getAiAccess(rec);
                      const ttl =
                        rec.category === "token"
                          ? formatTtl(rec.expires_at, rec.meta.ttl_seconds, nowSec)
                          : null;
                      return (
                        <button
                          key={rec.id}
                          type="button"
                          onClick={() => setSelectedId(rec.id)}
                          className={`focus-glow w-full h-[58px] shrink-0 px-2.5 rounded-xl flex items-center gap-3 text-left transition cursor-pointer ${
                            selected ? "bg-sel" : "hover:bg-hover"
                          }`}
                        >
                          <ItemTile title={rec.meta.title} size={34} radius={10} />
                          <span className="flex-1 min-w-0">
                            <span className="block truncate text-[14px] font-medium text-ink">
                              {rec.meta.title}
                            </span>
                            <span className="block truncate text-sm text-ink-2">
                              {itemSubtitle(rec)}
                            </span>
                          </span>
                          {ttl ? (
                            <span className={`text-xs tabular shrink-0 ${ttl.cls}`}>
                              {ttl.short}
                            </span>
                          ) : access !== "off" ? (
                            <span
                              title="AI 助手可使用"
                              className="text-ink-3 shrink-0"
                            >
                              <PipeGlyph className="size-[15px]" />
                            </span>
                          ) : null}
                        </button>
                      );
                    })}

                    {filtered.length === 0 && (
                      <div className="text-center text-sm text-ink-3 mt-16 px-4">
                        {query ? (
                          `没有找到「${query}」`
                        ) : (
                          <div className="flex flex-col items-center gap-3">
                            <span>还没有条目</span>
                            <GlassButton
                              material="tinted"
                              size="sm"
                              icon={<Plus className="size-3.5" />}
                              iconPosition="start"
                              onClick={() =>
                                setModal((m) => ({
                                  open: true,
                                  detail: null,
                                  key: m.key + 1,
                                }))
                              }
                              className={PRIMARY_BTN_CLS}
                            >
                              新建第一条
                            </GlassButton>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </section>

                {/* Detail Pane */}
                <DetailPane
                  record={activeRecord}
                  existingHandles={existingHandles}
                  onEdit={(detail) =>
                    setModal((m) => ({ open: true, detail, key: m.key + 1 }))
                  }
                  onDelete={onRecordDeleted}
                  onUpdated={onRecordUpdated}
                  onCopy={handleCopy}
                  onSecretCopied={handleSecretCopied}
                  onToast={showToast}
                  onOpenAudit={() => setNav("audit")}
                />
              </>
            )}
          </>
        )}
      </div>

      {/* Create / Edit Two-Step Dialog */}
      {modal.open && (
        <ItemModal
          key={modal.key}
          open={modal.open}
          initial={modal.detail}
          existingHandles={existingHandles}
          onOpenChange={(open) => setModal((m) => ({ ...m, open }))}
          onSaved={onRecordSaved}
        />
      )}

      {/* Bottom-centered Liquid Glass Toaster */}
      <GlassToaster side="bottom" align="center" gather={false} />
    </div>
  );
}
