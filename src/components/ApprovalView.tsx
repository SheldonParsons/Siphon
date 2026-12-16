import { useEffect, useState } from "react";
import { AlertTriangle, Check, Terminal, X } from "lucide-react";
import { api, ApprovalRequest } from "@/lib/api";
import { PRIMARY_BTN_CLS } from "@/lib/ui";
import { RefChip } from "./BrandIcons";
import { GlassButton } from "@/components/liquid-glass";

export function ApprovalView() {
  const [req, setReq] = useState<ApprovalRequest | null>(null);
  const [left, setLeft] = useState(60);
  const [result, setResult] = useState<
    "deny" | "allow_once" | "allow_10m" | "allow_always" | "trust_domains" | null
  >(null);

  useEffect(() => {
    api.getPendingApproval().then(setReq).catch(() => {});
  }, []);

  const decide = async (
    d: "deny" | "allow_once" | "allow_10m" | "allow_always" | "trust_domains"
  ) => {
    if (result) return;
    setResult(d);
    await api.resolveApproval(d).catch(() => {});
  };

  useEffect(() => {
    if (result) return;
    const t = setInterval(() => {
      setLeft((prev) => {
        if (prev <= 1) {
          decide("deny");
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(t);
  }, [result]);

  useEffect(() => {
    // Security F-06: Only Escape denies immediately. Never bind Enter to approve!
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") decide("deny");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [result]);

  const unknownHost = req ? req.target_domains.length === 0 : false;
  const allowGrace = Boolean(req?.allow_grace);
  const tofuDomains = req?.tofu_domains ?? [];
  const isTofu = allowGrace && tofuDomains.length > 0;
  const sourceName =
    req?.source?.startsWith("mcp")
      ? "AI 助手 (MCP)"
      : req?.source?.startsWith("cli")
        ? "命令行工具"
        : req?.source || "AI 助手";

  const renderCmd = (cmd: string) => {
    const parts = cmd.split(/(\{\{[a-zA-Z0-9_.-]+\}\})/g);
    return parts.map((p, i) => {
      const m = p.match(/^\{\{(.+)\}\}$/);
      return m ? <RefChip key={i} name={m[1]} /> : <span key={i}>{p}</span>;
    });
  };

  return (
    <div className="w-screen h-screen bg-window text-ink flex flex-col overflow-hidden select-none relative">
      {/* Header */}
      <div
        data-tauri-drag-region
        className="px-6 pt-5 pb-4 flex items-start gap-3 shrink-0"
      >
        <span className="size-10 rounded-xl bg-group grid place-items-center shrink-0 text-ink-2">
          <Terminal className="size-5" />
        </span>
        <div className="flex-1 min-w-0">
          <div className="text-base font-semibold text-ink truncate">
            {sourceName} 想使用一个密钥
          </div>
          <div className="mt-1 flex items-center gap-1.5 flex-wrap">
            {(req?.handles ?? []).map((h) => (
              <RefChip key={h} name={h} />
            ))}
          </div>
        </div>
        <span
          className={`h-6 px-2.5 rounded-full text-xs font-medium flex items-center shrink-0 ${
            unknownHost || !allowGrace
              ? "bg-bad-soft text-bad"
              : "bg-warn-soft text-warn"
          }`}
        >
          {unknownHost
            ? "需仔细核对"
            : !allowGrace
              ? "高风险命令"
              : isTofu
                ? "首次访问网站"
                : "需要确认"}
        </span>
      </div>

      {/* Command preview (scrollable, full summary preserved per F-04) */}
      <div className="mx-6 flex-1 min-h-0 rounded-xl bg-group px-3.5 py-3 font-mono text-[12.5px] leading-6 text-ink-2 scroll-y break-all whitespace-pre-wrap">
        {req ? renderCmd(req.command_summary) : "正在读取请求…"}
      </div>

      {/* Target site verification / TOFU guidance */}
      <div className="mx-6 mt-3 flex items-start gap-2 text-sm shrink-0">
        {unknownHost ? (
          <>
            <AlertTriangle className="size-4 text-warn shrink-0 mt-0.5" />
            <span className="text-ink-2 leading-snug">
              {req?.reason || "未检测到目标网站，请确认上面的完整命令"}
            </span>
          </>
        ) : isTofu ? (
          <>
            <AlertTriangle className="size-4 text-warn shrink-0 mt-0.5" />
            <span className="text-ink-2 leading-snug">
              首次访问{" "}
              <span className="font-mono text-ink">{tofuDomains.join(", ")}</span>
              ，点击信任后将自动记住，后续相同网站只会提醒这一次、不再询问。
            </span>
          </>
        ) : (
          <>
            <Check className="size-4 text-ok shrink-0 mt-0.5" strokeWidth={2.2} />
            <span className="text-ink-2 leading-snug truncate">
              发送到{" "}
              <span className="font-mono text-ink">
                {req?.target_domains.join(", ")}
              </span>
              ，在允许列表中
            </span>
          </>
        )}
      </div>

      {/* Actions (F-11: hide grace/always/trust buttons when allow_grace is false) */}
      <div className="px-6 py-4 flex items-center gap-2 shrink-0">
        <GlassButton
          size="sm"
          onClick={() => decide("deny")}
          className="!text-bad"
        >
          拒绝
        </GlassButton>
        <span className="flex-1" />
        {isTofu ? (
          <>
            <GlassButton size="sm" onClick={() => decide("allow_once")}>
              仅允许这一次
            </GlassButton>
            <GlassButton
              material="tinted"
              size="sm"
              onClick={() => decide("trust_domains")}
              className={PRIMARY_BTN_CLS}
            >
              信任该网站并以后静默放行
            </GlassButton>
          </>
        ) : (
          <>
            {allowGrace && (
              <>
                <GlassButton size="sm" onClick={() => decide("allow_10m")}>
                  10 分钟内
                </GlassButton>
                <GlassButton size="sm" onClick={() => decide("allow_always")}>
                  永久自动允许
                </GlassButton>
              </>
            )}
            <GlassButton
              material="tinted"
              size="sm"
              onClick={() => decide("allow_once")}
              className={PRIMARY_BTN_CLS}
            >
              允许这一次
            </GlassButton>
          </>
        )}
      </div>

      {/* Footer note (F-06: explicitly no Enter-to-approve) */}
      <div className="px-6 pb-4 -mt-1 text-xs text-ink-3 tabular shrink-0">
        {left} 秒内不处理将自动拒绝 · Esc 拒绝 · 请点击按钮允许
      </div>

      {result && (
        <div className="absolute inset-0 bg-window/92 grid place-items-center">
          <div className="text-center px-6">
            <div
              className={`mx-auto size-11 grid place-items-center rounded-full ${
                result === "deny"
                  ? "bg-bad-soft text-bad"
                  : "bg-ok-soft text-ok"
              }`}
            >
              {result === "deny" ? <X className="size-5" /> : <Check className="size-5" />}
            </div>
            <div className="mt-2.5 text-base font-semibold text-ink">
              {result === "deny"
                ? "已拒绝，命令未执行"
                : result === "allow_once"
                  ? "已允许本次使用"
                  : result === "trust_domains"
                    ? "已信任该网站并放行"
                    : result === "allow_always"
                      ? "已允许并设为永久自动允许"
                      : "10 分钟内自动允许该引用名"}
            </div>
            <div className="text-xs text-ink-3 mt-1">
              {result === "trust_domains"
                ? "已写入允许列表，以后访问相同网站将直接静默放行，不再询问"
                : result === "allow_always"
                  ? "以后使用该条目将直接自动允许 · 输出中密钥仍会自动替换为 [已遮盖]"
                  : "输出中若出现密钥将自动替换为 [已遮盖]"}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
