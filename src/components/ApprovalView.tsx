import { useEffect, useState } from "react";
import { AlertTriangle, Check, ShieldAlert, Terminal } from "lucide-react";
import { api, ApprovalRequest } from "@/lib/api";
import { PRIMARY_BTN_CLS } from "@/lib/ui";
import { RefChip } from "./BrandIcons";
import { GlassButton } from "@/components/liquid-glass";

export function ApprovalView() {
  const [req, setReq] = useState<ApprovalRequest | null>(null);
  const [left, setLeft] = useState(60);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    api.getPendingApproval().then(setReq).catch(() => {});
  }, []);

  const decide = async (
    d: "deny" | "allow_once" | "allow_10m" | "allow_always" | "trust_domains"
  ) => {
    if (submitting) return;
    setSubmitting(true);
    // Backend destroys this window immediately (0ms) and restores focus to previous app
    await api.resolveApproval(d).catch(() => {});
  };

  useEffect(() => {
    if (submitting) return;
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
  }, [submitting]);

  useEffect(() => {
    // Security F-06: Only Escape denies immediately. Never bind Enter to approve!
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") decide("deny");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [submitting]);

  const isAiWrite = req?.kind === "ai_write";
  const unknownHost = req ? req.target_domains.length === 0 : false;
  const allowGrace = Boolean(req?.allow_grace);
  const tofuDomains = req?.tofu_domains ?? [];
  const isTofu = !isAiWrite && allowGrace && tofuDomains.length > 0;
  const graceMinutes = req?.grace_minutes || (isAiWrite ? 15 : 10);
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

  if (isAiWrite && req) {
    const isUpdate = req.handles.length > 0;
    const isRisky = req.has_ai_plaintext || !allowGrace;
    return (
      <div className="w-screen h-screen bg-window text-ink flex flex-col overflow-hidden select-none border border-line/80">
        {/* Header (drag region) */}
        <div
          data-tauri-drag-region
          className="px-6 pt-5 pb-3 flex items-start gap-3 shrink-0"
        >
          <span
            className={`size-10 rounded-xl border grid place-items-center shrink-0 ${
              isRisky
                ? "bg-bad-soft border-bad/25 text-bad"
                : "bg-warn-soft border-warn/25 text-warn"
            }`}
          >
            <ShieldAlert className="size-5" />
          </span>
          <div className="flex-1 min-w-0">
            <div className="text-[15.5px] font-semibold text-ink truncate leading-snug">
              {sourceName} 请求{isUpdate ? "修改" : "新增"}凭据
            </div>
            <div className="mt-1 flex items-center gap-1.5 flex-wrap text-xs text-ink-2">
              {req.handles.map((h) => (
                <RefChip key={h} name={h} />
              ))}
              {!isUpdate && <span>{req.command_summary}</span>}
            </div>
          </div>
          <span
            className={`h-6 px-2.5 rounded-full text-xs font-medium flex items-center shrink-0 ${
              isRisky ? "bg-bad-soft text-bad" : "bg-warn-soft text-warn"
            }`}
          >
            {!allowGrace
              ? "安全提权确认"
              : req.has_ai_plaintext
                ? "明文暴露提醒"
                : "写入确认"}
          </span>
        </div>

        {/* Explicit Risk Warning Banner */}
        <div
          className={`mx-6 mb-3 rounded-xl px-3.5 py-2.5 flex items-start gap-2.5 text-[12.5px] leading-relaxed shrink-0 border ${
            isRisky
              ? "bg-bad-soft/80 border-bad/20 text-bad"
              : "bg-accent-soft border-accent-line text-ink"
          }`}
        >
          <AlertTriangle
            className={`size-4 shrink-0 mt-0.5 ${isRisky ? "text-bad" : "text-accent-ink"}`}
          />
          <span>{req.reason}</span>
        </div>

        {/* Structured change details */}
        <div className="mx-6 flex-1 min-h-0 rounded-xl bg-group border border-line/60 px-3.5 py-3 text-[12.5px] leading-6 text-ink-2 scroll-y flex flex-col gap-1">
          {req.write_details.length > 0 ? (
            req.write_details.map((line, idx) => (
              <div key={idx} className="break-all">
                • {line}
              </div>
            ))
          ) : (
            <div>{req.command_summary}</div>
          )}
        </div>

        {/* Actions */}
        <div className="px-6 pt-4 pb-3 flex items-center gap-2 shrink-0">
          <GlassButton
            size="sm"
            disabled={submitting}
            onClick={() => decide("deny")}
            className="!text-bad"
          >
            拒绝（自己管理）
          </GlassButton>
          <span className="flex-1" />
          {allowGrace && (
            <GlassButton
              size="sm"
              disabled={submitting}
              onClick={() => decide("allow_10m")}
            >
              {graceMinutes} 分钟内免确认
            </GlassButton>
          )}
          <GlassButton
            material="tinted"
            size="sm"
            disabled={submitting}
            onClick={() => decide("allow_once")}
            className={PRIMARY_BTN_CLS}
          >
            {req.has_ai_plaintext ? "知晓风险，仅允许本次" : "允许这一次"}
          </GlassButton>
        </div>

        {/* Footer note */}
        <div className="px-6 pb-4 text-xs text-ink-3 tabular shrink-0">
          {left} 秒内不处理将自动拒绝 · Esc 立即拒绝 · 拒绝后不会写入且会通知 AI 无权限
        </div>
      </div>
    );
  }

  return (
    <div className="w-screen h-screen bg-window text-ink flex flex-col overflow-hidden select-none border border-line/80">
      {/* Header (drag region) */}
      <div
        data-tauri-drag-region
        className="px-6 pt-5 pb-3.5 flex items-start gap-3 shrink-0"
      >
        <span className="size-10 rounded-xl bg-group border border-line/70 grid place-items-center shrink-0 text-ink-2">
          <Terminal className="size-5" />
        </span>
        <div className="flex-1 min-w-0">
          <div className="text-[15.5px] font-semibold text-ink truncate leading-snug">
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
      <div className="mx-6 flex-1 min-h-0 rounded-xl bg-group border border-line/60 px-3.5 py-3 font-mono text-[12.5px] leading-6 text-ink-2 scroll-y break-all whitespace-pre-wrap">
        {req ? renderCmd(req.command_summary) : "正在读取请求…"}
      </div>

      {/* Target site verification / TOFU guidance */}
      <div className="mx-6 mt-3 flex items-start gap-2 text-[13px] shrink-0">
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
        ) : !allowGrace ? (
          <>
            <AlertTriangle className="size-4 text-bad shrink-0 mt-0.5" />
            <span className="text-ink-2 leading-snug">
              {req?.reason || "检测到高风险调用，请核对命令后决定"}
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
      <div className="px-6 pt-4 pb-3 flex items-center gap-2 shrink-0">
        <GlassButton
          size="sm"
          disabled={submitting}
          onClick={() => decide("deny")}
          className="!text-bad"
        >
          拒绝
        </GlassButton>
        <span className="flex-1" />
        {isTofu ? (
          <>
            <GlassButton
              size="sm"
              disabled={submitting}
              onClick={() => decide("allow_once")}
            >
              仅允许这一次
            </GlassButton>
            <GlassButton
              material="tinted"
              size="sm"
              disabled={submitting}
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
                <GlassButton
                  size="sm"
                  disabled={submitting}
                  onClick={() => decide("allow_10m")}
                >
                  {graceMinutes} 分钟内
                </GlassButton>
                <GlassButton
                  size="sm"
                  disabled={submitting}
                  onClick={() => decide("allow_always")}
                >
                  永久自动允许
                </GlassButton>
              </>
            )}
            <GlassButton
              material="tinted"
              size="sm"
              disabled={submitting}
              onClick={() => decide("allow_once")}
              className={PRIMARY_BTN_CLS}
            >
              允许这一次
            </GlassButton>
          </>
        )}
      </div>

      {/* Footer note (F-06: explicitly no Enter-to-approve) */}
      <div className="px-6 pb-4 text-xs text-ink-3 tabular shrink-0">
        {left} 秒内不处理将自动拒绝 · Esc 立即拒绝 · 请点击按钮允许
      </div>
    </div>
  );
}
