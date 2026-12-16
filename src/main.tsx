import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import "./theme.css";
import { App } from "./App";
import { ApprovalView } from "./components/ApprovalView";
import { GlassStyles, setGlassTempo } from "@/components/liquid-glass";
import { applyTheme, loadThemePref } from "@/lib/api";

setGlassTempo("quick");

const pref = loadThemePref();
const isDark =
  pref === "dark" ||
  (pref === "system" && !(window.matchMedia?.("(prefers-color-scheme: light)").matches ?? false));
document.documentElement.dataset.theme = isDark ? "dark" : "light";
document.documentElement.classList.toggle("dark", isDark);
applyTheme(pref);

const isApprovalMode = new URLSearchParams(window.location.search).get("mode") === "approval";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <GlassStyles />
    {isApprovalMode ? <ApprovalView /> : <App />}
  </StrictMode>
);

// Reveal hidden native window immediately after React commits initial tree.
// Note: Do NOT use requestAnimationFrame here — macOS WKWebView throttles/pauses rAF
// on hidden NSWindows, which would stall window reveal until the fallback timer fires.
setTimeout(() => {
  invoke("reveal_window", { label: isApprovalMode ? "approval" : "main" }).catch(() => {});
}, 0);
