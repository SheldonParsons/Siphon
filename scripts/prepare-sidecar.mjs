#!/usr/bin/env bun
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const args = process.argv.slice(2);
const isDev = args.includes("--dev");
const skipBuild = args.includes("--skip-build") || process.env.SIPHON_SIDECAR_READY === "1";

function getArg(flag) {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : null;
}

function detectTargetTriple() {
  const explicit = getArg("--target") || process.env.TAURI_ENV_TARGET_TRIPLE;
  if (explicit) return explicit;
  const out = execFileSync("rustc", ["-vV"], { encoding: "utf8" });
  const match = out.match(/^host:\s*(.+)$/m);
  if (!match) throw new Error("Failed to detect rustc host target triple");
  return match[1].trim();
}

const target = detectTargetTriple();
const isWin = target.includes("windows");
const exeExt = isWin ? ".exe" : "";
const profile = isDev ? "debug" : "release";
const destDir = path.join(root, "src-tauri", "binaries");
const destPath = path.join(destDir, `siphon-${target}${exeExt}`);

if (process.env.SIPHON_SIDECAR_READY === "1" && fs.existsSync(destPath) && fs.statSync(destPath).size > 0) {
  console.log(`[prepare-sidecar] Reusing pre-staged sidecar: ${destPath}`);
  process.exit(0);
}

const cargoArgs = ["build", "-p", "siphon-cli"];
if (!isDev) cargoArgs.push("--release");
const explicitTarget = getArg("--target") || process.env.TAURI_ENV_TARGET_TRIPLE;
if (explicitTarget) {
  cargoArgs.push("--target", explicitTarget);
}

if (!skipBuild) {
  console.log(`[prepare-sidecar] Running: cargo ${cargoArgs.join(" ")}`);
  execFileSync("cargo", cargoArgs, { cwd: root, stdio: "inherit" });
}

const candidates = [
  path.join(root, "target", target, profile, `siphon${exeExt}`),
  path.join(root, "target", profile, `siphon${exeExt}`),
];
const srcPath = candidates.find((p) => fs.existsSync(p) && fs.statSync(p).size > 0);
if (!srcPath) {
  throw new Error(`siphon CLI binary not found. Checked: ${candidates.join(", ")}`);
}

fs.mkdirSync(destDir, { recursive: true });
fs.copyFileSync(srcPath, destPath);
if (!isWin) {
  fs.chmodSync(destPath, 0o755);
}
const bytes = fs.statSync(destPath).size;
console.log(`[prepare-sidecar] Staged ${srcPath} -> ${destPath} (${bytes} bytes)`);
