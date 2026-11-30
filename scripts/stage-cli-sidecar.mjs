#!/usr/bin/env node
// Build (unless --skip-build) and stage `dandi` CLI as a Tauri v2 externalBin sidecar:
//   apps/desktop/src-tauri/binaries/dandi-<target-triple>[.exe]

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, "..");

let skipBuild = false;
let explicitTarget = null;

for (let i = 2; i < process.argv.length; i += 1) {
  const arg = process.argv[i];
  if (arg === "--skip-build") {
    skipBuild = true;
  } else if (arg === "--target") {
    const next = process.argv[i + 1];
    if (!next) {
      console.error("error: --target requires a target triple argument");
      process.exit(1);
    }
    explicitTarget = next;
    i += 1;
  } else if (arg === "-h" || arg === "--help") {
    console.log(
      "Usage: node scripts/stage-cli-sidecar.mjs [--skip-build] [--target <triple>]",
    );
    process.exit(0);
  } else {
    console.error(`error: unknown option '${arg}'`);
    process.exit(1);
  }
}

function detectHostTriple() {
  const out = execFileSync("rustc", ["-vV"], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  const match = out.match(/^host:\s+(\S+)$/m);
  if (!match) {
    throw new Error("failed to parse host target triple from `rustc -vV`");
  }
  return match[1];
}

const targetTriple = explicitTarget ?? detectHostTriple();
const isWindows = targetTriple.includes("windows");
const ext = isWindows ? ".exe" : "";

if (!skipBuild) {
  const cargoArgs = ["build", "--release", "-p", "dandi-cli"];
  if (explicitTarget) {
    cargoArgs.push("--target", explicitTarget);
  }
  execFileSync("cargo", cargoArgs, {
    cwd: repoRoot,
    stdio: "inherit",
  });
}

const srcPath = explicitTarget
  ? path.join(repoRoot, "target", explicitTarget, "release", `dandi${ext}`)
  : path.join(repoRoot, "target", "release", `dandi${ext}`);

if (!fs.existsSync(srcPath)) {
  console.error(
    `error: expected CLI binary at '${path.relative(repoRoot, srcPath)}' (run without --skip-build first)`,
  );
  process.exit(1);
}

const binariesDir = path.join(repoRoot, "apps", "desktop", "src-tauri", "binaries");
fs.mkdirSync(binariesDir, { recursive: true });

const destPath = path.join(binariesDir, `dandi-${targetTriple}${ext}`);
fs.copyFileSync(srcPath, destPath);
if (!isWindows) {
  fs.chmodSync(destPath, 0o755);
}

console.log(
  `Staged CLI sidecar: ${path.relative(repoRoot, srcPath)} -> ${path.relative(repoRoot, destPath)}`,
);
