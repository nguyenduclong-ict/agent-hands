import { spawnSync } from "node:child_process";
import process from "node:process";

const root = process.cwd();

function stripAnsi(text) {
  return text.replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "");
}

function run(label, command, args) {
  console.log("\n=== " + label + " ===");
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: "utf8",
    shell: false,
  });
  const output = stripAnsi((result.stdout ?? "") + (result.stderr ?? ""));
  if (output.trim()) process.stdout.write(output.endsWith("\n") ? output : output + "\n");

  if (result.error) {
    console.error(result.error.message);
    process.exit(1);
  }
  if (result.status !== 0) {
    console.error("FAILED: " + label + " (exit " + result.status + ")");
    process.exit(result.status ?? 1);
  }
  if (/^warning:/m.test(output)) {
    console.error("FAILED: " + label + " emitted compiler warning(s).");
    process.exit(2);
  }
}

run("format", "cargo", ["fmt", "--all", "--", "--check"]);
run("core check", "cargo", ["check", "-p", "agent-hands-core"]);
run("tauri check", "cargo", ["check", "--manifest-path", "src-tauri/Cargo.toml"]);
if (process.platform === "win32") {
  run("ui build", "cmd.exe", ["/d", "/s", "/c", "npm run build:ui"]);
} else {
  run("ui build", "npm", ["run", "build:ui"]);
}

console.log("\nPRE-HANDOFF: PASS — format, Rust checks and UI build completed with no compiler warnings.");
