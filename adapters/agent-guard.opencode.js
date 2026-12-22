// OpenCode 2.x plugin: runs agent-guard before every tool call and requests hints after shell calls.
// Configure the binary via AGENT_GUARD_BIN (default: "agent-guard") and optional
// configuration file via AGENT_GUARD_CONFIG.
//
// Fail-open and defensive by design: anything other than a clear guard denial (exit status 2)
// or an unapproved ask decision lets the call through, and unexpected hook errors are swallowed
// so the host session is never stalled.
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

const TIMEOUT_MS = 20000;
const DEFAULT_GUARD_BIN = "agent-guard";
const DEFAULT_GUARD_CONFIG = "";

function resolveGuardBin() {
  const bin = process.env.AGENT_GUARD_BIN || DEFAULT_GUARD_BIN;
  if (!bin) return null;
  if ((bin.includes("/") || bin.includes("\\")) && !existsSync(bin)) {
    return null;
  }
  return bin;
}

function baseArgs() {
  const cfg = process.env.AGENT_GUARD_CONFIG || DEFAULT_GUARD_CONFIG;
  return cfg ? ["--config", cfg] : [];
}

// Resolves to undefined (allow), { deny: reason } (exit status 2), or
// { ask: reason } (exit 0 with JSON {"decision":"ask"} on stdout, flavour exit2ask).
export function judge(tool, input, cwd) {
  return new Promise((done) => {
    try {
      const guard = resolveGuardBin();
      if (!guard) return done(undefined);
      const payload = JSON.stringify({
        hook_event_name: "PreToolUse",
        tool_name: tool ?? "",
        tool_input: input ?? {},
        cwd,
      });
      const child = spawn(guard, [...baseArgs(), "--flavour", "exit2ask"], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {}
        done(undefined);
      }, TIMEOUT_MS);
      child.stdout.on("data", (d) => {
        stdout += d;
      });
      child.stderr.on("data", (d) => {
        stderr += d;
      });
      child.on("error", () => {
        clearTimeout(timer);
        done(undefined);
      });
      child.on("close", (code) => {
        clearTimeout(timer);
        if (code === 2) {
          return done({ deny: stderr.trim() || "blocked by agent-guard" });
        }
        if (code === 0) {
          try {
            const out = JSON.parse(stdout.trim());
            if (out && out.decision === "ask") {
              return done({
                ask: String(out.reason || "agent-guard needs approval"),
              });
            }
          } catch {}
        }
        done(undefined);
      });
      child.stdin.on("error", () => {});
      child.stdin.end(payload);
    } catch {
      done(undefined);
    }
  });
}

// Post-tool hint hook (agent-guard --hint-only). Resolves to hint text or undefined.
export function hintFor(tool, input, status, text, cwd) {
  return new Promise((done) => {
    try {
      const guard = resolveGuardBin();
      if (!guard || !text) return done(undefined);
      const event = status === "error" ? "PostToolUseFailure" : "PostToolUse";
      const payload = JSON.stringify({
        hook_event_name: event,
        tool_name: tool ?? "",
        tool_input: input ?? {},
        cwd,
        ...(status === "error" ? { error: text } : { tool_response: text }),
      });
      const child = spawn(guard, [...baseArgs(), "--hint-only"], {
        stdio: ["pipe", "pipe", "ignore"],
      });
      let stdout = "";
      const timer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {}
        done(undefined);
      }, 10000);
      child.stdout.on("data", (d) => {
        stdout += d;
      });
      child.on("error", () => {
        clearTimeout(timer);
        done(undefined);
      });
      child.on("close", () => {
        clearTimeout(timer);
        try {
          done(
            JSON.parse(stdout.trim())?.hookSpecificOutput?.additionalContext ||
              undefined,
          );
        } catch {
          done(undefined);
        }
      });
      child.stdin.on("error", () => {});
      child.stdin.end(payload);
    } catch {
      done(undefined);
    }
  });
}

// Permission action forced to "ask" in the evaluate hook so blanket allow rules cannot bypass it.
export const ASK_ACTION = "agent-guard";

async function sessionDirectory(context, sessionID, cache) {
  const fallback = context?.location?.directory || process.cwd();
  if (!sessionID) return fallback;
  if (cache.has(sessionID)) return cache.get(sessionID);
  let dir = fallback;
  try {
    const s = await Promise.race([
      context.session.get({ sessionID }),
      new Promise((r) => setTimeout(r, 2000)),
    ]);
    dir = s?.location?.directory || s?.data?.location?.directory || fallback;
  } catch {}
  cache.set(sessionID, dir);
  return dir;
}

export default {
  id: "agent-guard",
  setup(context) {
    const dirs = new Map();
    try {
      context.permission.hook("evaluate", (request) => {
        if (request?.action === ASK_ACTION) request.effect = "ask";
      });
    } catch {}

    context.tool.hook("execute.after", async (call) => {
      try {
        if (!["shell", "bash"].includes(String(call?.tool).toLowerCase())) {
          return;
        }
        const failed = call.status === "error";
        const text = failed
          ? String(call.error?.message ?? call.error ?? "")
          : String(call.result?.output ?? "");
        if (!/No module named|not found/.test(text)) return;
        const hint = await hintFor(
          call.tool,
          call.input,
          call.status,
          text,
          context?.location?.directory || process.cwd(),
        );
        if (!hint) return;
        if (failed) {
          if (
            call.error &&
            typeof call.error === "object" &&
            "message" in call.error
          ) {
            call.error.message = text + "\n\n" + hint;
          }
        } else if (call.result && typeof call.result.output === "string") {
          call.result.output = text + "\n\n" + hint;
        }
      } catch {}
    });

    context.tool.hook("execute.before", async (call) => {
      let verdict;
      try {
        const base = await sessionDirectory(context, call?.sessionID, dirs);
        const input =
          call?.input && typeof call.input === "object" ? call.input : {};
        const cwd =
          typeof input.cwd === "string" && input.cwd
            ? isAbsolute(input.cwd)
              ? input.cwd
              : resolve(base, input.cwd)
            : base;
        verdict = await judge(call?.tool, input, cwd);
      } catch {
        return;
      }
      if (!verdict) return;
      if (verdict.deny) throw new Error(verdict.deny);
      try {
        await context.permission.assert({
          sessionID: call?.sessionID,
          action: ASK_ACTION,
          resources: [verdict.ask],
        });
      } catch (error) {
        throw new Error(
          verdict.ask + " (not approved: " + (error?.message || "refused") + ")",
        );
      }
    });
  },
};
