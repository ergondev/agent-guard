// agent-guard pi extension
// Runs agent-guard before every tool call and requests hints on tool results.
// Configure the binary via AGENT_GUARD_BIN (default: "agent-guard") and optional
// configuration file via AGENT_GUARD_CONFIG.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";

const DEFAULT_GUARD_BIN = "agent-guard";
const DEFAULT_GUARD_CONFIG = "";

function resolveGuardBin(): string | null {
  const bin = process.env.AGENT_GUARD_BIN || DEFAULT_GUARD_BIN;
  if (!bin) return null;
  if ((bin.includes("/") || bin.includes("\\")) && !existsSync(bin)) {
    return null;
  }
  return bin;
}

function baseArgs(): string[] {
  const cfg = process.env.AGENT_GUARD_CONFIG || DEFAULT_GUARD_CONFIG;
  return cfg ? ["--config", cfg] : [];
}

function toolResultHint(event: any, ctx: any): string {
  try {
    const guard = resolveGuardBin();
    if (!guard) return "";
    const text = (Array.isArray(event?.content) ? event.content : [])
      .filter((c: any) => c?.type === "text")
      .map((c: any) => String(c.text ?? ""))
      .join("\n");
    if (!/No module named|not found/.test(text)) return "";
    const payload = JSON.stringify({
      hook_event_name: event?.isError ? "PostToolUseFailure" : "PostToolUse",
      tool_name: event?.toolName ?? "",
      tool_input: event?.input ?? {},
      cwd: ctx?.cwd ?? process.cwd(),
      ...(event?.isError ? { error: text } : { tool_response: text }),
    });
    const r = spawnSync(guard, [...baseArgs(), "--hint-only"], {
      input: payload,
      encoding: "utf8",
      timeout: 10000,
    });
    if (r.error || r.status !== 0) return "";
    return (
      JSON.parse((r.stdout || "").trim())?.hookSpecificOutput
        ?.additionalContext || ""
    );
  } catch {
    return "";
  }
}

export default function (pi: any) {
  pi.on("tool_result", async (event: any, ctx: any) => {
    const hint = toolResultHint(event, ctx);
    if (!hint) return;
    return {
      content: [
        ...(Array.isArray(event.content) ? event.content : []),
        { type: "text", text: "\n\n" + hint },
      ],
    };
  });

  pi.on("tool_call", async (event: any, ctx: any) => {
    const guard = resolveGuardBin();
    if (!guard) return;
    const payload = JSON.stringify({
      hook_event_name: "PreToolUse",
      tool_name: event?.toolName ?? "",
      tool_input: event?.input ?? {},
      cwd: ctx?.cwd ?? process.cwd(),
    });
    const r = spawnSync(guard, [...baseArgs(), "--flavour", "exit2ask"], {
      input: payload,
      encoding: "utf8",
      timeout: 20000,
    });
    if (r.status === 2) {
      return {
        block: true,
        reason: (r.stderr || "blocked by agent-guard").trim(),
      };
    }
    if (r.error) return;
    if (r.status === 0) {
      let reason = "";
      try {
        const out = JSON.parse((r.stdout || "").trim());
        if (out && out.decision === "ask") {
          reason = String(out.reason || "agent-guard needs approval");
        }
      } catch {}
      if (reason) {
        let approved = false;
        try {
          approved = ctx?.hasUI
            ? (await ctx.ui.confirm("agent-guard: approval needed", reason)) ===
              true
            : false;
        } catch {}
        if (!approved) {
          return { block: true, reason: reason + " (not approved)" };
        }
      }
    }
  });
}
