import type { Context } from "@deepseek-ai/cordis";
import type { PreToolDecision, ToolExecution } from "@deepseek-ai/dsh-tools";
import { loadRules, matchesHardDeny } from "@enforcer/core";

export const name = "enforcer-dsh";
export const inject = ["tools"];

/**
 * The reason the model sees when the floor's own evaluation fails. It replaces a
 * raw exception string so a failure still reads as enforcer's denial, not as a
 * harness crash.
 */
const INTERNAL_ERROR_REASON = "enforcer: internal floor error - denying (fail-closed)";

/**
 * Load the ambient rules and match one pending call against them. Shared by both
 * hook points so the pre-execute denial and the guard denial are the same
 * decision with the same reason text.
 *
 * Rules are re-read per call, so an edit to the rules file takes effect on the
 * next call without reloading the plugin. Load warnings go to `ctx.logger.warn`;
 * they never prompt and never change the decision.
 *
 * @throws only if `matchesHardDeny` breaks its never-throws promise; each caller
 * catches that and denies fail-closed.
 */
function denyReason(ctx: Context, exec: Readonly<ToolExecution>): string | undefined {
	const { rules, warnings } = loadRules();
	for (const warning of warnings) ctx.logger.warn(warning);
	// No HardDenyContext is passed on purpose: matchesHardDeny's default context is
	// fail-closed (no tracked-file exemption), and an input-supplied flag would be
	// untrusted.
	const input = (exec.arguments ?? {}) as Record<string, unknown>;
	return matchesHardDeny(exec.name, input, rules)?.reason;
}

/**
 * enforcer-dsh: apply enforcer's deterministic hard-deny floor to every dsh tool
 * call. A matching call is denied with the rule's own redirect line before the
 * approval flow runs; every other call passes through untouched. No LLM judge, no
 * approval prompts of its own, no sandbox.
 *
 * Both hooks are registered as the first statements here, before any file IO, so
 * no later failure in this function can leave the session without the floor. The
 * `tools/pre-execute` listener denies first; the monotonic `ctx.tools.guard()`
 * backstop is re-evaluated after approval resolves, so no other plugin's listener
 * ordering can turn a floor denial back into permission.
 */
export function apply(ctx: Context): void {
	ctx.on("tools/pre-execute", async (exec, next): Promise<PreToolDecision> => {
		let reason: string | undefined;
		try {
			reason = denyReason(ctx, exec);
		} catch {
			return { kind: "deny", reason: INTERNAL_ERROR_REASON };
		}
		if (reason !== undefined) return { kind: "deny", reason };
		return await next();
	});

	ctx.tools.guard((exec) => {
		try {
			return denyReason(ctx, exec);
		} catch {
			return INTERNAL_ERROR_REASON;
		}
	});
}
