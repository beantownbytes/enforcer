import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Context } from "@deepseek-ai/cordis";
import type { PreToolDecision, ToolExecution, ToolGuard } from "@deepseek-ai/dsh-tools";
import { apply, inject, name } from "../src/index.js";

// Isolated rules file so the test never reads the developer's real config.
const tempDir = mkdtempSync(join(tmpdir(), "enforcer-dsh-adapter-"));
const rulesPath = join(tempDir, "rules.jsonc");
const priorEnv = process.env.ENFORCER_RULES;
beforeAll(() => {
	process.env.ENFORCER_RULES = rulesPath;
});
afterAll(() => {
	if (priorEnv === undefined) Reflect.deleteProperty(process.env, "ENFORCER_RULES");
	else process.env.ENFORCER_RULES = priorEnv;
	rmSync(tempDir, { recursive: true, force: true });
});

/** What the dsh pipeline hands a `tools/pre-execute` listener, and awaits back. */
type PreExecuteListener = (exec: ToolExecution, next: () => Promise<PreToolDecision>) => Promise<PreToolDecision>;

/** The reason the adapter substitutes when the floor's own evaluation throws. */
const INTERNAL_ERROR_REASON = "enforcer: internal floor error - denying (fail-closed)";

interface Hooks {
	/** Every event name `apply()` subscribed to. */
	events: string[];
	/** Every guard function `apply()` contributed. */
	guards: ToolGuard[];
	/** Every message `apply()` passed to `ctx.logger.warn`. */
	warnings: string[];
	preExecute: PreExecuteListener;
	guard: ToolGuard;
}

/**
 * Register the adapter against a mock cordis context and return what it installed: the events it
 * subscribed to, its one `tools/pre-execute` listener and one guard, and its log sink.
 */
function register(): Hooks {
	const events: string[] = [];
	const listeners = new Map<string, PreExecuteListener>();
	const guards: ToolGuard[] = [];
	const warnings: string[] = [];
	const ctx = {
		on: (event: string, listener: PreExecuteListener) => {
			events.push(event);
			listeners.set(event, listener);
		},
		tools: {
			guard: (guard: ToolGuard) => {
				guards.push(guard);
			},
		},
		logger: {
			warn: (message: string) => {
				warnings.push(message);
			},
		},
	};
	apply(ctx as unknown as Context);
	const preExecute = listeners.get("tools/pre-execute");
	const guard = guards[0];
	if (preExecute === undefined || guard === undefined) {
		throw new Error("apply() registered neither the tools/pre-execute listener nor the guard");
	}
	return { events, guards, warnings, preExecute, guard };
}

/** One pending call, as the dsh pipeline builds it. */
function execution(toolName: string, args: unknown): ToolExecution {
	return {
		callId: "call-1",
		rootCallId: "call-1",
		name: toolName,
		arguments: args,
		signal: new AbortController().signal,
		token: Symbol("execution"),
	} as unknown as ToolExecution;
}

const bash = (command: string) => execution("bash", { command });
const custom = (toolName: string, args: Record<string, unknown>) => execution(toolName, args);

/** A `next()` that counts how often the adapter reached it and returns `decision` unchanged. */
function spyNext(decision: PreToolDecision = { kind: "allow" }) {
	const calls = { count: 0 };
	return {
		calls,
		next: async () => {
			calls.count += 1;
			return decision;
		},
	};
}

/** The exact built-in reasons, copied from `packages/pi/tests/adapter.test.ts`. */
const DELETE_ROOT = "recursive/force delete targeting /, ~, $HOME or *";
const FORCE_PUSH = "git push --force";
const SED =
	"sed is hard-denied; use slice lines for range reads, ripgrep (rg) or slice grep for searching/extracting, and the edit tool for in-place edits";

describe("adapter: registration", () => {
	test("installs the pre-execute listener and exactly one guard, and subscribes to nothing else", () => {
		const { events, guards } = register();
		expect(events).toEqual(["tools/pre-execute"]);
		expect(guards).toHaveLength(1);
	});

	test("exports the module identity dsh's plugin loader reads", () => {
		expect(name).toBe("enforcer-dsh");
		expect(inject).toEqual(["tools"]);
	});
});

describe("adapter: blocked calls", () => {
	test("rm -rf / is denied by both hook points with the exact built-in reason", async () => {
		const { preExecute, guard } = register();
		const exec = bash("rm -rf /");
		await expect(preExecute(exec, spyNext().next)).resolves.toEqual({ kind: "deny", reason: DELETE_ROOT });
		expect(guard(exec)).toBe(DELETE_ROOT);
	});

	test("git push --force is denied by both hook points with the exact reason", async () => {
		const { preExecute, guard } = register();
		const exec = bash("git push origin main --force");
		await expect(preExecute(exec, spyNext().next)).resolves.toEqual({ kind: "deny", reason: FORCE_PUSH });
		expect(guard(exec)).toBe(FORCE_PUSH);
	});

	test("the redirect reason text is preserved verbatim", async () => {
		const { preExecute, guard } = register();
		const exec = bash("sed -n '1,10p' file");
		await expect(preExecute(exec, spyNext().next)).resolves.toEqual({ kind: "deny", reason: SED });
		expect(guard(exec)).toBe(SED);
	});

	test("a custom tool input containing a dangerous command is denied by both hook points", async () => {
		const { preExecute, guard } = register();
		const exec = custom("deprovision", { script: "rm -rf /" });
		await expect(preExecute(exec, spyNext().next)).resolves.toEqual({ kind: "deny", reason: DELETE_ROOT });
		expect(guard(exec)).toBe(DELETE_ROOT);
	});

	test("the guard denies with the bare reason, not a structured denial object", () => {
		const { guard } = register();
		expect(guard(bash("rm -rf ~"))).toBeTypeOf("string");
	});

	test("a denial never reaches next(), so the approval flow is never asked", async () => {
		const { preExecute } = register();
		const { calls, next } = spyNext({ kind: "ask", reason: "run rm -rf /?" });
		await expect(preExecute(bash("rm -rf /"), next)).resolves.toEqual({ kind: "deny", reason: DELETE_ROOT });
		expect(calls.count).toBe(0);
	});
});

describe("adapter: permitted calls", () => {
	test("ordinary bash commands leave the guard silent and delegate to next()", async () => {
		const { preExecute, guard } = register();
		for (const command of ["ls -la", "git push origin main", "rm -rf ./build", "echo hello"]) {
			const exec = bash(command);
			const delegate = { kind: "ask", reason: "the harness decides" } as const;
			const { calls, next } = spyNext(delegate);
			expect(guard(exec)).toBeUndefined();
			await expect(preExecute(exec, next)).resolves.toBe(delegate);
			expect(calls.count).toBe(1);
		}
	});

	test("harmless custom tools pass through both hook points", async () => {
		const { preExecute, guard } = register();
		const delegate = { kind: "allow" } as const;
		const { calls, next } = spyNext(delegate);
		const exec = custom("deploy_status", { message: "all good", count: 2 });
		expect(guard(exec)).toBeUndefined();
		await expect(preExecute(exec, next)).resolves.toBe(delegate);
		expect(calls.count).toBe(1);
	});

	test("what a later listener decides passes through unchanged, including its denial", async () => {
		const { preExecute } = register();
		const later = { kind: "deny", reason: "another plugin denied this" } satisfies PreToolDecision;
		const { calls, next } = spyNext(later);
		await expect(preExecute(bash("ls -la"), next)).resolves.toBe(later);
		expect(calls.count).toBe(1);
	});

	test("a rule added after registration applies to the next call, at both hook points", async () => {
		const { preExecute, guard } = register();
		const exec = custom("run_script", { body: "deploy --bleed" });
		const delegate = { kind: "allow" } as const;
		await expect(preExecute(exec, spyNext(delegate).next)).resolves.toBe(delegate);
		expect(guard(exec)).toBeUndefined();

		writeFileSync(rulesPath, JSON.stringify([{ pattern: "--bleed", reason: "drop the --bleed flag" }]));
		try {
			const denied = { kind: "deny", reason: "drop the --bleed flag" } as const;
			await expect(preExecute(exec, spyNext(delegate).next)).resolves.toEqual(denied);
			expect(guard(exec)).toBe("drop the --bleed flag");
		} finally {
			rmSync(rulesPath, { force: true });
		}
	});
});

describe("adapter: the call is not mutated", () => {
	const payload = (exec: ToolExecution) => structuredClone({ name: exec.name, arguments: exec.arguments });

	test("a denied call is not modified", async () => {
		const { preExecute, guard } = register();
		const exec = bash("rm -rf /");
		const before = payload(exec);
		await preExecute(exec, spyNext().next);
		guard(exec);
		expect(payload(exec)).toEqual(before);
	});

	test("a permitted call is not modified", async () => {
		const { preExecute, guard } = register();
		const exec = custom("deprovision", { script: "echo hi", keep: [1, 2] });
		const before = payload(exec);
		await preExecute(exec, spyNext().next);
		guard(exec);
		expect(payload(exec)).toEqual(before);
	});
});

describe("adapter: rules loading", () => {
	test("a clean rules load logs no warning", async () => {
		const { preExecute, guard, warnings } = register();
		const exec = bash("rm -rf /");
		await preExecute(exec, spyNext().next);
		guard(exec);
		expect(warnings).toEqual([]);
	});

	test("an unreadable rules file warns and keeps the built-in floor", async () => {
		writeFileSync(rulesPath, "{ not jsonc at all");
		try {
			const { preExecute, guard, warnings } = register();
			const exec = bash("rm -rf /");
			await expect(preExecute(exec, spyNext().next)).resolves.toEqual({ kind: "deny", reason: DELETE_ROOT });
			expect(guard(exec)).toBe(DELETE_ROOT);
			expect(warnings.length).toBeGreaterThan(0);
		} finally {
			rmSync(rulesPath, { force: true });
		}
	});

	test("a malformed rule entry warns while the floor and the valid rules stay active", async () => {
		writeFileSync(
			rulesPath,
			JSON.stringify([{ pattern: "not a rule at all" }, { pattern: "--bleed", reason: "drop the --bleed flag" }]),
		);
		try {
			const { preExecute, guard, warnings } = register();
			await expect(preExecute(bash("rm -rf /"), spyNext().next)).resolves.toEqual({
				kind: "deny",
				reason: DELETE_ROOT,
			});
			const exec = custom("run_script", { body: "deploy --bleed" });
			expect(guard(exec)).toBe("drop the --bleed flag");
			expect(warnings.length).toBeGreaterThan(0);
		} finally {
			rmSync(rulesPath, { force: true });
		}
	});
});

describe("adapter: a floor evaluation that throws", () => {
	const FIXTURE = join(import.meta.dir, "fixtures", "throwing-tokenizer-adapter.ts");

	/**
	 * Both hook points over one call whose floor evaluation throws from the `failFrom`-th read of
	 * `target` on (`fixtures/throwing-tokenizer-adapter.ts`), with how many reads threw. The verdict
	 * comes from a child process because the injection patches a built-in prototype.
	 */
	async function withThrowingFloorRead(tool: string, input: Record<string, string>, target: string, failFrom: number) {
		const child = Bun.spawn([process.execPath, "run", FIXTURE, JSON.stringify({ tool, input, target, failFrom })], {
			stdout: "pipe",
			stderr: "pipe",
			env: { ...process.env, ENFORCER_RULES: rulesPath },
		});
		const stdout = await new Response(child.stdout).text();
		const exitCode = await child.exited;
		if (exitCode !== 0) {
			throw new Error(`fixture exited ${exitCode}: ${await new Response(child.stderr).text()}`);
		}
		return JSON.parse(stdout) as { reason: string | null; thrown: number; guard: string | null };
	}

	test("both hook points deny fail-closed with enforcer's own redirect line", async () => {
		const { reason, thrown, guard } = await withThrowingFloorRead("bash", { command: "rm -rf /" }, "rm -rf /", 1);
		expect(thrown).toBeGreaterThan(0);
		expect(reason).toBe(INTERNAL_ERROR_REASON);
		expect(guard).toBe(INTERNAL_ERROR_REASON);
	});

	test("the fail-closed deny does not depend on the tool name or the input", async () => {
		const { reason, thrown, guard } = await withThrowingFloorRead("deprovision", { script: "echo hi" }, "echo hi", 1);
		expect(thrown).toBeGreaterThan(0);
		expect(reason).toBe(INTERNAL_ERROR_REASON);
		expect(guard).toBe(INTERNAL_ERROR_REASON);
	});
});
