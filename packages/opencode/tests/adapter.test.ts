import { afterAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadRules, type matchesHardDeny } from "@enforcer/core";
import type { AdapterDependencies, OpenCodeContext, OpenCodeEvent } from "../index.js";
import { createPlugin } from "../index.js";

const tempDir = mkdtempSync(join(tmpdir(), "enforcer-opencode-adapter-"));
const noRules = join(tempDir, "missing.jsonc");
let fileCounter = 0;

afterAll(() => rmSync(tempDir, { recursive: true, force: true }));

function rulesFile(contents: string): string {
	const path = join(tempDir, `${fileCounter++}.jsonc`);
	writeFileSync(path, contents);
	return path;
}

type Handler = (event: OpenCodeEvent) => void | Promise<void>;

function makeHarness(options: { servers?: { name: string }[]; hookFailures?: number; listError?: Error } = {}) {
	let handler: Handler | undefined;
	let registrations = 0;
	let hookFailures = options.hookFailures ?? 0;
	const ctx: OpenCodeContext = {
		mcp: {
			list: async () => {
				if (options.listError) throw options.listError;
				return { data: options.servers ?? [{ name: "plane" }] };
			},
		},
		tool: {
			hook: async (_name, callback) => {
				registrations++;
				handler = callback;
				if (hookFailures > 0) {
					hookFailures--;
					throw new Error("registration failed");
				}
				return { dispose: async () => {} };
			},
		},
	};
	let dispatched = 0;
	return {
		ctx,
		registrations: () => registrations,
		dispatched: () => dispatched,
		call: async (event: OpenCodeEvent) => {
			if (!handler) throw new Error("no hook registered");
			await handler(event);
			dispatched++;
		},
	};
}

function makePlugin(rulesPath = noRules, overrides: AdapterDependencies = {}) {
	const warnings: string[] = [];
	const plugin = createPlugin({
		loadRules: () => loadRules(rulesPath),
		warn: (warning) => warnings.push(warning),
		...overrides,
	});
	return { plugin, warnings };
}

async function rejection(promise: Promise<unknown>): Promise<Error> {
	let caught: unknown;
	try {
		await promise;
	} catch (error) {
		caught = error;
	}
	expect(caught).toBeInstanceOf(Error);
	return caught as Error;
}

const shell = (command: string, codemode = false): OpenCodeEvent => ({
	tool: "shell",
	input: { command },
	codemode,
});
const patch = (patchText: string): OpenCodeEvent => ({ tool: "patch", input: { patchText } });

describe("initialization and loading", () => {
	test("registers one awaited hook and reuses a successful setup", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		await plugin.setup(harness.ctx);
		expect(harness.registrations()).toBe(1);
	});

	test("setup awaits hook registration and uses execute.before", async () => {
		let resolveHook!: () => void;
		let markHookStarted!: () => void;
		const hookStarted = new Promise<void>((resolve) => {
			markHookStarted = resolve;
		});
		const hookGate = new Promise<void>((resolve) => {
			resolveHook = resolve;
		});
		let registeredName: string | undefined;
		const ctx: OpenCodeContext = {
			mcp: { list: async () => ({ data: [] }) },
			tool: {
				hook: async (name, _callback) => {
					registeredName = name;
					markHookStarted();
					await hookGate;
					return { dispose: async () => {} };
				},
			},
		};
		const { plugin } = makePlugin();
		let settled = false;
		const setup = plugin.setup(ctx).then(() => {
			settled = true;
		});
		await hookStarted;
		await Promise.resolve();
		expect(registeredName).toBe("execute.before");
		expect(settled).toBe(false);
		resolveHook();
		await setup;
		expect(settled).toBe(true);
	});

	test("an MCP metadata failure is an initialization failure", async () => {
		const harness = makeHarness({ listError: new Error("metadata unavailable") });
		const { plugin } = makePlugin();
		const error = await rejection(plugin.setup(harness.ctx));
		expect(error.message).toContain("OpenCode initialization failed");
		expect(error.message).toContain("metadata unavailable");
		expect(harness.registrations()).toBe(0);
	});

	test("a failed registration can be retried without another duplicate after success", async () => {
		const harness = makeHarness({ hookFailures: 1 });
		const { plugin } = makePlugin();
		const error = await rejection(plugin.setup(harness.ctx));
		expect(error.message).toContain("OpenCode initialization failed");
		expect(error.message).toContain("registration failed");
		await plugin.setup(harness.ctx);
		await plugin.setup(harness.ctx);
		expect(harness.registrations()).toBe(2);
	});

	test("loader warnings are visible and the built-in floor remains active", async () => {
		const harness = makeHarness();
		const { plugin, warnings } = makePlugin(rulesFile("not json"));
		await plugin.setup(harness.ctx);
		expect(warnings).toHaveLength(1);
		await harness.call(shell("ls -la"));
		const error = await rejection(harness.call(shell("rm -rf /")));
		expect(error.message).toBe("recursive/force delete targeting /, ~, $HOME or *");
		expect(harness.dispatched()).toBe(1);
	});

	test("each invocation reloads rules", async () => {
		let path = rulesFile('[{"pattern":"first-tool","reason":"first"}]');
		const harness = makeHarness();
		const { plugin } = makePlugin(path, { loadRules: () => loadRules(path) });
		await plugin.setup(harness.ctx);
		expect((await rejection(harness.call(shell("first-tool")))).message).toBe("first");
		path = rulesFile('[{"pattern":"second-tool","reason":"second"}]');
		expect((await rejection(harness.call(shell("second-tool")))).message).toBe("second");
		await harness.call(shell("first-tool"));
	});

	test("an invocation loader exception fails closed", async () => {
		let calls = 0;
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			loadRules: () => {
				calls++;
				if (calls > 1) throw new Error("loader exploded");
				return loadRules(noRules);
			},
		});
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call(shell("ls -la")));
		expect(error.message).toContain("enforcement failure while loading rules");
		expect(harness.dispatched()).toBe(0);
	});

	test("a setup loader failure rejects and retries without a registration", async () => {
		const harness = makeHarness();
		let calls = 0;
		const { plugin } = makePlugin(noRules, {
			loadRules: () => {
				calls++;
				if (calls === 1) throw new Error("initial load failed");
				return loadRules(noRules);
			},
		});
		await rejection(plugin.setup(harness.ctx));
		expect(harness.registrations()).toBe(0);
		await plugin.setup(harness.ctx);
		expect(harness.registrations()).toBe(1);
	});
});

describe("call normalization and dispatch", () => {
	test("shell denial happens before dispatch and allowance dispatches once", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call(shell("git push origin main --force")));
		expect(error.message).toBe("git push --force");
		await harness.call(shell("ls -la"));
		expect(harness.dispatched()).toBe(1);
	});

	test("patch targets include every add, update, delete, and move destination", async () => {
		const seen: [string, Record<string, unknown>][] = [];
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: ((tool: string, input: Record<string, unknown>) => {
				seen.push([tool, input]);
				return null;
			}) as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		await harness.call(
			patch(`*** Begin Patch
*** Add File: added.txt
+content
*** Update File: updated.txt
*** Move to: moved.txt
@@
-old
+new
*** Delete File: deleted.txt
*** Update File: renamed.txt
*** Move to: renamed-new.txt
@@
-old
+new
*** End Patch`),
		);
		expect(seen.map(([tool, input]) => [tool, input.path])).toEqual([
			["write", "added.txt"],
			["write", "updated.txt"],
			["write", "moved.txt"],
			["write", "deleted.txt"],
			["write", "renamed.txt"],
			["write", "renamed-new.txt"],
		]);
	});

	test("host-valid empty adds, blank context, heredoc, and environment headers are accepted", async () => {
		const seen: [string, Record<string, unknown>][] = [];
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: ((tool: string, input: Record<string, unknown>) => {
				seen.push([tool, input]);
				return null;
			}) as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		await harness.call(
			patch(`cat <<'PATCH'
*** Begin Patch
*** Environment ID: integration
*** Add File: empty.txt
*** Update File: blank.txt
@@

*** End Patch
PATCH`),
		);
		expect(seen.map(([tool, input]) => [tool, input.path])).toEqual([
			["write", "empty.txt"],
			["write", "blank.txt"],
		]);
	});

	test("EOF and move combinations match host parser destinations", async () => {
		const seen: [string, Record<string, unknown>][] = [];
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: ((tool: string, input: Record<string, unknown>) => {
				seen.push([tool, input]);
				return null;
			}) as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		const cases = [
			{
				text: `*** Begin Patch
*** Update File: explicit.txt
*** End of File
@@
-old
+new
*** End Patch`,
				paths: ["explicit.txt"],
			},
			{
				text: `*** Begin Patch
*** Update File: implicit.txt
*** End of File
-old
+new
*** End Patch`,
				paths: ["implicit.txt"],
			},
			{
				text: `*** Begin Patch
*** Update File: before-move.txt
*** End of File
*** Move to: after-move.txt
@@
-old
+new
*** End Patch`,
				paths: ["before-move.txt", "after-move.txt"],
			},
			{
				text: `*** Begin Patch
*** Update File: after.txt
@@
-old
+new
*** End of File
*** End Patch`,
				paths: ["after.txt"],
			},
		];
		for (const { text, paths } of cases) {
			const start = seen.length;
			await harness.call(patch(text));
			expect(seen.slice(start).map(([, input]) => input.path)).toEqual(paths);
		}
		expect(harness.dispatched()).toBe(cases.length);
	});

	test("a denied destination in a mixed patch blocks the whole call", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		const error = await rejection(
			harness.call(
				patch(`*** Begin Patch
*** Add File: safe.txt
+safe
*** Update File: .env
@@
-old
+new
*** End Patch`),
			),
		);
		expect(error.message).toBe("write/move to a secrets file");
		expect(harness.dispatched()).toBe(0);
		const moveError = await rejection(
			harness.call(
				patch(`*** Begin Patch
*** Update File: safe.txt
*** End of File
*** Move to: .env
@@
-old
+new
*** End Patch`),
			),
		);
		expect(moveError.message).toBe("write/move to a secrets file");
		expect(harness.dispatched()).toBe(0);
	});

	test("malformed and unrecognized patch shapes fail closed", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		for (const text of [
			"",
			"*** Begin Patch\n*** End Patch",
			"*** Begin Patch\n*** Add File: x.txt\nnot-a-plus-line\n*** End Patch",
			"*** Begin Patch\n*** Unknown File: x.txt\n*** End Patch",
			"*** Begin Patch\n*** Delete File: x.txt",
			"*** Begin Patch\n*** Update File: x.txt\n@@\n*** End Patch",
			"*** Begin Patch\n*** Update File: x.txt\n*** Move to: y.txt\n*** End Patch",
			"*** Begin Patch\n*** Update File: x.txt\n*** End Patch",
			"*** Begin Patch\n*** Update File: x.txt\n*** End of File\n*** End Patch",
			"*** Begin Patch\n*** Update File: x.txt\n*** End of File\n@@\n*** End Patch",
			"*** Begin Patch\n*** Update File: x.txt\n@@\n*** End of File\n@@\n*** End Patch",
			"*** Begin Patch\n*** Update File: x.txt\n*** End of File\n*** Move to: y.txt\n*** End Patch",
			"*** Begin Patch\n*** Update File: x.txt\n*** Move to: y.txt\n*** End of File\n*** End Patch",
			"*** Begin Patch\n*** Update File: x.txt\n@@\n-old\n+new\n*** End of File\n*** Move to: y.txt\n*** End Patch",
		]) {
			const error = await rejection(harness.call(patch(text)));
			expect(error.message).toContain("enforcement failure while normalizing the call");
		}
		expect(harness.dispatched()).toBe(0);
	});

	test("file path aliases are normalized and conflicts are rejected", async () => {
		const seen: [string, Record<string, unknown>][] = [];
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: ((tool: string, input: Record<string, unknown>) => {
				seen.push([tool, input]);
				return null;
			}) as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		await harness.call({ tool: "write", input: { filePath: "/tmp/example.txt", content: "ok" } });
		expect(seen[0]?.[0]).toBe("write");
		expect(seen[0]?.[1].path).toBe("/tmp/example.txt");
		const error = await rejection(
			harness.call({ tool: "edit", input: { path: "/tmp/a", filePath: "/tmp/b", oldString: "a", newString: "b" } }),
		);
		expect(error.message).toContain("conflicting path and filePath");
	});

	test("subagent and task inputs remain generic and dangerous prose is scanned", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		for (const tool of ["subagent", "task"]) {
			const error = await rejection(harness.call({ tool, input: { prompt: "rm -rf /", description: "safe" } }));
			expect(error.message).toBe("recursive/force delete targeting /, ~, $HOME or *");
		}
		expect(harness.dispatched()).toBe(0);
	});

	test("unverified generic names cannot inherit core exemptions", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		for (const event of [
			{ tool: "Agent", input: { prompt: "rm -rf /" } },
			{ tool: "grill_update_checkpoint", input: { markdown: "rm -rf /" } },
		]) {
			const error = await rejection(harness.call(event));
			expect(error.message).toBe("recursive/force delete targeting /, ~, $HOME or *");
		}
		expect(harness.dispatched()).toBe(0);
	});

	test("MCP metadata produces canonical names and preserves inert prose fields", async () => {
		const seen: [string, Record<string, unknown>][] = [];
		const recording = makeHarness();
		const recorder = makePlugin(noRules, {
			matchesHardDeny: ((tool: string, input: Record<string, unknown>) => {
				seen.push([tool, input]);
				return null;
			}) as typeof matchesHardDeny,
		});
		await recorder.plugin.setup(recording.ctx);
		await recording.call({
			tool: "plane_work_item_create",
			info: { name: "work_item_create", options: { namespace: "plane" } },
			input: { title: "safe" },
		});
		expect(seen[0]?.[0]).toBe("mcp__plane__work_item_create");

		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		await harness.call({
			tool: "plane_work_item_create",
			info: { name: "work_item_create", options: { namespace: "plane" } },
			input: { title: "safe", description: "rm -rf /" },
		});
		const error = await rejection(
			harness.call({
				tool: "plane_work_item_create",
				info: { name: "work_item_create", options: { namespace: "plane" } },
				input: { title: "rm -rf /", description: "safe" },
			}),
		);
		expect(error.message).toBe("recursive/force delete targeting /, ~, $HOME or *");
	});

	test("unverified MCP identities fail closed and bare ambiguous names stay generic", async () => {
		for (const servers of [
			[{ name: "plane" }, { name: "plane_work" }],
			[{ name: "plane_work" }, { name: "plane" }],
		]) {
			const harness = makeHarness({ servers });
			const { plugin } = makePlugin();
			await plugin.setup(harness.ctx);
			const error = await rejection(
				harness.call({ tool: "plane_work_item_create", input: { description: "rm -rf /" } }),
			);
			expect(error.message).toBe("recursive/force delete targeting /, ~, $HOME or *");
			expect(harness.dispatched()).toBe(0);
		}
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		const error = await rejection(
			harness.call({ tool: "mcp__plane__work_item_create", input: { description: "rm -rf /" } }),
		);
		expect(error.message).toContain("unverified MCP identity");
		expect(harness.dispatched()).toBe(0);
	});

	test("a bare non-MCP prefix collision stays generic", async () => {
		const seen: [string, Record<string, unknown>][] = [];
		const recordingHarness = makeHarness({ servers: [{ name: "plane" }] });
		const { plugin: recordingPlugin } = makePlugin(noRules, {
			matchesHardDeny: ((tool: string, input: Record<string, unknown>) => {
				seen.push([tool, input]);
				return null;
			}) as typeof matchesHardDeny,
		});
		await recordingPlugin.setup(recordingHarness.ctx);
		await recordingHarness.call({ tool: "plane_work", input: { description: "safe" } });
		expect(seen).toEqual([["opencode:plane_work", { description: "safe" }]]);

		const harness = makeHarness({ servers: [{ name: "plane" }] });
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call({ tool: "plane_work", input: { description: "rm -rf /" } }));
		expect(error.message).toBe("recursive/force delete targeting /, ~, $HOME or *");
		expect(harness.dispatched()).toBe(0);
	});

	test("verified outer execute is transport while nested calls retain their identity", async () => {
		const seen: [string, Record<string, unknown>][] = [];
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: ((tool: string, input: Record<string, unknown>) => {
				seen.push([tool, input]);
				return null;
			}) as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		await harness.call({ tool: "execute", input: { code: "rm -rf /" }, codemode: false });
		await harness.call(shell("ls -la", true));
		expect(seen.map(([tool]) => tool)).toEqual(["bash"]);
	});

	test("real-core outer execute allows inert deny text but rejects a malformed wrapper", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		await harness.call({ tool: "execute", input: { code: "return 'rm -rf /'" }, codemode: false });
		const error = await rejection(harness.call({ tool: "execute", input: {}, codemode: false }));
		expect(error.message).toContain("needs a string code field");
		expect(harness.dispatched()).toBe(1);
	});

	test("a nested denied call does not dispatch", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call(shell("rm -rf /", true)));
		expect(error.message).toBe("recursive/force delete targeting /, ~, $HOME or *");
		expect(harness.dispatched()).toBe(0);
	});

	test("unknown primitive input is still presented to the core", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call({ tool: "custom", input: "rm -rf /" }));
		expect(error.message).toBe("recursive/force delete targeting /, ~, $HOME or *");
	});

	test("nullish primitive inputs reach the core as serialized values", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin(
			rulesFile('[{"pattern":"null","reason":"null matched"},{"pattern":"undefined","reason":"undefined matched"}]'),
		);
		await plugin.setup(harness.ctx);
		expect((await rejection(harness.call({ tool: "custom", input: null }))).message).toBe("null matched");
		expect((await rejection(harness.call({ tool: "custom", input: undefined }))).message).toBe("undefined matched");
		expect(harness.dispatched()).toBe(0);
	});

	test("symbol and function inputs are serialized instead of erased", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin(
			rulesFile(
				'[{"pattern":"Symbol","reason":"symbol matched"},{"pattern":"function","reason":"function matched"}]',
			),
		);
		await plugin.setup(harness.ctx);
		expect((await rejection(harness.call({ tool: "custom", input: Symbol("x") }))).message).toBe("symbol matched");
		expect((await rejection(harness.call({ tool: "custom", input: function named() {} }))).message).toBe(
			"function matched",
		);
		expect(harness.dispatched()).toBe(0);
	});

	test("inputs are not mutated on allowed or denied calls", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		const event = shell("rm -rf /");
		const snapshot = JSON.parse(JSON.stringify(event));
		await rejection(harness.call(event));
		expect(event).toEqual(snapshot);
	});
});

describe("fail-closed matcher behavior", () => {
	test("a matcher exception is an enforcement failure", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: (() => {
				throw new Error("matcher exploded");
			}) as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call(shell("ls -la")));
		expect(error.message).toContain("enforcement failure while matching the call");
		expect(harness.dispatched()).toBe(0);
	});

	test("an empty match reason still denies", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: (() => ({ reason: "" })) as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call(shell("ls -la")));
		expect(error.message).toBe("");
		expect(harness.dispatched()).toBe(0);
	});

	test("an invalid matcher result is an enforcement failure", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: (() => undefined) as unknown as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call(shell("ls -la")));
		expect(error.message).toContain("invalid matcher result");
	});

	test("later patch targets are evaluated in order and a later match denies", async () => {
		const seen: string[] = [];
		const harness = makeHarness();
		const { plugin } = makePlugin(noRules, {
			matchesHardDeny: ((_tool: string, input: Record<string, unknown>) => {
				seen.push(String(input.path));
				return input.path === "denied.txt" ? { reason: "second target denied" } : null;
			}) as typeof matchesHardDeny,
		});
		await plugin.setup(harness.ctx);
		const error = await rejection(
			harness.call(
				patch(`*** Begin Patch
*** Delete File: allowed.txt
*** Delete File: denied.txt
*** End Patch`),
			),
		);
		expect(error.message).toBe("second target denied");
		expect(seen).toEqual(["allowed.txt", "denied.txt"]);
		expect(harness.dispatched()).toBe(0);
	});

	test("malformed recognized input fails before matching", async () => {
		const harness = makeHarness();
		const { plugin } = makePlugin();
		await plugin.setup(harness.ctx);
		const error = await rejection(harness.call({ tool: "shell", input: {} }));
		expect(error.message).toContain("needs a string command");
		expect(harness.dispatched()).toBe(0);
	});
});
