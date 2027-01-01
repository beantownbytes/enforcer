import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import type { OpenCodeContext, OpenCodeEvent } from "../index.js";

const tempDir = mkdtempSync(join(tmpdir(), "enforcer-opencode-bundle-"));
const packageDir = join(import.meta.dir, "..");

afterAll(() => rmSync(tempDir, { recursive: true, force: true }));

test("the bundled plugin loads outside the checkout and enforces a call", async () => {
	const outputDir = join(tempDir, "plugin");
	const build = await Bun.build({
		entrypoints: [join(packageDir, "index.ts")],
		outdir: outputDir,
		target: "bun",
		packages: "bundle",
	});
	expect(build.success).toBe(true);
	expect(build.outputs).toHaveLength(1);
	const output = build.outputs[0]!;
	const source = await output.text();
	expect(source).not.toMatch(/from\s+["']@enforcer\/core["']/);
	expect(source).not.toMatch(/import\(["']@enforcer\/core["']\)/);

	const previousRules = process.env.ENFORCER_RULES;
	process.env.ENFORCER_RULES = join(tempDir, "missing-rules.jsonc");
	try {
		const { default: plugin } = await import(pathToFileURL(output.path).href);
		let handler: ((event: OpenCodeEvent) => void | Promise<void>) | undefined;
		const ctx: OpenCodeContext = {
			mcp: { list: async () => ({ data: [] }) },
			tool: {
				hook: async (_name, callback) => {
					handler = callback;
					return {};
				},
			},
		};
		await plugin.setup(ctx);
		expect(handler).toBeDefined();
		await handler!({ tool: "shell", input: { command: "ls -la" } });
		let denial: unknown;
		try {
			await handler!({ tool: "shell", input: { command: "rm -rf /" } });
		} catch (error) {
			denial = error;
		}
		expect(denial).toBeInstanceOf(Error);
		expect((denial as Error).message).toBe("recursive/force delete targeting /, ~, $HOME or *");
	} finally {
		if (previousRules === undefined) Reflect.deleteProperty(process.env, "ENFORCER_RULES");
		else process.env.ENFORCER_RULES = previousRules;
	}
});
