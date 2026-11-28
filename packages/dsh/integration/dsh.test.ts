import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { plan, textOf } from "./fixtures/script.js";

const ROOT = resolve(import.meta.dir, "../../..");
const MODULES = join(ROOT, ".cache/dsh/node_modules");
const BIN = join(MODULES, "@deepseek-ai/dsh/lib/bin.js");
const PLUGIN = join(ROOT, "packages/dsh/dist/index.js");
const LLM = join(import.meta.dir, "fixtures/scripted-llm.js");

/** The built-in reason for a recursive force delete of the filesystem root, as `packages/pi/tests/adapter.test.ts` states it. */
const DELETE_ROOT = "recursive/force delete targeting /, ~, $HOME or *";
/** Printed by the benign call, to tell a run that allowed a command from one that never ran it. */
const MARKER = "enforcer-dsh-integration-ok";
/** The command of the call the floor must deny, built here so the reason stays the only copy of its text. */
const DENIED_COMMAND = ["rm", "-rf", "/"].join(" ");

/** The model row pointing the agent at the scripted adapter. */
const MODEL = { id: "agent-default-model", config: { provider: "scripted", model: "scripted" } };

interface ModelRequest {
	sessionId: string;
	purpose?: string;
	messages: unknown[];
}

interface Run {
	code: number;
	output: string;
	/** Every model request of the run, in order. */
	requests: ModelRequest[];
	/** Every persisted session log of the run, concatenated. */
	log: string;
}

function logsUnder(dir: string): string {
	if (!existsSync(dir)) return "";
	return readdirSync(dir, { recursive: true, withFileTypes: true })
		.filter((entry) => entry.isFile())
		.map((entry) => readFileSync(join(entry.parentPath, entry.name), "utf8"))
		.join("\n");
}

/**
 * Boot the pinned dsh from `.cache/dsh` headless in a throwaway workspace and
 * `DSH_HOME`, with the built plugin and the scripted model named by absolute-path
 * patch rows, and answer `task` under `--approval-policy never`.
 */
async function dsh(task: string): Promise<Run> {
	const home = mkdtempSync(join(tmpdir(), "enforcer-dsh-home-"));
	const repo = mkdtempSync(join(tmpdir(), "enforcer-dsh-repo-"));
	const overlay = join(home, "overlay.yml");
	const requestLog = join(home, "requests.jsonl");
	const persistence = {
		id: "session-persistence-jsonl",
		config: { root: join(home, "sessions"), compression: "none" },
	};
	const rows = [
		MODEL,
		{
			insert: [
				{ id: "scripted-llm", name: LLM },
				{ id: "enforcer-dsh", name: PLUGIN },
			],
		},
		persistence,
	];
	writeFileSync(overlay, JSON.stringify(rows));
	writeFileSync(requestLog, "");
	const child = Bun.spawn(
		["node", BIN, "--profile", "headless", "--patch", overlay, "--approval-policy", "never", task],
		{
			cwd: repo,
			env: {
				PATH: process.env.PATH,
				HOME: home,
				DSH_HOME: home,
				DSH_MODULES: MODULES,
				SCRIPT_LOG: requestLog,
				XDG_STATE_HOME: join(home, "state"),
			},
			stdout: "pipe",
			stderr: "pipe",
		},
	);
	const timer = setTimeout(() => child.kill(9), 120_000);
	const [stdout, stderr, code] = await Promise.all([
		new Response(child.stdout).text(),
		new Response(child.stderr).text(),
		child.exited,
	]);
	clearTimeout(timer);
	const requests = readFileSync(requestLog, "utf8")
		.split("\n")
		.filter(Boolean)
		.map((line) => JSON.parse(line) as ModelRequest);
	return { code, output: `${stdout}\n${stderr}`, requests, log: logsUnder(join(home, "sessions")) };
}

/** The conversation requests of a run, without the title and compaction calls. */
const turnsOf = (run: Run) => run.requests.filter((request) => !request.purpose);

/** The tool results a model request carries, in the order the calls were made. */
const toolResults = (request: ModelRequest | undefined) =>
	(request?.messages ?? []).filter((m) => (m as { role: string }).role === "tool").map(textOf);

describe("enforcer-dsh in a booted dsh session", () => {
	test("denies a floor-matching bash call with its reason and no approval, and runs a benign one", async () => {
		const run = await dsh(
			plan([
				{ tool: "bash", args: { description: "Delete the filesystem root", command: DENIED_COMMAND } },
				{ tool: "bash", args: { description: "Print a marker", command: `echo ${MARKER}` } },
			]),
		);
		expect(run.code, run.output).toBe(0);

		expect(run.log).toContain('"type":"tool/result"');
		const results = toolResults(turnsOf(run).at(-1));
		const denied = results.find((text) => text.includes(DELETE_ROOT));
		const allowed = results.find((text) => text.includes(MARKER));
		expect(denied, run.output).toContain(`Error: ${DELETE_ROOT}`);
		expect(allowed, run.output).toContain(MARKER);
		expect(allowed).not.toContain("Error:");

		expect(run.log).toContain(DELETE_ROOT);
		expect(run.log).not.toContain("approval/asked");
	}, 150_000);
});
