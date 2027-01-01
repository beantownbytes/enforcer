import type { CompiledHardDenyRule } from "@enforcer/core";
import { loadRules, matchesHardDeny } from "@enforcer/core";

type Input = Record<string, unknown>;
type Target = [string, Input];
type Registration = { dispose?: () => void | Promise<void> };
type ServerMap = ReadonlyMap<string, string>;

export interface OpenCodeEvent {
	tool?: unknown;
	input?: unknown;
	info?: unknown;
	codemode?: unknown;
}

export interface OpenCodeContext {
	mcp: {
		list(): Promise<readonly { name: string }[] | { data: readonly { name: string }[]; location?: unknown }>;
	};
	tool: {
		hook(name: "execute.before", callback: (event: OpenCodeEvent) => void | Promise<void>): Promise<Registration>;
	};
}

export interface AdapterDependencies {
	loadRules?: typeof loadRules;
	matchesHardDeny?: typeof matchesHardDeny;
	warn?: (warning: string) => void;
}

class EnforcementError extends Error {}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function enforcementFailure(prefix: string, error: unknown): Error {
	if (error instanceof EnforcementError) return error;
	return new EnforcementError(`${prefix}: ${errorMessage(error)}`, { cause: error });
}

function isRecord(value: unknown): value is Input {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireRecord(tool: string, input: unknown): Input {
	if (!isRecord(input)) throw new Error(`enforcer: ${tool} input must be an object`);
	return input;
}

function normalizeName(name: string): string {
	return name.replace(/[^a-zA-Z0-9_-]/g, "_");
}

function makeServerMap(value: unknown): ServerMap {
	const servers = Array.isArray(value)
		? (value as readonly { name: string }[])
		: isRecord(value) && Array.isArray(value.data)
			? (value.data as readonly { name: string }[])
			: undefined;
	if (servers === undefined) throw new Error("enforcer: OpenCode returned malformed MCP server metadata");
	const result = new Map<string, string>();
	for (const server of servers) {
		if (!isRecord(server) || typeof server.name !== "string" || server.name.length === 0) {
			throw new Error("enforcer: OpenCode returned malformed MCP server metadata");
		}
		const namespace = normalizeName(server.name);
		const previous = result.get(namespace);
		if (previous !== undefined && previous !== server.name) {
			throw new Error(`enforcer: MCP server names collide after normalization: ${previous}, ${server.name}`);
		}
		result.set(namespace, server.name);
	}
	return result;
}

function loadAndWarn(load: typeof loadRules, warn: (warning: string) => void): CompiledHardDenyRule[] {
	const result = load();
	for (const warning of result.warnings) warn(warning);
	return result.rules;
}

function genericInput(input: unknown): Input {
	if (isRecord(input)) return input;
	if (typeof input === "string") return { input };
	try {
		const serialized = JSON.stringify(input);
		return { input: typeof serialized === "string" ? serialized : String(input) };
	} catch {
		return { input: String(input) };
	}
}

function normalizeFileInput(tool: string, input: unknown): Input {
	const raw = requireRecord(tool, input);
	const path = raw.path;
	const filePath = raw.filePath;
	if (path !== undefined && filePath !== undefined && path !== filePath) {
		throw new Error(`enforcer: ${tool} has conflicting path and filePath values`);
	}
	const normalized = path === undefined && typeof filePath === "string" ? { ...raw, path: filePath } : raw;
	if (typeof normalized.path !== "string") {
		throw new Error(`enforcer: ${tool} input needs a string path`);
	}
	return normalized;
}

function malformedPatch(reason: string): never {
	throw new Error(`enforcer: malformed OpenCode patch: ${reason}`);
}

function patchPath(line: string, prefix: string): string {
	const path = line.slice(prefix.length).trim();
	if (path.length === 0) malformedPatch(`empty path after ${prefix}`);
	return path;
}

function isPatchBoundary(line: string): boolean {
	return (
		line === "*** End Patch" ||
		line.startsWith("*** Add File: ") ||
		line.startsWith("*** Delete File: ") ||
		line.startsWith("*** Update File: ")
	);
}

function stripHeredoc(input: string): string {
	return input.match(/^(?:cat\s+)?<<(['"]?)(\w+)\1\s*\n([\s\S]*?)\n\2\s*$/)?.[3] ?? input;
}

function parseUpdate(lines: readonly string[], start: number, end: number, path: string): { next: number } {
	const chunks: { oldLines: string[]; newLines: string[] }[] = [];
	let index = start;
	let afterEndOfFile = false;
	while (index < end) {
		const line = lines[index]!;
		const updateLine = line.trimEnd();
		if (afterEndOfFile) {
			if (updateLine === "") {
				index++;
				continue;
			}
			if (updateLine === "@@" || updateLine.startsWith("@@ ")) afterEndOfFile = false;
			else if (isPatchBoundary(updateLine)) break;
			else malformedPatch(`invalid line after End of File for ${path}`);
		}
		if (updateLine === "*** End of File") {
			const chunk = chunks.at(-1);
			if (chunk && chunk.oldLines.length === 0 && chunk.newLines.length === 0) {
				malformedPatch(`Update hunk for ${path} does not contain any lines`);
			}
			if (chunk) afterEndOfFile = true;
			index++;
			continue;
		}
		if (isPatchBoundary(updateLine)) break;
		if (updateLine === "@@" || updateLine.startsWith("@@ ")) {
			const previous = chunks.at(-1);
			if (previous && previous.oldLines.length === 0 && previous.newLines.length === 0) {
				malformedPatch(`Unexpected hunk header in update for ${path}`);
			}
			chunks.push({ oldLines: [], newLines: [] });
			index++;
			continue;
		}
		if (chunks.length === 0) chunks.push({ oldLines: [], newLines: [] });
		const chunk = chunks.at(-1)!;
		if (line === "") {
			chunk.oldLines.push("");
			chunk.newLines.push("");
			index++;
			continue;
		}
		if (line.startsWith(" ")) {
			chunk.oldLines.push(line.slice(1));
			chunk.newLines.push(line.slice(1));
			index++;
			continue;
		}
		if (line.startsWith("-")) {
			chunk.oldLines.push(line.slice(1));
			index++;
			continue;
		}
		if (line.startsWith("+")) {
			chunk.newLines.push(line.slice(1));
			index++;
			continue;
		}
		malformedPatch(`unrecognized Update File line for ${path}`);
	}
	if (chunks.length === 0) malformedPatch(`Update file hunk for ${path} is empty`);
	const last = chunks.at(-1)!;
	if (last.oldLines.length === 0 && last.newLines.length === 0) {
		malformedPatch(`Update hunk for ${path} does not contain any lines`);
	}
	return { next: index };
}

function parsePatchTargets(patchText: string): Target[] {
	const lines = stripHeredoc(patchText.trim())
		.split("\n")
		.map((line) => (line.endsWith("\r") ? line.slice(0, -1) : line));
	const begin = lines[0]?.trim() === "*** Begin Patch" ? 0 : -1;
	const end = lines.at(-1)?.trim() === "*** End Patch" ? lines.length - 1 : -1;
	if (begin === -1) malformedPatch("missing Begin Patch header");
	if (end === -1 || begin >= end) malformedPatch("missing End Patch header");
	const targets: Target[] = [];
	let operations = 0;
	let index = begin + 1;

	while (index < end) {
		const header = lines[index]!.trim();
		if (
			index === begin + 1 &&
			header.startsWith("*** Environment ID:") &&
			header.slice("*** Environment ID:".length).trim()
		) {
			index++;
			continue;
		}
		if (header.startsWith("*** Add File: ")) {
			const path = patchPath(header, "*** Add File: ");
			index++;
			while (index < end && !isPatchBoundary(lines[index]!.trim())) {
				if (!lines[index]!.startsWith("+")) malformedPatch(`invalid Add File line for ${path}`);
				index++;
			}
			targets.push(["write", { path }]);
			operations++;
			continue;
		}
		if (header.startsWith("*** Delete File: ")) {
			const path = patchPath(header, "*** Delete File: ");
			const next = lines[index + 1]?.trim();
			if (index + 1 < end && next !== undefined && !isPatchBoundary(next)) {
				malformedPatch(`Unexpected line after Delete File ${path}`);
			}
			targets.push(["write", { path }]);
			operations++;
			index++;
			continue;
		}
		if (header.startsWith("*** Update File: ")) {
			const path = patchPath(header, "*** Update File: ");
			let next = index + 1;
			while (lines[next]?.trimEnd() === "*** End of File") next++;
			const move = lines[next]?.trimEnd();
			let movePath: string | undefined;
			if (move === "*** Move to:" || move?.startsWith("*** Move to: ")) {
				movePath = patchPath(lines[next]!, "*** Move to: ");
				next++;
			}
			const parsed = parseUpdate(lines, next, end, path);
			targets.push(["write", { path }]);
			if (movePath !== undefined) targets.push(["write", { path: movePath }]);
			operations++;
			index = parsed.next;
			continue;
		}
		malformedPatch(`unrecognized line ${JSON.stringify(header)}`);
	}
	if (operations === 0) malformedPatch("empty patch");
	return targets;
}

function canonicalMcpTool(event: OpenCodeEvent, servers: ServerMap): string | undefined {
	if (typeof event.tool !== "string") return undefined;
	const info = isRecord(event.info) ? event.info : undefined;
	const options = isRecord(info?.options) ? info.options : undefined;
	if (typeof info?.name !== "string" || typeof options?.namespace !== "string") return undefined;
	const server = servers.get(normalizeName(options.namespace));
	if (server === undefined) return undefined;
	const canonical = `mcp__${server}__${info.name}`;
	const openCodeName = `${normalizeName(server)}_${normalizeName(info.name)}`;
	return event.tool === canonical || event.tool === openCodeName ? canonical : undefined;
}

function targetsForEvent(event: OpenCodeEvent, servers: ServerMap): Target[] {
	if (!isRecord(event) || typeof event.tool !== "string" || event.tool.length === 0) {
		throw new Error("enforcer: OpenCode event needs a non-empty tool name");
	}
	const tool = event.tool;
	if (tool === "shell" || tool === "bash") {
		const input = requireRecord(tool, event.input);
		if (typeof input.command !== "string") throw new Error(`enforcer: ${tool} input needs a string command`);
		return [["bash", input]];
	}
	if (tool === "patch" || tool === "apply_patch") {
		const input = requireRecord(tool, event.input);
		if (typeof input.patchText !== "string") throw new Error(`enforcer: ${tool} input needs string patchText`);
		return parsePatchTargets(input.patchText);
	}
	if (tool === "write" || tool === "edit" || tool === "read") {
		return [[tool, normalizeFileInput(tool, event.input)]];
	}
	if (tool === "execute") {
		const input = requireRecord(tool, event.input);
		if (typeof input.code !== "string") throw new Error("enforcer: execute input needs a string code field");
		return event.codemode === false ? [] : [["execute", input]];
	}
	const mcpTool = canonicalMcpTool(event, servers);
	if (mcpTool !== undefined) return [[mcpTool, requireRecord(mcpTool, event.input)]];
	if (tool.startsWith("mcp__")) throw new Error(`enforcer: unverified MCP identity ${tool}`);
	return [[`opencode:${tool}`, genericInput(event.input)]];
}

function enforceEvent(
	event: OpenCodeEvent,
	servers: ServerMap,
	load: typeof loadRules,
	match: typeof matchesHardDeny,
	warn: (warning: string) => void,
): void {
	let rules: CompiledHardDenyRule[];
	try {
		rules = loadAndWarn(load, warn);
	} catch (error) {
		throw enforcementFailure("enforcer: enforcement failure while loading rules", error);
	}
	let targets: Target[];
	try {
		targets = targetsForEvent(event, servers);
	} catch (error) {
		throw enforcementFailure("enforcer: enforcement failure while normalizing the call", error);
	}
	for (const [tool, input] of targets) {
		let result: ReturnType<typeof matchesHardDeny>;
		try {
			result = match(tool, input, rules);
		} catch (error) {
			throw enforcementFailure("enforcer: enforcement failure while matching the call", error);
		}
		if (result !== null) {
			if (typeof result?.reason !== "string") {
				throw enforcementFailure(
					"enforcer: enforcement failure: invalid matcher result",
					new Error("missing reason"),
				);
			}
			throw new Error(result.reason);
		}
	}
}

export function createPlugin(dependencies: AdapterDependencies = {}) {
	const load = dependencies.loadRules ?? loadRules;
	const match = dependencies.matchesHardDeny ?? matchesHardDeny;
	const warn = dependencies.warn ?? ((warning: string) => console.warn(warning));
	const states = new WeakMap<OpenCodeContext, { promise: Promise<void> }>();

	function setup(ctx: OpenCodeContext): Promise<void> {
		const existing = states.get(ctx);
		if (existing !== undefined) return existing.promise;
		const state = { promise: Promise.resolve() };
		states.set(ctx, state);
		state.promise = (async () => {
			try {
				const serverMap = makeServerMap(await ctx.mcp.list());
				loadAndWarn(load, warn);
				await ctx.tool.hook("execute.before", (event) => enforceEvent(event, serverMap, load, match, warn));
			} catch (error) {
				states.delete(ctx);
				throw enforcementFailure("enforcer: OpenCode initialization failed", error);
			}
		})();
		void state.promise.catch(() => {
			if (states.get(ctx) === state) states.delete(ctx);
		});
		return state.promise;
	}

	return { id: "enforcer.opencode", setup };
}
