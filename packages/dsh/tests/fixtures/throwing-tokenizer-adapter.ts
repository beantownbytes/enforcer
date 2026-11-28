/**
 * Apply both of the adapter's registered hooks to one tool call while every read of `target`
 * through `String.prototype.includes` from the `failFrom`-th on (1-based) throws, standing in for
 * a floor evaluation that cannot finish.
 *
 * Same injection as `packages/enforcer/tests/fixtures/throwing-tokenizer.ts`, placed one step
 * earlier: that one fails `tokenizeCommand`, whose caller `tokenizeCommandForFloor` guards, so
 * through core the failure surfaces as core's own "could not be analyzed" denial. To reach the
 * frame the ADAPTER guards, the failure runs on the floor's read of the call's own payload
 * (`denyTarget`'s field walk, which no callee guards). A write to a built-in prototype can slow
 * string handling for the rest of the process it happens in, so this runs as its own process.
 *
 * argv[2]: JSON `{ tool, input, target, failFrom }`. Prints JSON `{ reason, thrown, guard }`: how
 * many reads threw, the string the `tools/pre-execute` listener returned (its deny reason, or null
 * when it delegated), and the string the guard returned (null when it left the call allowed).
 */
import type { Context } from "@deepseek-ai/cordis";
import type { PreToolDecision, ToolExecution, ToolGuard } from "@deepseek-ai/dsh-tools";
import { apply } from "../../src/index.js";

interface Call {
	tool: string;
	input: Record<string, unknown>;
	target: string;
	failFrom: number;
}

const { tool, input, target, failFrom } = JSON.parse(process.argv[2] ?? "") as Call;
const includes = String.prototype.includes;
let reads = 0;
let thrown = 0;
String.prototype.includes = function (this: string, search: string, position?: number): boolean {
	if (search === "<<" && String(this) === target) {
		reads += 1;
		if (reads >= failFrom) {
			thrown += 1;
			throw new RangeError("injected floor read failure");
		}
	}
	return includes.call(this, search, position);
};

/** The call's arguments, where reading any field runs the injected failure above first. */
function unreadablePayload(fields: Record<string, unknown>): Record<string, unknown> {
	const payload: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(fields)) {
		Object.defineProperty(payload, key, {
			enumerable: true,
			configurable: true,
			get: () => {
				target.includes("<<");
				return value;
			},
		});
	}
	return payload;
}

type PreExecuteListener = (exec: ToolExecution, next: () => Promise<PreToolDecision>) => Promise<PreToolDecision>;

let preExecute: PreExecuteListener | undefined;
const guards: ToolGuard[] = [];
apply({
	on: (_event: string, listener: PreExecuteListener) => {
		preExecute = listener;
	},
	tools: { guard: (guard: ToolGuard) => guards.push(guard) },
	logger: { warn: (_message: string) => {} },
} as unknown as Context);

const execution = {
	callId: "call-1",
	rootCallId: "call-1",
	name: tool,
	arguments: unreadablePayload(input),
	signal: new AbortController().signal,
	token: Symbol("execution"),
} as unknown as ToolExecution;

const decision = await preExecute!(execution, async () => ({ kind: "allow" }) as PreToolDecision);
const guard = guards[0]!(execution);
String.prototype.includes = includes;

const denyText = (denial: string | { reason: string } | undefined): string | null =>
	typeof denial === "string" ? denial : (denial?.reason ?? null);

process.stdout.write(
	JSON.stringify({
		reason: decision.kind === "deny" ? decision.reason : null,
		thrown,
		guard: denyText(guard),
	}),
);
