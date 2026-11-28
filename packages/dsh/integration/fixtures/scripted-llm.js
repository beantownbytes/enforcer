import { appendFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { callsIn, hasPlan, textOf } from "./script.js";

const entry = join(process.env.DSH_MODULES, "@deepseek-ai/dsh-llm/lib/index.js");
const { LlmAdapter } = await import(pathToFileURL(entry).href);

/**
 * The tool call the latest `PLAN [...] END` prompt still owes, or null once all
 * of them have results. The markers may sit inside other text.
 */
function nextCall(messages) {
	const start = messages.findLastIndex((m) => m.role === "user" && hasPlan(textOf(m)));
	if (start < 0) return null;
	const done = messages.slice(start).filter((m) => m.role === "tool").length;
	const call = callsIn(textOf(messages[start]))[done];
	return call ? { ...call, id: `call-${start}-${done}` } : null;
}

/** A model that follows the script in its prompt and logs every request to `SCRIPT_LOG`. */
class ScriptedAdapter extends LlmAdapter {
	resolveModel(provider, model) {
		const contextWindow = Number(process.env.SCRIPT_CONTEXT_WINDOW ?? 1_000_000);
		return Promise.resolve({ provider, id: model, name: model, context: { contextWindow } });
	}

	async *stream(options) {
		const { sessionId, purpose, messages } = options;
		const tools = (options.tools ?? []).map((tool) => tool.name);
		appendFileSync(process.env.SCRIPT_LOG, `${JSON.stringify({ sessionId, purpose, tools, messages })}\n`);
		const call = purpose ? null : nextCall(messages);
		if (call) {
			const args = JSON.stringify(call.args);
			yield { type: "block-start", index: 0, blockType: "tool-call" };
			yield { type: "tool-call-delta", index: 0, id: call.id, name: call.tool, argumentsDelta: args };
			yield {
				type: "block-end",
				index: 0,
				block: { type: "tool-call", id: call.id, name: call.tool, arguments: args },
			};
		} else {
			yield { type: "block-start", index: 0, blockType: "text" };
			yield { type: "text-delta", index: 0, text: "done" };
			yield { type: "block-end", index: 0, block: { type: "text", text: "done" } };
		}
		const inputTokens = Math.ceil(JSON.stringify([messages, options.tools ?? []]).length / 4);
		yield { type: "usage", usage: { inputTokens, outputTokens: 10 } };
		yield { type: "finish", reason: { kind: call ? "tool-calls" : "stop" } };
	}
}

export const name = "scripted-llm";
export const inject = ["llm"];

export function apply(ctx) {
	ctx.llm.registerAdapter(["scripted"], new ScriptedAdapter());
}
