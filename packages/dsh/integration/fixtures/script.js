const OPEN = "PLAN [";
const CLOSE = "] END";

/**
 * The prompt text that scripts `calls` for the scripted model.
 *
 * @param {{ tool: string, args: unknown }[]} calls
 * @returns {string}
 */
export const plan = (calls) => `PLAN ${JSON.stringify(calls)} END`;

/**
 * Whether `text` carries a script, possibly among other text.
 *
 * @param {string} text
 * @returns {boolean}
 */
export const hasPlan = (text) => text.includes(OPEN);

/**
 * The calls of the script inside `text`.
 *
 * @param {string} text
 * @returns {{ tool: string, args: unknown }[]}
 */
export const callsIn = (text) =>
	JSON.parse(text.slice(text.indexOf(OPEN) + OPEN.length - 1, text.lastIndexOf(CLOSE) + 1));

/**
 * The text blocks of a model-request message, joined.
 *
 * @param {unknown} message
 * @returns {string}
 */
export const textOf = (message) => (message.content ?? []).map((block) => block.text ?? "").join("");
