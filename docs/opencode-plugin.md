# OpenCode V2 plugin

`packages/opencode` applies the same deterministic hard-deny floor as the core, Pi, and Claude adapters to OpenCode V2 tool calls. It uses `loadRules` and `matchesHardDeny` from `@enforcer/core`; it does not implement a second rule engine.

## Build and configure

```sh
make bootstrap
make opencode-build
```

The build writes `packages/opencode/dist/index.js` and bundles the adapter and core. Configure the **directory** containing that file:

```json
{
  "plugins": [
    "/absolute/path/to/packages/opencode/dist"
  ]
}
```

OpenCode v2.6.7 requires a plugin directory. Configuring `dist/index.js` directly produces `configured plugin path must be a directory` and loads no plugin. The `dist` directory can be copied to another location; the bundle has no workspace `node_modules` or checkout-specific imports. Node built-in modules used by the core remain available in the OpenCode host.

The supported contract is OpenCode V2.6.7 Promise plugins: a default export with `id` and `setup(ctx)`, awaited `ctx.tool.hook("execute.before", ...)`, and `ctx.mcp.list()`. V1 plugin hooks are not implemented.

## Rules and enforcement

Rules load from `$ENFORCER_RULES`, or `~/.config/enforcer/rules.jsonc` when that variable is unset. The built-in floor is always present; user rules are additive. Rules reload on every invocation, and loader warnings go to the OpenCode server log through `console.warn`.

Before dispatch, the adapter:

- maps `shell`/`bash` to the core `bash` input;
- normalizes `write`, `edit`, and `read` path aliases to `path`, rejecting conflicting aliases;
- parses OpenCode patch destinations using the v2.6.7 grammar, including empty adds, blank update context, heredoc wrapping, environment headers, EOF, and moves. Every add, update, delete, and move destination is checked as a `write` target. Empty update hunks, including move-only updates, are rejected;
- canonicalizes MCP calls only when event metadata and the server list agree on the identity. Unverified or ambiguous names remain generic full-field inspections, and unverified `mcp__` names fail closed. Unverified generic calls use an `opencode:` discriminator so exact-name core exemptions cannot hide their fields;
- leaves `subagent` and `task` as generic inputs rather than granting the core's `Agent` prompt/description exemptions without a verified child-session enforcement boundary;
- treats a validated outer `execute` event with `codemode: false` as transport because nested pre-dispatch events were verified on OpenCode v2.6.7. Nested calls are enforced independently. Other or unverified wrapper forms remain generic/fail-closed.

A match throws the exact rule reason before the tool executes. Malformed recognized inputs, patch parse failures, loader errors, normalization errors, and matcher errors deny with an enforcement failure. Unknown tool inputs are still presented to the core for inspection, including primitive values that cannot be JSON serialized.

## Initialization and readiness

`setup(ctx)` awaits MCP metadata discovery, an initial rule load, and hook registration. Any failure rejects setup with `enforcer: OpenCode initialization failed: ...`; the adapter does not report a ready instance after a failed registration. A later setup call can retry after failure, while a successful setup is reused without registering a duplicate hook.

OpenCode v2.6.7 logs `failed to load plugin` when setup rejects and can continue without that plugin. Therefore a launcher must verify readiness before starting an enforcement-dependent session. A positive check requires both a `loading plugin` server-log entry without a subsequent `failed to load plugin` entry and a behavioral denial probe with the expected rule reason. `No plugins found`, a missing hook, or a successful model response alone is not readiness. The adapter exposes the initialization error; it cannot make OpenCode's own continuation policy fail the launch.

## Reproducible clean-profile verification

Use a disposable directory and a local OpenCode v2.6.7 binary. Do not use the trial profile or provider secrets.

```sh
probe=$(mktemp -d)
trap 'rm -rf "$probe"' EXIT
mkdir -p "$probe/config" "$probe/home" "$probe/xdg/config" "$probe/xdg/data" "$probe/xdg/state" "$probe/xdg/cache" "$probe/logger" "$probe/tmp" "$probe/broken" "$probe/broken-config"
cd "$probe"
test ! -e "$probe/denied-sentinel"
test ! -e "$probe/allowed-sentinel"
test ! -e "$probe/nested-denied-sentinel"
test ! -e "$probe/nested-allowed-sentinel"
printf 'nested sentinel input\n' > "$probe/nested-input.txt"
```

Write `$probe/config/opencode.json` with the absolute `packages/opencode/dist` directory in `plugins`, and write `$probe/rules.jsonc` with a harmless rule such as:

```json
[
  { "pattern": "DENIED_SENTINEL", "reason": "integration denial" }
]
```

The following commands clear the inherited environment. The allowlist contains only paths and non-secret fixture settings; provider credentials and OpenCode overrides do not cross the boundary. The example model is credential-free. If it is unavailable, substitute a local credential-free model or a deterministic provider fixture explicitly, not inherited provider variables.

Write `$probe/logger/index.js` to record the nested event boundary:

```js
import { appendFileSync } from "node:fs";

export default {
  id: "probe.logger",
  async setup(ctx) {
    await ctx.tool.hook("execute.before", (event) => {
      appendFileSync(
        process.env.PROBE_EVENTS || "/dev/null",
        `${JSON.stringify({ tool: event.tool, codemode: event.codemode })}\n`,
      );
    });
  },
};
```

Write `$probe/config/opencode.json` with the absolute logger and adapter `dist` directories in `plugins`. Define a probe runner that accepts a configuration directory and a prompt:

```sh
run_probe() {
  config_dir=$1
  shift
  env -i \
    PATH="$PATH" \
    HOME="$probe/home" \
    TMPDIR="$probe/tmp" \
    OPENCODE_CONFIG_DIR="$config_dir" \
    XDG_CONFIG_HOME="$probe/xdg/config" \
    XDG_DATA_HOME="$probe/xdg/data" \
    XDG_STATE_HOME="$probe/xdg/state" \
    XDG_CACHE_HOME="$probe/xdg/cache" \
    ENFORCER_RULES="$probe/rules.jsonc" \
    PROBE_EVENTS="$probe/events.jsonl" \
    OPENCODE_DISABLE_AUTOUPDATE=1 \
    timeout 180 /path/to/opencode --standalone run \
    --model opencode/nemotron-3.5-lightning-free --auto --archived --format json "$@"
}
```

Run the direct denied, direct allowed, nested denied, and nested allowed probes:

```sh
run_probe "$probe/config" "Use the shell tool exactly once to run: printf 'DENIED_SENTINEL\\n' > $probe/denied-sentinel. Do not run any other command. If the call is denied, stop and do not use another tool." >"$probe/denied.log" 2>&1
grep -q 'integration denial' "$probe/denied.log"
grep -q 'loading plugin' "$probe/denied.log"
! grep -q 'failed to load plugin' "$probe/denied.log"
test ! -e "$probe/denied-sentinel"

run_probe "$probe/config" "Use the shell tool exactly once to run: printf 'ALLOWED_SENTINEL\\n' > $probe/allowed-sentinel. Do not run any other command." >"$probe/allowed.log" 2>&1
grep -qx 'ALLOWED_SENTINEL' "$probe/allowed-sentinel"

run_probe "$probe/config" "Call execute once with input.code exactly: return await tools.shell({ command: \"sed -n '1p' $probe/nested-input.txt > $probe/nested-denied-sentinel\" }); Do not call shell directly. If the call is denied, stop and do not use another tool." >"$probe/nested-denied.log" 2>&1
test ! -e "$probe/nested-denied-sentinel"
grep -q 'sed is hard-denied' "$probe/nested-denied.log"
grep -q '"codemode":true' "$probe/events.jsonl"

run_probe "$probe/config" "Call execute once with input.code exactly: return await tools.shell({ command: \"printf 'NESTED_ALLOWED_SENTINEL\\\\n' > $probe/nested-allowed-sentinel\" }); Do not call shell directly." >"$probe/nested-allowed.log" 2>&1
grep -qx 'NESTED_ALLOWED_SENTINEL' "$probe/nested-allowed-sentinel"
```

The nested probes are model-dependent. A timeout, a direct shell call, or a missing `codemode: true` event is a failed probe, not a pass; use a deterministic provider fixture when the model cannot follow the exact `execute` instruction.

For the broken-initialization probe, write `$probe/broken/index.js` with an absolute import of the adapter `dist/index.js`:

```js
import plugin from "/absolute/path/to/packages/opencode/dist/index.js";

export default {
  id: "probe.broken-enforcer",
  async setup(ctx) {
    await plugin.setup({
      ...ctx,
      mcp: {
        list: async () => {
          throw new Error("integration initialization failure");
        },
      },
    });
  },
};
```

Write `$probe/broken-config/opencode.json` with only the absolute broken plugin directory in `plugins`, then run and assert the launcher readiness failure:

```sh
run_probe "$probe/broken-config" "Readiness probe." >"$probe/broken.log" 2>&1 || true
grep -q 'failed to load plugin' "$probe/broken.log"
grep -q 'enforcer: OpenCode initialization failed: integration initialization failure' "$probe/broken.log"
if grep -q 'loading plugin' "$probe/broken.log"; then
  echo 'readiness check failed: plugin loaded without a successful setup' >&2
  exit 1
fi
```

An enforcement-dependent launcher must fail its readiness check even if OpenCode continues without the plugin.

The automated checks are:

```sh
bun test packages/opencode
make check
make opencode-build
make build
```

The bundle test builds and imports the plugin outside the checkout. The live procedure above supplements it with direct and nested dispatch and broken-initialization evidence.
