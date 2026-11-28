# Wiring enforcer into dsh (DeepSeek Harness plugin)

`packages/dsh` (`@enforcer/dsh-enforcer`) is a dsh plugin that applies enforcer's deterministic
hard-deny floor to every tool call. A call that matches the floor (the built-in redirects plus any
additive user rules) is denied with the rule's reason text -- the same one-line redirect the claude
hook and the pi extension emit -- and every other call passes through untouched. No LLM judge, no
approval prompts of its own, no sandbox. Tested against dsh 0.2.3-alpha.2.

## Behavior

dsh evaluates a tool call in one pipeline (`@deepseek-ai/dsh-tools`): the `tools/pre-execute`
waterfall runs first, an `ask` decision is resolved through the approval flow next, and the tool
guards are checked only after the waterfall allowed. The plugin registers into both of those
points:

- **`tools/pre-execute` listener** -- the primary hook. A floor match returns
  `{ kind: "deny", reason }`, so the denial is the tool result and the approval flow never runs:
  a denied call never asks the user anything. A non-match returns `await next()`, so other
  plugins' listeners and the profile's approval policy still decide.
- **`ctx.tools.guard()` backstop** -- re-evaluates the same predicate after approval resolves. It
  exists so no other plugin's listener ordering can turn a floor denial back into permission: the
  guard runs on every call the waterfall allowed, and a returned string denies it.

Both hooks call one shared helper: `loadRules()` per call, then `matchesHardDeny(name, arguments,
rules)`. So one call produces one decision with one reason string at both points, and there is no
state to keep between them.

- Rules load through `loadRules()`: the built-in floor plus additive user rules from
  `$ENFORCER_RULES` (default `~/.config/enforcer/rules.jsonc`; see the README's "User rules").
  Additive only; built-ins can be added to, never removed. Rules are re-read on every call, so a
  rules-file edit applies to the next call without a reload. Load warnings go to `ctx.logger.warn`
  -- they never prompt, and a broken rules file degrades to fewer user rules plus a warning, never
  to no floor.
- The check runs `matchesHardDeny` with the core's default fail-closed context, exactly as the pi
  adapter does. The optional tracked-file exemption is not available through this adapter: a
  write/edit to a tracked destination is denied exactly as the CLI denies it without
  `editTargetTracked`. An input-supplied tracked flag would be untrusted.
- Tool names and arguments are passed through unchanged; only a match produces a denial, and the
  reason is passed through exactly. If the floor's own evaluation ever threw (it documents that it
  does not), both hook points deny fail-closed with `enforcer: internal floor error - denying
  (fail-closed)` so the model reads enforcer's redirect rather than an exception string.

## Install from a checkout

dsh loads a plugin bundle by absolute path. Build it first:

```
git clone https://github.com/beantownbytes/enforcer ~/code/enforcer
cd ~/code/enforcer
make bootstrap                 # bun install --frozen-lockfile
make build                     # packages/dsh/dist/index.js (self-contained bundle)
```

`make build` bundles `@enforcer/core` into the file and fails if the bundle still referenced a
bare `@enforcer/` or `@deepseek-ai/` specifier, so what dsh loads has nothing left to resolve --
the checkout does not have to stay bootstrapped for the row to load, though a `git pull` needs
another `make build` before it takes effect.

Add one row naming that file to a patch layer: the profile patch
(`$DSH_HOME/profiles/<profile>/cordis.patch.yml`), the home patch (`$DSH_HOME/cordis.patch.yml`),
or a `--patch` file; later layers win. `DSH_HOME` defaults to `~/.dsh`. The `name` is an absolute
path -- substitute your own checkout, which `realpath packages/dsh/dist/index.js` prints.

```yaml
- insert:
    - id: enforcer-dsh
      name: /path/to/enforcer/packages/dsh/dist/index.js
```

A Host row covers every agent of a headless or sdk profile; a web profile runs its agents from
presets, so the row goes in that preset's `config.plugins`. `dsh --profile <name> --dump-config`
should then show the row once. Place it once per agent: dsh refuses a second row in the same layer
at load.

`dsh plugin --profile <name> add <package>` (pnpm-based) is the route for a published bundle. This
package is not published to npm, and a bare package name does not load from a patch row either, so
use the absolute-path row above.

`engines.dsh` in `packages/dsh/package.json` records the tested dsh version. Version compatibility
is judged when a bundle is installed or activated through dsh's plugin manager; a hand-written path
row is not gated on it, so upgrading dsh is on you -- run `make dsh-integration` after an upgrade.

## Verifying

`make dsh-integration` installs the pinned dsh into `.cache/dsh`, builds the bundle, and boots it
headless with a scripted model: it asserts that a planned `bash rm -rf /` comes back with the
built-in redirect in the session log and no approval asked, and that a benign command runs. It
needs a node matching dsh's `engines.node` (`^24.22.3 || >=26.13.1`), which is why it is not part
of `make check`.

## Limits

- **A load-failure window.** dsh keeps running when a plugin it asked for fails to load: only its
  own hardcoded startup entries are boot-fatal, and anything else that fails to resolve, import, or
  apply produces a warning while the rest of the session stays active. So a missing enforcer plugin
  is a session without the floor, not a crashed session. What the wiring removes is most of that
  risk -- the bundle resolves no dependencies, and `apply()` registers both hooks as its first
  statements, before any file IO, so nothing later in it can leave the session half-wired. The
  window that stays is exactly: `packages/dsh/dist/index.js` absent (never built, or the checkout
  moved), corrupt, or no longer named by a patch row. `make build` after a pull or a move, and
  `--dump-config` before a session, are the checks.
- **Deterministic rules only.** The floor denies patterns it knows; evasion that does not match a
  rule passes through. There is no LLM judge layer on top.
- **Not a sandbox.** dsh's own sandbox (`read-only` / `workspace-write` / `danger-full-access`) and
  approval policy are untouched by this plugin: a call the floor allows runs under whatever the
  profile grants it. The floor is a deny list, not a boundary.
- **Not comprehensive deletion protection.** `rm -rf /`-class calls are denied, but the floor is
  not an exhaustive guard against destructive commands.
- **No tracked-file exemption.** The adapter uses the fail-closed default context, so a write/edit
  to a committed path is denied even when the same call would pass the CLI with
  `editTargetTracked`.
- **Command text only.** The floor reads the call's own text, so a function or alias defined
  outside it (`source`, `export -f`, `BASH_ENV`) can rebind a trusted pipe sink unseen; see the
  Limits section of the top-level README.
- **Not a permission system.** It denies floor violations only; it does not approve, prompt, or
  restrict anything else.
