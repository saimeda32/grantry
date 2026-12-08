# Changelog

All notable changes to grantry are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and grantry uses
[semantic versioning](https://semver.org/).

## [Unreleased]

### Added
- `grantry demo` walks through login, `grantry ls`, a human `grantry run`, and
  an agent `get_credentials` call over MCP, all against a mock Identity Center.
  No AWS account and no network. The human run is allowed. The agent is allowed
  for a dev role and denied for prod by a sample `*prod*` rule, then the audit
  log is printed. The run uses a temporary directory and does not touch
  `~/.aws`, the OS keychain, or the real audit log.

## [0.16.3] - 2026-10-12

### Fixed
- `grantry login` (and anything else that reads a cached session) no longer
  crashes with a raw `InvalidRequestException` traceback when a cached refresh
  token can no longer be renewed. AWS SSO-OIDC's `CreateToken` returns
  `InvalidRequestException`, not `InvalidGrantException`, once the client
  registration backing the refresh token has itself gone stale; grantry now
  treats that the same as any other dead refresh token and falls through to a
  fresh interactive login instead of failing.
- Pinned `mcp` to `<2`. A fresh `pip`/`pipx install grantry` was resolving
  `mcp` 2.x, which renamed `FastMCP` to `MCPServer` and broke every grantry
  command at import time (`ModuleNotFoundError` from `grantry.mcp_server`).
  The dev lockfile stayed on `mcp` 1.x so this was invisible in CI; only a
  true fresh install hit it.

## [0.16.2] - 2026-07-26

### Fixed
- The access-graph diff now lists **every added assignment** in an "Added access"
  card, mirroring the "Removed access" one. Before, a new grant landing on a
  principal, permission set, and account that all already existed was counted in
  the banner but not shown anywhere on the page (only wholly-new nodes ring
  green). Now nothing added is missed.

### Added
- A CLI test covering `admin assignments --visualize --diff` end to end (the diff
  overlay is rendered and the crawl is saved as the new baseline).

## [0.16.1] - 2026-07-26

### Added
- A "Verifying a release" section in `SECURITY.md` and a Security section in the
  README. grantry already publishes to PyPI with Trusted Publishing (no stored
  token) and a PEP 740 build-provenance attestation on every file; this documents
  how to check it (`https://pypi.org/integrity/grantry/<version>/<file>/provenance`)
  and makes `attestations: true` explicit in the publish workflow. Also added a
  Supported versions section and enabled private vulnerability reporting.

## [0.16.0] - 2026-07-26

### Changed
- Fast login on large organizations. `grantry login` now returns as soon as you
  are authenticated and loads your roles (and, unless `--no-populate`, your
  `~/.aws/config` profiles) in a detached background process, so a big org no
  longer makes you wait at the browser step. The roles and profiles land a moment
  later. Pass `--wait` to load them before the command returns (the default in a
  non-interactive context such as CI or a script, so nothing depends on timing).

## [0.15.0] - 2026-07-26

### Added
- Access changes on the graph. `grantry admin assignments --visualize --diff`
  crawls, compares to the last snapshot, and renders the change on the access
  graph: newly added access is ringed green, removed access is drawn as red
  dashed "ghost" lines between the nodes that remain, and a banner plus a
  "Removed access" list summarize what changed since the baseline. It saves the
  new crawl as the next baseline. Without an earlier snapshot it renders the
  plain graph and saves the baseline.

### Changed
- More vertical room between graph nodes (row pitch 24 -> 32), so permission-set
  labels and the ADMIN-LEVEL badge no longer overlap neighbouring rows on dense
  graphs.
- `--diff` now combines with `--visualize` (previously they were mutually
  exclusive). `--snapshot` still stands alone.

## [0.14.0] - 2026-07-25

### Added
- `grantry doctor` — a one-command health check of your setup: version freshness
  (vs PyPI), instance and session state, shell completion, whether a policy
  exists, and ambient-credential (sandbox) exposure. Each line is `ok`/`warn`/
  `fail` with a remediation, and it exits non-zero on a hard failure so it is
  scriptable. It works before any instance is configured, so it is a good first
  command to run.
- Completion scripts now export `GRANTRY_COMPLETION_LOADED`, so `grantry doctor`
  can tell "completion configured but this shell has not reloaded it" (run
  `exec <shell>`) apart from "not installed" and "active".
- After `grantry login`, grantry notes when a newer version is on PyPI. The check
  is cached (at most once a day), best-effort (never fails a command), and
  silenced by `GRANTRY_NO_UPDATE_CHECK=1`.

## [0.13.0] - 2026-07-20

### Added
- `grantry install --gated` makes grantry the agent's only credential source by
  writing project-scope files: it blanks the ambient `AWS_*` variables in the
  agent's own shell and sets `GRANTRY_CALLER=agent`, and adds a short steering
  note telling the agent to fetch credentials via the `get_credentials` MCP tool.
  It does not ban the `aws` command (the agent still runs `aws`/boto3, just only
  with brokered credentials). Written per client where supported (Claude Code
  `settings.json`, the VS Code forks' `terminal.integrated.env`); Copilot CLI and
  Claude Desktop get the steering note only. All writes are idempotent and scoped
  to the current directory. This is defense-in-depth, not a guarantee: it cannot
  remove `~/.aws/credentials`, the SSO cache, or an instance role, and the command
  says so plainly.

## [0.12.0] - 2026-07-17

### Changed
- One identity spelling everywhere. An identity is now written `account.role` in
  `grantry ls`, policy patterns, the audit log, and the `~/.aws/config` profile
  name grantry writes, so the exact same string works for both `grantry run <id>`
  and the native `aws --profile <id>`. Previously grantry showed `account/role`
  while the profile name used `account.role`, which forced you to remember two
  forms. The dot is the canonical separator; the older `account/role` slash form
  is still accepted as input and in policy patterns, so existing policies, scripts,
  and muscle memory keep working. `grantry init` now generates dot-form patterns.

### Fixed
- `grantry populate` and `login` write `account.role` profile names that match the
  identity you see in `grantry ls`, removing the earlier `.` vs `/` mismatch.

## [0.11.1] - 2026-07-17

### Changed
- `credential-process` no longer attempts an interactive login. It is a
  machine-facing command (the AWS SDK invokes it headless), so it must never open
  a browser. When credentials are needed mid-task, grantry refreshes the SSO
  token silently using the stored refresh token and mints fresh role credentials
  with no interaction; this is what keeps a running agent's access working. Only
  when the refresh token itself has expired does it fail, cleanly, asking you to
  run `grantry login`. The 0.11.0 auto-login (for a human at a terminal) still
  covers `ls`, `run`, `switch`, `console`, `populate`, `graph`, `init`, and
  `admin`.

## [0.11.0] - 2026-07-17

### Changed
- Identity keys are now shell-safe: spaces in an account or role name collapse to
  hyphens, so an account named "Acme Corp Account" shows and resolves as
  `Acme-Corp-Account/AWSReadOnlyAccess` and no longer needs quoting on the command
  line. Lookups still accept the raw spaced name, so pasting a name from the AWS
  console keeps working.
- Commands that need a session but find none now log you in automatically instead
  of stopping with "Run 'grantry login' first". This applies to `ls`, `run`,
  `switch`, `console`, `populate`, `graph`, `init`, `admin`, and
  `credential-process`. In a non-interactive context (no terminal, such as an SDK
  calling `credential-process` or CI) it still reports the missing session on
  stderr rather than opening a browser.

### Fixed
- Fixed "Export SVG" on the access graph producing an all-black image. The
  exported file now carries its own colors and an opaque background, so it renders
  the same as the on-screen graph in any viewer.

## [0.10.6] - 2026-07-17

### Added
- After your first `grantry login`, grantry suggests running
  `grantry completion --install` to turn on TAB completion, shown once. pip and
  pipx cannot set up completion at install time, so this is the nudge.

## [0.10.5] - 2026-07-17

### Fixed
- No longer prints a `BrokenPipeError` traceback when output is piped to a reader
  that closes early (e.g. `grantry ... | head`, or `source <(grantry completion
  zsh)`); grantry now exits quietly on SIGPIPE like a normal Unix tool.

### Documentation
- Added a screenshot and an interactive navigation GIF of the access graph to the
  README and the project site, and the terminal demo now shows TAB completion.

## [0.10.4] - 2026-07-16

### Changed
- Simplified the access graph after feedback: removed the privilege/prod filter
  chips and the scroll-to-zoom (which hijacked the page scroll). The page scrolls
  normally now; a static colour legend replaces the filter chips, and hover/click
  focus plus search remain for exploration.

### Fixed
- When group members, permission-set policies, or OUs cannot be read, the panel
  and the crawl output now say so (naming the missing permission, e.g.
  `identitystore:ListGroupMemberships`) instead of silently omitting them.

## [0.10.3] - 2026-07-16

### Added
- Misspelled commands now suggest the closest match, at every level
  (`grantry swich` → "Did you mean 'switch'?", `grantry admin assigments` →
  "Did you mean 'assignments'?").

## [0.10.2] - 2026-07-16

### Changed
- `grantry completion` run at a prompt now prints how to turn completion on
  (`grantry completion --install`) instead of a wall of shell script. It still
  emits the raw script when sourced or piped, so `source <(grantry completion zsh)`
  keeps working.

## [0.10.1] - 2026-07-16

### Added
- `grantry completion --install` adds the completion to your shell config in one
  command (pipx and pip cannot do it for you).

### Fixed
- Shell completion now completes identities after `--as`, `--identity`, and
  `--profile` (so `admin assignments --as <TAB>` works), not only for the
  positional `run`/`switch`/`console`.

## [0.10.0] - 2026-07-16

### Added
- The org access graph now gathers extra context during `--visualize` (best
  effort; a missing permission just leaves that part out):
  - **Group membership** — selecting a group lists the users in it.
  - **Permission-set details** — selecting a permission set shows its session
    duration, attached AWS managed policies, and whether it has an inline policy.
  - **Account OU** — each account shows its Organizational Unit, and its
    environment from the tag when known.
  - **Provenance** — the header records the identity the crawl ran as.

## [0.9.0] - 2026-07-16

### Added
- Richer org access graph (`grantry admin assignments --visualize`):
  - Permission-set nodes are colour-coded by privilege level (admin, power,
    developer, read-only, other), and production accounts are flagged.
  - Production accounts are classified authoritatively from their AWS
    Organizations `Environment`-style tag (the crawl reads account tags when it
    can), falling back to the account name only when no tag is available, and the
    page says so when it is guessing.
  - Risk KPIs: admin grants, admin-in-prod, and principals with admin.
  - Filter chips to show/hide by privilege level and to show production accounts
    only.
  - Export the assignments as CSV and the graph as SVG.
  - Scroll to zoom and drag to pan the graph, with a reset-view button.

## [0.8.4] - 2026-07-16

### Added
- Built-in live-filter identity picker: when you omit the identity (or `--profile`
  value), grantry now shows the list and narrows it as you type, with arrow keys
  and Enter, without needing `fzf` installed. fzf is still used when present; a
  plain numbered menu remains the fallback where raw-mode input is unavailable.

## [0.8.3] - 2026-07-16

### Added
- Accept the aws-familiar `--profile` (and `--identity`, `--as`) flags wherever
  grantry takes an identity: `switch`, `console`, `credential-process`, and
  `admin assignments`. `run` takes the `account.role` profile-name form
  positionally (`grantry run prod.ReadOnlyAccess -- ...`).

## [0.8.2] - 2026-07-16

### Changed
- The "Wrote ... to <file>" messages (`admin assignments --visualize`, `graph`,
  `audit --visualize`) now print a green, clickable link to the file when writing
  to a terminal, and a plain path when piped.
- The numbered identity picker now draws in the terminal's alternate screen, so
  the whole list disappears once you choose instead of leaving dozens of lines
  scrolled up behind you.

## [0.8.1] - 2026-07-16

### Added
- `grantry --version` / `-V` now work, in addition to the `grantry version`
  subcommand.

## [0.8.0] - 2026-07-16

### Changed
- Stop making you repeat what grantry already knows, from a UX sweep:
  - Identities now resolve from the `account.role` profile-name form too (what
    `populate` writes to `~/.aws/config`), not only the `account/role` form, so a
    name copied from either place works.
  - `admin assignments --as` is optional and opens the identity picker; `use` and
    `completion` are the same (pick an instance, infer the shell from `$SHELL`).
  - `--start-url` / `--region` no longer clutter every subcommand's help, and a
    first login with only one of them prompts for the other instead of exiting.
  - `grantry install` now tells you agents are denied until you write a policy and
    to set `GRANTRY_CALLER=agent`; login points to `ls`/`run`/`console`/`switch`.
  - "unknown identity" and policy denials now name the next command to run, and a
    bare `grantry run` prints usage instead of a raw argparse error.
  - `admin assignments` rejects more than one of `--snapshot`/`--diff`/`--visualize`
    instead of silently ignoring the extras.

## [0.7.0] - 2026-07-16

### Security
- Closed a policy-gate escalation: an agent with a shell could run
  `grantry run <account/role>` (or `switch`/`console`/`credential-process`) and
  be evaluated as a trusted human, reaching anything you can and bypassing its
  deny-by-default `agents` rules. Set `GRANTRY_CALLER=agent` in the agent's
  environment and every grantry command now evaluates under the `agents` policy,
  not only the MCP tools. `grantry check --sandbox` also flags when that marker
  is missing. (Fully airtight only with the agent isolated from ambient AWS; a
  malicious agent with a full shell could unset the variable.)

## [0.6.0] - 2026-07-16

### Added
- `grantry login` now writes `~/.aws/config` profiles for every account and role
  after logging in, so the native `aws` CLI, boto3, and Terraform work right away
  with `aws --profile <account>.<role>`. It reconciles safely and never touches
  your hand-written profiles. Pass `--no-populate` (or set `GRANTRY_NO_POPULATE=1`)
  to skip it.

### Changed
- `grantry login` now opens your browser to the approval page automatically (the
  URL already carries the code) and waits for approval by polling, instead of
  asking you to press Enter. Set `GRANTRY_NO_BROWSER=1` for headless or SSH use.
- Pressing Ctrl-C prints a clean "Cancelled." and exits 130 instead of dumping a
  Python traceback.

### Fixed
- Corrected the install docs to lead with persistent `uv tool install` / `pipx`
  (not ephemeral `uvx`), and fixed a mypy failure on Python 3.10 in CI.

## [0.5.0] - 2026-07-16

### Added
- `grantry status`: a one-glance overview of your instance, session expiry,
  cached access, policy state, and audit count.
- `grantry check --sandbox`: reports any ambient AWS access (credential env vars,
  a static credentials file, or native profiles) that would let an agent go
  around the policy gate, and exits non-zero if it finds any. Run it inside the
  agent's environment to prove the gate is a real boundary there.
- `~/.grantry/config.toml` for optional defaults (`ttl`, `start_url`, `region`).
  Flags, environment variables, and a remembered instance always win over it.
- GitHub Copilot CLI is now a supported `grantry install` target (`copilot-cli`).
- `grantry login` warms the completion cache, so TAB works right after your first
  login, not only after the first `ls`.

### Changed
- `grantry --help` is cleaner: the internal completion helper is hidden and the
  command list is no longer dumped into the usage line.
- CI actions updated off the deprecated Node 20 runtime (checkout v7, setup-uv v8).

### Housekeeping
- Added a demo to the README and a `.pre-commit-config.yaml`.
- Removed internal planning docs from the published tree.

## [0.4.0] - 2026-07-15

### Added
- Shell completion for bash, zsh, and fish. Run `grantry completion <shell>` and
  source it. Completing an identity argument (for `run`, `switch`, `console`, and
  `credential-process --identity`) fills in your real `account/role` names from a
  local cache, so pressing TAB never waits on the network.

### Changed
- `grantry init` now writes a permissive starter policy so agents work right
  away, with loud instructions on how to restrict it. If you never run `init`, a
  missing policy still denies agents by default, so the fail-safe holds.

### Documentation
- Rewrote `docs/OVERVIEW.md` to match the shipped command set.
- Refreshed the project site with an animated terminal demo and the current
  feature set (console, credential-process, snapshots).

## [0.3.0] - 2026-07-15

### Added
- `grantry console` opens the AWS console in your browser as any identity, with
  `--print` and `--destination`.
- `grantry credential-process` so the native aws CLI, boto3, and Terraform can
  fetch credentials through grantry, policy checked and audited.
- Interactive identity picker (fzf or a numbered menu) for `switch` and
  `console` when you omit the identity.
- `grantry admin assignments --snapshot` and `--diff` to track how org access
  changes over time.

## [0.2.0] - 2026-07-15

### Added
- `grantry logout`, `login --force-refresh`, `version`, and multi-org
  `instances` / `use`.
- `grantry uninstall` to remove grantry from an AI client's MCP config.

### Fixed
- Refresh-lock correctness and refresh error handling.
- Per-segment policy matching, so `*` does not cross the account/role slash.
- Kept the refresh token out of the plaintext AWS cache and redacted tokens in
  exception tracebacks.

### Security
- Pinned all CI actions to commit SHAs and committed the lockfile for
  reproducible, supply-chain-hardened builds.

## [0.1.0] - 2026-07-15

### Added
- The broker: one grant path composing an AWS provider, the policy engine, and
  the audit log.
- AWS provider using the OIDC device flow against IAM Identity Center, with
  silent token refresh and AWS CLI cache interop.
- Policy engine: deny beats allow, agents deny-by-default, humans allow-by-default,
  fail closed, and honest TTL caps.
- MCP server exposing `whoami`, `list_identities`, `get_credentials`,
  `check_access`, and `request_login`.
- Human CLI: `login`, `ls`, `run`, `switch`, `populate`, `check`, `audit`,
  `init`, and `graph`.
- `grantry install` to wire grantry into AI clients' MCP config.
- `grantry admin assignments` to crawl who-has-what across the org, scaling to
  10k+ assignments, with an interactive `--visualize` graph.

[0.10.6]: https://github.com/saimeda32/grantry/releases/tag/v0.10.6
[0.10.5]: https://github.com/saimeda32/grantry/releases/tag/v0.10.5
[0.10.4]: https://github.com/saimeda32/grantry/releases/tag/v0.10.4
[0.10.3]: https://github.com/saimeda32/grantry/releases/tag/v0.10.3
[0.10.2]: https://github.com/saimeda32/grantry/releases/tag/v0.10.2
[0.10.1]: https://github.com/saimeda32/grantry/releases/tag/v0.10.1
[0.10.0]: https://github.com/saimeda32/grantry/releases/tag/v0.10.0
[0.9.0]: https://github.com/saimeda32/grantry/releases/tag/v0.9.0
[0.8.4]: https://github.com/saimeda32/grantry/releases/tag/v0.8.4
[0.8.3]: https://github.com/saimeda32/grantry/releases/tag/v0.8.3
[0.8.2]: https://github.com/saimeda32/grantry/releases/tag/v0.8.2
[0.8.1]: https://github.com/saimeda32/grantry/releases/tag/v0.8.1
[0.8.0]: https://github.com/saimeda32/grantry/releases/tag/v0.8.0
[0.7.0]: https://github.com/saimeda32/grantry/releases/tag/v0.7.0
[0.6.0]: https://github.com/saimeda32/grantry/releases/tag/v0.6.0
[0.5.0]: https://github.com/saimeda32/grantry/releases/tag/v0.5.0
[0.4.0]: https://github.com/saimeda32/grantry/releases/tag/v0.4.0
[0.3.0]: https://github.com/saimeda32/grantry/releases/tag/v0.3.0
[0.2.0]: https://github.com/saimeda32/grantry/releases/tag/v0.2.0
[0.1.0]: https://github.com/saimeda32/grantry/releases/tag/v0.1.0
