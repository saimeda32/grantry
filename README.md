# grantry

**A local credential broker for humans and AI agents. AWS first.**

grantry logs you into AWS IAM Identity Center once, then hands out short lived
credentials on demand. You get a clean command line. Your AI coding agents get
the same credentials over MCP, but only for the accounts and roles you allow,
only for as long as you permit, and every request is written to an audit log.

Everything stays on your machine. grantry talks to AWS and nothing else. No
account, no server, no telemetry. Tokens live in the OS keychain, never in a
plain file, and no secret is ever written to a log.

[![CI](https://github.com/saimeda32/grantry/actions/workflows/ci.yml/badge.svg)](https://github.com/saimeda32/grantry/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

## Try it

No AWS account and no install required. This runs the real broker, policy, and
MCP grant path against a mock Identity Center on your machine: a login, the
roles you can use, a human `grantry run`, and an agent asking for credentials
over MCP. The human run is allowed. The agent is allowed for a dev role and
denied for prod by a sample `*prod*` rule. The audit log shows each decision.
It uses a temporary directory. It does not touch your `~/.aws` config, your OS
keychain, or your real audit log, and it does not use the network.

```bash
uvx grantry demo
```

From a source checkout, `uv run grantry demo` does the same thing.

![grantry in action](docs/demo.gif)

---

## Why grantry exists

Every other credential tool assumes a person is at the keyboard. But agents are
now heavy users of cloud credentials, and they are bad at logging in. They
cannot click a device flow link, and they stall when a session expires. The
common workaround is pasting long lived keys into the agent's environment.
Those keys never expire and are never audited. That is a real security problem.

grantry removes the workaround. The agent asks, grantry checks your rules, and
hands over short lived credentials or a clear refusal. You keep one login, one
policy, and one audit trail across every agent on your machine.

## Install

Install grantry as a persistent command with either tool:

```bash
uv tool install grantry
# or
pipx install grantry
```

Now `grantry --help` and `grantry demo` work from anywhere. To run the demo
once without installing (a throwaway environment, nothing added to your PATH):

```bash
uvx grantry demo
```

Or from source:

```bash
git clone https://github.com/saimeda32/grantry
cd grantry
uv sync
uv run grantry --help
```

To upgrade later: `uv tool upgrade grantry` (or `pipx upgrade grantry`).

Works on macOS, Linux, and Windows. Python 3.10 or newer.

Homebrew is not provided. grantry is a Python CLI, so `uv tool install` and
`pipx` are the fast, idiomatic way to get it, and they work the same on macOS and
Linux. (A Homebrew formula would compile several dependencies from source on
every install and is not worth the friction for a single-maintainer tap.)

## Quick start

If you do not have IAM Identity Center yet, run `grantry demo` above instead of
these steps. It needs no AWS account.

```bash
# 1. Point grantry at your Identity Center, just once. It remembers.
grantry login --start-url https://your-org.awsapps.com/start --region us-east-1

# 2. See what you can reach.
grantry ls

# 3. Run any command as a role. That is all you need as a human.
grantry run my-dev.AWSReadOnlyAccess -- aws s3 ls

# 4. Optional: only when you want AI agents to use grantry, write a policy
#    that decides which roles they may assume, then edit it.
grantry init
```

`grantry login` also writes matching profiles into `~/.aws/config` for every
account and role you can reach, so the native `aws` CLI, boto3, and Terraform
work with no grantry in the loop: just `aws --profile <account>.<role> ...`. The
identity you type for grantry is the same string as the profile name, so
`grantry run acme-prod.AWSReadOnlyAccess` and `aws --profile acme-prod.AWSReadOnlyAccess`
name the exact same thing. Use either grantry or the plain AWS tooling, whichever
you prefer. It reconciles
safely and never touches profiles you wrote by hand. Pass `--no-populate` (or set
`GRANTRY_NO_POPULATE=1`) if you would rather manage `~/.aws/config` yourself and
run `grantry populate` on demand.

On a large organization, listing every role and writing every profile can take a
moment, so `grantry login` does it in the background and returns as soon as you
are authenticated; your roles and profiles land a moment later. Pass `--wait` to
load them before the command returns (this is automatic in a non-interactive
context such as CI, so nothing depends on timing).

### Route native tools through grantry (audited)

If you want every native credential fetch to go through grantry, so it is
checked against your policy and written to the audit log, add a
`credential_process` profile instead of a plain SSO profile:

```ini
[profile prod-readonly]
credential_process = grantry credential-process --identity prod.AWSReadOnlyAccess
region = us-east-1
```

Now `aws --profile prod-readonly ...`, boto3, and Terraform all get their
credentials from grantry. This is also how you make grantry a real boundary for
a sandboxed agent: give the sandbox only a `credential_process` profile with
`--caller agent`, and the agent cannot reach anything the policy denies.

### Tab-complete your identities

You do not have to type `account.role` by hand. `pipx` and `pip` cannot set up
shell completion for you, so grantry does it in one command:

```bash
grantry completion --install     # detects your shell, adds it to your rc file
exec $SHELL                       # or restart your terminal
```

Not sure? Just run `grantry completion` and it prints what to do.

Then TAB fills in your identities for `run`, `switch`, `console`, and after
`--as` / `--identity` / `--profile`. To wire it up by hand instead, source the
script from your rc file: `source <(grantry completion zsh)` (or `bash`), or
`grantry completion fish | source`.

Shell completion is prefix-based, so it matches on the account name first. For
"type a few letters, anywhere in the name" filtering, use the picker: run a
command with no identity (for example `grantry switch` or
`grantry admin assignments --visualize`) and type to narrow the list. The cache
completion reads refreshes whenever you run `grantry ls`.

### Optional defaults

If you get tired of passing the same flags, set defaults in
`~/.grantry/config.toml`. Every key is optional:

```toml
[defaults]
ttl = "30m"                                   # default lifetime for run/switch/console
start_url = "https://your-org.awsapps.com/start"  # so you can skip it on first login
region = "us-east-1"
```

These are only fallbacks. A flag, an environment variable, or the instance grantry
already remembered always wins.

## Commands

| Command | What it does |
|---|---|
| `grantry demo` | Walk through login, a human run, and an agent MCP request against a mock Identity Center. No AWS account. |
| `grantry login` | Log in to Identity Center once, for all accounts and roles. |
| `grantry ls` | List the account and role identities you can use. |
| `grantry run <id> -- <cmd>` | Run a command as a chosen identity. |
| `grantry switch [id]` | Print shell exports to adopt an identity. Omit the id to pick interactively. |
| `grantry console [id]` | Open the AWS console in your browser as an identity. Omit the id to pick. |
| `grantry credential-process --identity <id>` | Emit credentials as JSON for an AWS config `credential_process` entry, so native `aws`/boto3/Terraform route through grantry. |
| `grantry populate` | Write `~/.aws/config` profiles for your access. Adds, updates, and prunes only its own profiles. |
| `grantry check` | Diagnose your session and access, with clear exit codes. Add `--sandbox` to check whether an agent here has ambient AWS access that bypasses the gate. |
| `grantry status` | A quick overview: instance, session expiry, cached access, policy, audit count. |
| `grantry doctor` | Health-check your setup in one shot: version freshness, session, shell completion, policy, and sandbox exposure, each with a fix. Exits non-zero on a hard failure. |
| `grantry init` | Generate a working policy from your real access. |
| `grantry audit` | Print the grant history, or write an HTML timeline with `--visualize`. |
| `grantry graph` | Write an HTML map of what your agents can reach under the policy. |
| `grantry mcp` | Run grantry as an MCP server for agents. |
| `grantry install [client]` | Add grantry to an AI client's MCP config. Auto detects all if none named. |
| `grantry admin assignments --as <id>` | Crawl who has what across the whole org. Admin only. Add `--snapshot` to save it, `--diff` to see what changed since the last snapshot, or `--visualize --diff` to highlight the change on the graph. |
| `grantry logout` | Clear the saved session for the current instance. |
| `grantry instances` / `grantry use <name>` | List remembered orgs, or switch between them. |
| `grantry install` / `grantry uninstall` | Add or remove grantry from an AI client's MCP config. |
| `grantry completion <shell>` | Print a shell completion script for bash, zsh, or fish. |
| `grantry version` | Print the version. |

## Use it with your AI agents

One command wires grantry into your AI clients:

```bash
grantry install            # auto detect every client you have
grantry install cursor     # or a specific one
grantry install --dry-run  # preview without writing
grantry install --gated    # also make grantry the agent's only credential source
```

Supported: `claude-code`, `claude-desktop`, `cursor`, `windsurf`, `vscode`,
`copilot-cli`.
grantry is added without touching your other MCP servers, and each client gets
its own audit label. Restart the client to load it.

The agent then has four tools: `whoami`, `list_identities`,
`get_credentials(identity, ttl)`, and `check_access(identity)`. If no one is
logged in, the agent can call `request_login`, which notifies you and waits for
your approval, then resumes on its own.

### Make grantry the agent's only credential source

The MCP server is an audited, policy-checked path, but by itself it does not stop
an agent with a shell from using ambient credentials (a populated `aws --profile`,
`AWS_*` env vars, an instance role) and skipping the gate. `--gated` writes
project-scope files that close the easy paths:

```bash
grantry install claude-code --gated   # run inside the repo you want gated
```

It blanks the ambient `AWS_*` variables in the agent's own shell and sets
`GRANTRY_CALLER=agent` (so any `grantry run` it shells out to is deny-by-default),
and drops a short steering note telling the agent to fetch credentials through
`get_credentials`. It does **not** ban the `aws` command: the agent still runs
`aws`/boto3, just only ever with the short-lived, policy-checked credentials
grantry issues. It is written per client where that client allows it (Claude Code
`settings.json`, the VS Code forks' `terminal.integrated.env`); Copilot CLI and
Claude Desktop get the steering note only.

This is defense-in-depth, not a guarantee. It cannot remove `~/.aws/credentials`,
the SSO token cache, or an instance role, and it does not control network egress.
Do not run `grantry populate` for a gated agent (those profiles are reachable via
`aws --profile` and would defeat it). For a hard boundary, run the agent with no
ambient AWS access at all (a container or separate user), with grantry as the only
source.

## Policy

Write `~/.grantry/policy.yaml`, or let `grantry init` generate it from your real
access. See [examples/policy.yaml](examples/policy.yaml).

```yaml
agents:
  allow:
    - identity: "*.AWSReadOnlyAccess"        # read-only role in ANY account
    - identity: "sandbox.*"                   # ANY role, but only in the sandbox account
    - identity: "dev-*.AWSPowerUserAccess"    # power-user role, only in dev-* accounts
  deny:
    - identity: "*prod*.*"                     # nothing at all in production accounts
    - identity: "*.AWSAdministratorAccess"     # no admin role, in any account
  max_ttl: 15m
humans:
  max_ttl: 12h
```

Every identity is `account-name.role-name` (the same string you type for
`grantry run` and `aws --profile`), so you scope by account, by role, or both.
`*` is a wildcard within a segment and does not cross the separator, so
`sandbox.*` means every role in the `sandbox` account, `*.AWSReadOnlyAccess`
means the read-only role in every account, and `dev-*.AWSPowerUserAccess` means
that role only in accounts whose name starts with `dev`. The older `account/role`
slash form is still accepted, so existing policies keep working.

Three rules govern it:

1. A deny always beats an allow.
2. For agents, anything not allowed is refused. Safe by default.
3. For you, anything not mentioned is allowed.

A note on TTL and AWS: grantry cannot shorten an SSO credential below the
lifetime AWS issues it with, because the reserved SSO roles do not allow client
side re assumption. grantry reports the real AWS expiration and adds an advisory
when a credential outlives your policy cap. The real control for short sessions
is the permission set session duration, set by an admin in IAM Identity Center.

## Admin: see who has what across the org

```bash
grantry admin assignments --visualize        # omit --as to pick the admin role
```

![Organization access graph](docs/access-graph.png)

This crawls the whole organization and writes an interactive, self-contained
HTML graph of principals, permission sets, and accounts, with the links between
them.

Click any node to trace its access; a group shows its members, a permission set
its policies, an account its OU:

![Navigating the access graph](docs/access-graph.gif) It is safe to offer because AWS is the gatekeeper: only an identity that
can assume a management or delegated admin role gets any data. The crawl caches
principal names and uses retry hardening, so it handles organizations with
thousands of assignments.

The graph is built for an access review, not just a picture:

- **Privilege at a glance** — permission sets are coloured by level (admin,
  power, developer, read-only), and **production accounts are flagged from their
  AWS Organizations `Environment` tag** (falling back to the account name only
  when there is no tag, and saying so when it guesses).
- **Risk KPIs** — admin grants, admin-in-production, and principals with admin.
- **Search** any principal, permission set, or account, and toggle a **table
  view**.
- **Click any node** to trace its full access (everything else dims). A group
  expands to its **members**; a permission set shows its **session duration,
  managed policies, and inline policy**; an account shows its **Organizational
  Unit**. Group members, policy details, and OUs need the crawl role to have the
  matching read permissions; the page says so when it cannot read them.
- **Export** the assignments as CSV or the graph as SVG.

Use `--snapshot` to save a crawl and `--diff` to see what changed since the last
one. Add `--visualize --diff` to render the change **on the graph**: newly added
access is ringed green, removed access is drawn as red dashed lines between the
nodes that remain, and a banner plus "Added access" and "Removed access" lists
spell out every change since the baseline (so a new grant on a node that already
existed is never missed).

![Access graph snapshot diff](docs/access-graph-diff.png)

## How your data is stored

grantry uses no database. It is a single user local tool.

- **Secrets** (SSO tokens) live in the OS keychain, through `keyring`.
- **State** lives as plain files in `~/.grantry/`: `instance.json`,
  `policy.yaml`, and an append only `audit.jsonl` (mode 0600).
- **Interop**: `grantry login` also writes the AWS CLI token cache in
  `~/.aws/sso/cache/`, the same file `aws sso login` writes, so the native
  tools work.

Everything survives reboots. To remove grantry state: `grantry logout` and
`rm -rf ~/.grantry`.

## Security

- Secrets (SSO tokens, refresh tokens) live in the OS keychain. Logging redacts
  tokens in one place, including exception tracebacks.
- The MCP server is not a network service. It talks to the agent that started
  it over stdio.
- Every grant is recorded in `~/.grantry/audit.jsonl`, and never includes the
  credentials themselves.
- Releases are built and published from GitHub with Trusted Publishing (no stored
  PyPI token) and carry a PEP 740 build-provenance attestation, so every file on
  PyPI is verifiable back to the workflow that built it. See "Verifying a release"
  in [SECURITY.md](SECURITY.md).

Read this honestly before relying on grantry as a control: the policy gate only
covers the MCP door. An agent that also has a shell could otherwise run
`grantry run <account.role>` (evaluated as a trusted human) or, if you have run
`grantry populate`, use `aws --profile ...` directly, bypassing the gate. Set
`GRANTRY_CALLER=agent` in the agent's environment so every grantry command is
evaluated under your deny-by-default `agents` policy, and run the agent with no
ambient AWS access. Run `grantry check --sandbox` inside the agent's environment
to verify that: it reports any credential env vars, static credentials file, or
native profiles that would let the agent go around grantry, and exits non-zero if
it finds any, so you can wire it into a sandbox startup check. And
`get_credentials` returns credentials as text into the agent's context. See
[SECURITY.md](SECURITY.md) for the full picture and to report a vulnerability.

## Roadmap

grantry covers AWS IAM Identity Center today. Next up is making the policy gate a
real boundary through sandbox isolation, deeper access review, more clouds
(Azure, then GCP), and team mode. See [ROADMAP.md](ROADMAP.md) for the full plan.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). In short: fork, branch, write a test,
keep `ruff`, `mypy`, and `pytest` green, open a pull request. By taking part you
agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Notable changes are recorded
in the [changelog](CHANGELOG.md).

## License

[Apache 2.0](LICENSE).
