"""`grantry demo`: the broker, policy, and MCP grant path with no AWS account.

The command is a scripted walkthrough. It logs in to a mock Identity Center,
lists identities, runs a local command as a human, then acts as an agent over
an in-memory MCP session: one allowed `get_credentials` and one denied by a
prod rule. Every decision is printed from the audit log.

Nothing here reads or writes `~/.aws`, the OS keychain, or the user's grantry
state directory. Secrets stay in a memory store and files stay in a temporary
directory that is removed before the command returns.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
import tempfile
from datetime import datetime, timezone

import mcp.types as mcp_types

from grantry.audit import AuditLog
from grantry.broker import Broker
from grantry.config import state_path
from grantry.mcp_server import build_mcp
from grantry.policy import Policy
from grantry.providers.demo import (
    DEMO_ACCESS_KEY_ID,
    DEMO_DEV,
    DEMO_PROD,
    DEMO_REGION,
    DEMO_SECRET_ACCESS_KEY,
    DemoProvider,
)
from grantry.secrets import SecretStore
from grantry.ttl import format_ttl

# The sample an agent is checked against. A read-only role is allowed in any
# account, then a prod deny wins over that allow. Humans have no deny, so the
# same prod role is still available to a person. This file is written only
# inside the demo's temporary directory.
DEMO_POLICY = """\
# Demo policy. This file lives only in a temporary directory.
agents:
  allow:
    - identity: "*.AWSReadOnlyAccess"
  deny:
    - identity: "*prod*.*"
  max_ttl: 15m
humans:
  max_ttl: 12h
"""

_AGENT_LABEL = "demo-agent"

# A local program, not an AWS call. It prints the key id only when the value
# is one of the demo provider's fake keys, so a bug that leaked a real
# credential from the parent environment would not echo it.
_HUMAN_CODE = (
    "import os,sys; "
    "k=os.environ.get('AWS_ACCESS_KEY_ID',''); "
    "t=os.environ.get('AWS_SESSION_TOKEN',''); "
    "ok=k.startswith('DEMO') and t.startswith('demo-session-'); "
    "print('AWS_ACCESS_KEY_ID='+(k if ok else 'NOT-A-DEMO-KEY')); "
    "print('session token present: '+('yes' if ok else 'no')); "
    "sys.exit(0 if ok else 1)"
)


class _MemorySecretStore(SecretStore):
    """Session tokens for the demo. Never calls the OS keychain."""

    def __init__(self) -> None:
        self._values: dict[str, str] = {}

    def put(self, name: str, value: str) -> None:
        self._values[name] = value

    def get(self, name: str) -> str | None:
        return self._values.get(name)

    def delete(self, name: str) -> None:
        self._values.pop(name, None)


class _DemoLogin:
    def on_verification(self, verification_uri: str, user_code: str) -> None:
        _echo("Mock device flow. No browser is opened and nothing is contacted.")
        _echo(f"  uri:  {verification_uri}")
        _echo(f"  code: {user_code}")

    def wait(self) -> None:
        _echo("Approved locally.")


def _echo(text: str = "") -> None:
    # Flush so a child process (the human `grantry run`) cannot write its
    # stdout ahead of the header when this command's own stdout is a pipe.
    print(text, flush=True)


def _iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _step(command: str) -> None:
    _echo()
    _echo(f"$ {command}")


def run_demo(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="grantry demo",
        description=(
            "Run grantry against a mock Identity Center. No AWS account, no "
            "network, and no changes to your ~/.aws config, OS keychain, or "
            "audit log."
        ),
    )
    parser.parse_args([] if argv is None else argv)
    return _execute()


def _execute() -> int:
    previous = os.environ.get("GRANTRY_HOME")
    code = 1
    try:
        with tempfile.TemporaryDirectory(prefix="grantry-demo-") as home:
            os.environ["GRANTRY_HOME"] = home
            try:
                code = _walkthrough()
            except Exception as exc:
                print(f"DEMO failed: {exc}", file=sys.stderr)
                code = 1
        if code == 0:
            _echo()
            _echo("DEMO complete.")
            _echo("The temporary directory has been removed.")
            _echo(
                "No credentials were sent to AWS. Your ~/.aws config, OS keychain, "
                "and audit log were not changed."
            )
        else:
            print("The temporary demo directory has been removed.", file=sys.stderr)
        return code
    finally:
        if previous is None:
            os.environ.pop("GRANTRY_HOME", None)
        else:
            os.environ["GRANTRY_HOME"] = previous


def _walkthrough() -> int:
    _echo("grantry demo")
    _echo()
    _echo("DEMO. Mock Identity Center, running entirely on this machine.")
    _echo("No AWS account, no network, and no browser.")
    _echo("Your ~/.aws config, OS keychain, and grantry audit log are not used.")
    _echo("State for this run is a temporary directory and is deleted on exit.")
    _echo("Credentials printed below are fake and are not sent anywhere.")
    _echo()
    _echo("Sample policy:")
    _echo(DEMO_POLICY.rstrip())

    policy_path = state_path("policy.yaml")
    policy_path.write_text(DEMO_POLICY)
    audit = AuditLog()
    broker = Broker(
        DemoProvider(),
        Policy.load(policy_path),
        audit,
        _MemorySecretStore(),
        clock_iso=_iso_now,
        # Do not mirror the session into the AWS CLI cache. That writes ~/.aws.
    )

    _step("grantry login")
    session = broker.login(_DemoLogin())
    _echo(f"Logged in to {session.start_url} (region {session.region}).")

    _step("grantry ls")
    for ident in sorted(broker.identities(), key=lambda item: item.key):
        _echo(ident.key)
    _echo("The list is what the mock Identity Center would return.")
    _echo("The policy above, not the list, decides what an agent may use.")

    code = _human_run(broker)
    if code != 0:
        print(f"DEMO: the human command exited {code}.", file=sys.stderr)
        return code

    allowed, denied = asyncio.run(_agent_grants(broker))
    if DEMO_ACCESS_KEY_ID not in allowed or DEMO_SECRET_ACCESS_KEY not in allowed:
        print("DEMO: expected the dev role to be allowed for the agent.", file=sys.stderr)
        return 1
    if "No credentials were issued" not in denied or DEMO_ACCESS_KEY_ID in denied:
        print("DEMO: expected the prod role to be denied for the agent.", file=sys.stderr)
        return 1

    return _print_audit(audit)


def _human_run(broker: Broker) -> int:
    # Imported lazily so importing this module does not import the CLI.
    from grantry.cli import _cmd_run

    # This scripted step is the human door, even when the parent environment
    # has GRANTRY_CALLER=agent (that variable is how a real agent shell is
    # classified). The MCP session below is the agent door.
    previous = os.environ.pop("GRANTRY_CALLER", None)
    try:
        _step(f"grantry run {DEMO_DEV.key} -- python -c '...'")
        return _cmd_run(
            broker,
            DEMO_REGION,
            DEMO_DEV.key,
            "1h",
            [sys.executable, "-c", _HUMAN_CODE],
        )
    finally:
        if previous is not None:
            os.environ["GRANTRY_CALLER"] = previous


async def _agent_grants(broker: Broker) -> tuple[str, str]:
    """One allowed and one denied get_credentials, over an in-memory MCP session.

    This is the same client call an agent makes. The transport is a pair of
    memory streams, so the call never opens a socket.
    """
    from mcp.shared.memory import create_connected_server_and_client_session

    # FastMCP() calls logging.basicConfig(level=INFO). That prints protocol
    # lines ("Processing request of type CallToolRequest") into this transcript
    # and would leave a new handler on the root logger after the demo exits.
    root = logging.getLogger()
    mcp_logger = logging.getLogger("mcp")
    previous_level = root.level
    previous_handlers = list(root.handlers)
    previous_mcp_level = mcp_logger.level
    try:
        mcp = build_mcp(broker, caller_label=_AGENT_LABEL)
        mcp_logger.setLevel(logging.WARNING)
        _drop_added_log_handlers(root, previous_handlers)
        root.setLevel(previous_level)
        async with create_connected_server_and_client_session(
            mcp, raise_exceptions=True
        ) as session:
            _step(f"agent, over MCP: get_credentials {DEMO_DEV.key} ttl=1h")
            _echo("The agent asked for 1h. The policy caps agent credentials at 15m.")
            allowed = _tool_text(
                await session.call_tool(
                    "get_credentials",
                    {"identity": DEMO_DEV.key, "ttl": "1h"},
                )
            )
            _echo(allowed)
            _step(f"agent, over MCP: get_credentials {DEMO_PROD.key} ttl=15m")
            _echo("This role matches the read-only allow and the prod deny. The deny wins.")
            denied = _tool_text(
                await session.call_tool(
                    "get_credentials",
                    {"identity": DEMO_PROD.key, "ttl": "15m"},
                )
            )
            _echo(denied)
        return allowed, denied
    finally:
        _drop_added_log_handlers(root, previous_handlers)
        root.setLevel(previous_level)
        mcp_logger.setLevel(previous_mcp_level)


def _drop_added_log_handlers(root: logging.Logger, previous: list[logging.Handler]) -> None:
    for handler in list(root.handlers):
        if handler not in previous:
            root.removeHandler(handler)
            handler.close()


def _tool_text(result: mcp_types.CallToolResult) -> str:
    parts: list[str] = []
    for block in result.content:
        if isinstance(block, mcp_types.TextContent):
            parts.append(block.text)
    if result.isError and not parts:
        return "MCP tool call failed."
    return "\n".join(parts)


def _print_audit(audit: AuditLog) -> int:
    _step("grantry audit")
    entries = audit.entries()
    if len(entries) != 3:
        print(f"DEMO: expected 3 audit entries, found {len(entries)}.", file=sys.stderr)
        return 1
    for entry in entries:
        verdict = "allow" if entry["allowed"] else "deny"
        ttl = format_ttl(int(entry["capped_ttl"])) if entry["allowed"] else "none"
        _echo(
            f"{entry['at']} {entry['caller']} {entry['identity']} "
            f"{verdict} ttl={ttl} ({entry['reason']})"
        )
    _echo("The audit records the decision only. It does not contain credentials.")
    return 0
