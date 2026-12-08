"""The no-AWS demo must exercise the real grant path and touch nothing real."""

import json
import os
import socket
import tempfile
import time
import urllib.request
import webbrowser

import pytest

from grantry.cli import main
from grantry.demo import DEMO_POLICY
from grantry.policy import Policy
from grantry.providers.demo import (
    DEMO_ACCESS_KEY_ID,
    DEMO_DEV,
    DEMO_PROD,
    DEMO_SANDBOX,
    DEMO_SECRET_ACCESS_KEY,
    DEMO_START_URL,
    DemoProvider,
)


class _Handler:
    def __init__(self):
        self.events = []

    def on_verification(self, uri, code):
        self.events.append(("verify", uri, code))

    def wait(self):
        self.events.append(("wait",))


def _forbid_sleep(*_args, **_kwargs):
    raise AssertionError("slept")


def test_demo_provider_login_lists_and_mints_locally(monkeypatch):
    monkeypatch.setattr(time, "sleep", _forbid_sleep)
    handler = _Handler()
    provider = DemoProvider()
    session = provider.start_login(handler)
    assert handler.events[0][0] == "verify"
    assert handler.events[1] == ("wait",)
    assert session.start_url == DEMO_START_URL
    assert session.expires_at > time.time()

    keys = [ident.key for ident in provider.list_identities(session)]
    assert keys == [DEMO_DEV.key, DEMO_PROD.key, DEMO_SANDBOX.key]

    creds = provider.mint(session, DEMO_DEV, 900)
    assert creds.access_key_id == DEMO_ACCESS_KEY_ID
    assert creds.secret_access_key == DEMO_SECRET_ACCESS_KEY
    assert creds.session_token.startswith("demo-session-")
    assert not creds.access_key_id.startswith(("AKIA", "ASIA"))
    assert creds.expiration > time.time()

    renewed = provider.refresh(session)
    assert renewed.access_token != session.access_token
    assert renewed.start_url == session.start_url


def test_sample_policy_allows_dev_denies_prod_for_agents(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text(DEMO_POLICY)
    policy = Policy.load(path)

    allowed = policy.evaluate(DEMO_DEV, 3600, "agent")
    denied = policy.evaluate(DEMO_PROD, 900, "agent")
    human_prod = policy.evaluate(DEMO_PROD, 3600, "human")

    assert allowed.allowed
    assert allowed.capped_ttl == 900
    assert allowed.matched_rule == "*.AWSReadOnlyAccess"
    assert not denied.allowed
    assert denied.matched_rule == "*prod*.*"
    assert human_prod.allowed


def test_demo_transcript_shows_login_run_mcp_and_audit(capfd):
    import logging

    root = logging.getLogger()
    handlers_before = list(root.handlers)
    level_before = root.level
    rc = main(["demo"])
    # capfd sees the child process too. capsys only sees the parent's sys.stdout,
    # so the `grantry run` program's lines would be missing.
    out, err = capfd.readouterr()
    assert rc == 0, err
    assert err == ""
    assert "Processing request" not in out
    assert list(root.handlers) == handlers_before
    assert root.level == level_before

    assert out.startswith("grantry demo\n")
    assert "DEMO. Mock Identity Center" in out
    assert "No AWS account, no network, and no browser." in out
    assert "OS keychain" in out
    assert "~/.aws" in out
    assert "*.AWSReadOnlyAccess" in out
    assert "*prod*.*" in out
    assert "DEMO-1234" in out
    assert f"Logged in to {DEMO_START_URL}" in out
    for key in (DEMO_DEV.key, DEMO_PROD.key, DEMO_SANDBOX.key):
        assert key in out

    run_at = out.index(f"$ grantry run {DEMO_DEV.key}")
    key_at = out.index(f"AWS_ACCESS_KEY_ID={DEMO_ACCESS_KEY_ID}")
    assert run_at < key_at
    assert "session token present: yes" in out

    allow_at = out.index(f"get_credentials {DEMO_DEV.key}")
    deny_at = out.index(f"get_credentials {DEMO_PROD.key}")
    audit_at = out.index("$ grantry audit")
    assert key_at < allow_at < deny_at < audit_at

    allowed = out[allow_at:deny_at]
    denied = out[deny_at:audit_at]
    audit = out[audit_at:]
    assert DEMO_SECRET_ACCESS_KEY in allowed
    assert "No credentials were issued" in denied
    assert DEMO_ACCESS_KEY_ID not in denied
    assert DEMO_SECRET_ACCESS_KEY not in denied
    assert "demo-session-" not in denied

    assert f"human {DEMO_DEV.key} allow ttl=1h" in audit
    assert f"demo-agent {DEMO_DEV.key} allow ttl=15m" in audit
    assert "allowed by rule '*.AWSReadOnlyAccess'" in audit
    assert f"demo-agent {DEMO_PROD.key} deny ttl=none" in audit
    assert "denied by deny rule '*prod*.*'" in audit
    assert DEMO_ACCESS_KEY_ID not in audit
    assert DEMO_SECRET_ACCESS_KEY not in audit
    assert "demo-session-" not in audit
    assert "demo-access-token" not in audit
    assert "DEMO complete." in out
    assert "temporary directory has been removed" in out


def test_demo_drives_the_real_grant_and_mcp_client(monkeypatch):
    from mcp.client.session import ClientSession

    from grantry.broker import Broker

    grants = []
    mcp_calls = []
    real_grant = Broker.grant
    real_call = ClientSession.call_tool

    def spy_grant(self, ident_key, requested_ttl, caller, caller_label=None):
        grants.append((ident_key, requested_ttl, caller, caller_label))
        return real_grant(self, ident_key, requested_ttl, caller, caller_label=caller_label)

    async def spy_call(self, name, arguments=None, *args, **kwargs):
        mcp_calls.append((name, dict(arguments or {})))
        return await real_call(self, name, arguments, *args, **kwargs)

    monkeypatch.setattr(Broker, "grant", spy_grant)
    monkeypatch.setattr(ClientSession, "call_tool", spy_call)

    assert main(["demo"]) == 0
    assert grants == [
        (DEMO_DEV.key, 3600, "human", None),
        (DEMO_DEV.key, 3600, "agent", "demo-agent"),
        (DEMO_PROD.key, 900, "agent", "demo-agent"),
    ]
    assert mcp_calls == [
        ("get_credentials", {"identity": DEMO_DEV.key, "ttl": "1h"}),
        ("get_credentials", {"identity": DEMO_PROD.key, "ttl": "15m"}),
    ]


def test_demo_does_not_touch_user_state_keychain_or_network(tmp_path, monkeypatch, memory_keyring):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("GRANTRY_HOME", raising=False)
    monkeypatch.delenv("AWS_CONFIG_FILE", raising=False)
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE", raising=False)
    monkeypatch.setenv("GRANTRY_SSO_START_URL", "https://secret.awsapps.com/start")
    monkeypatch.setenv("GRANTRY_SSO_REGION", "eu-west-1")

    grantry_dir = home / ".grantry"
    grantry_dir.mkdir()
    audit = grantry_dir / "audit.jsonl"
    audit.write_text("SENTINEL\n")
    policy = grantry_dir / "policy.yaml"
    policy.write_text("agents: {}\n")
    aws = home / ".aws"
    (aws / "sso" / "cache").mkdir(parents=True)
    config = aws / "config"
    config.write_text("# sentinel\n")

    def forbid(what):
        def boom(*_args, **_kwargs):
            raise AssertionError(f"demo called {what}")

        return boom

    import keyring

    monkeypatch.setattr(keyring, "set_password", forbid("keyring.set_password"))
    monkeypatch.setattr(keyring, "get_password", forbid("keyring.get_password"))
    monkeypatch.setattr(keyring, "delete_password", forbid("keyring.delete_password"))
    monkeypatch.setattr(memory_keyring, "set_password", forbid("keyring.set_password"))
    monkeypatch.setattr(memory_keyring, "get_password", forbid("keyring.get_password"))
    monkeypatch.setattr(memory_keyring, "delete_password", forbid("keyring.delete_password"))
    # Windows ProactorEventLoop builds its self-pipe with socket.socketpair(),
    # which connects to 127.0.0.1. That is the event loop, not a network call.
    # Every other destination, including on Windows, is still a failure.
    loopback = {"127.0.0.1", "::1", "localhost"}
    real_connect = socket.socket.connect
    real_create_connection = socket.create_connection

    def host_of(address):
        if isinstance(address, tuple) and address:
            return address[0]
        return None

    def guarded_connect(self, address, *args, **kwargs):
        if os.name == "nt" and host_of(address) in loopback:
            return real_connect(self, address, *args, **kwargs)
        raise AssertionError(f"demo connected to {address!r}")

    def guarded_create_connection(address, *args, **kwargs):
        if os.name == "nt" and host_of(address) in loopback:
            return real_create_connection(address, *args, **kwargs)
        raise AssertionError(f"demo create_connection to {address!r}")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(urllib.request, "urlopen", forbid("urllib.request.urlopen"))
    monkeypatch.setattr(webbrowser, "open", forbid("webbrowser.open"))

    import grantry.awscli_cache as awscli_cache
    import grantry.cli as climod

    monkeypatch.setattr(awscli_cache, "write_sso_cache", forbid("write_sso_cache"))
    monkeypatch.setattr(climod, "build_broker", forbid("build_broker"))

    assert main(["demo"]) == 0
    assert audit.read_text() == "SENTINEL\n"
    assert policy.read_text() == "agents: {}\n"
    assert config.read_text() == "# sentinel\n"
    assert list((aws / "sso" / "cache").iterdir()) == []
    assert sorted(p.name for p in grantry_dir.iterdir()) == ["audit.jsonl", "policy.yaml"]
    assert "GRANTRY_HOME" not in os.environ


def test_demo_state_dir_holds_the_audit_and_no_secrets(tmp_path, monkeypatch):
    kept = tmp_path / "demo-home"

    class _Kept:
        def __init__(self, *args, **kwargs):
            self.name = str(kept)

        def __enter__(self):
            os.makedirs(self.name, exist_ok=True)
            return self.name

        def __exit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setattr(tempfile, "TemporaryDirectory", _Kept)
    assert main(["demo"]) == 0

    files = [p for p in kept.rglob("*") if p.is_file()]
    blob = "\n".join(p.read_text(encoding="utf-8") for p in files)
    assert "demo-access-token" not in blob
    assert "demo-refresh-token" not in blob
    assert DEMO_SECRET_ACCESS_KEY not in blob
    assert DEMO_ACCESS_KEY_ID not in blob
    assert (kept / "policy.yaml").read_text(encoding="utf-8") == DEMO_POLICY
    entries = [
        json.loads(line)
        for line in (kept / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert entries[-1]["caller"] == "demo-agent"
    assert entries[-1]["identity"] == DEMO_PROD.key
    assert entries[-1]["allowed"] is False
    assert entries[-1]["matched_rule"] == "*prod*.*"


def test_demo_ignores_instance_flags_and_restores_home(tmp_path, monkeypatch, capsys):
    configured = tmp_path / "configured"
    configured.mkdir()
    (configured / "audit.jsonl").write_text("KEEP\n")
    monkeypatch.setenv("GRANTRY_HOME", str(configured))

    rc = main(
        [
            "--start-url",
            "https://secret.awsapps.com/start",
            "--region",
            "us-east-1",
            "demo",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "secret.awsapps.com" not in out
    assert DEMO_START_URL in out
    assert (configured / "audit.jsonl").read_text() == "KEEP\n"
    assert not (configured / "policy.yaml").exists()
    assert os.environ["GRANTRY_HOME"] == str(configured)


def test_demo_help_and_unknown_args_do_not_create_state(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("GRANTRY_HOME", raising=False)

    with pytest.raises(SystemExit) as help_exit:
        main(["demo", "--help"])
    assert help_exit.value.code == 0
    assert "mock Identity Center" in capsys.readouterr().out
    assert not (home / ".grantry").exists()

    with pytest.raises(SystemExit) as bad_exit:
        main(["demo", "--populate"])
    assert bad_exit.value.code == 2
    assert not (home / ".grantry").exists()


def test_help_lists_demo(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("GRANTRY_HOME", str(tmp_path))
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "demo" in capsys.readouterr().out


def test_demo_human_step_stays_human_if_caller_env_is_agent(monkeypatch, capfd):
    monkeypatch.setenv("GRANTRY_CALLER", "agent")
    assert main(["demo"]) == 0
    out = capfd.readouterr().out
    assert f"human {DEMO_DEV.key} allow" in out
    assert os.environ["GRANTRY_CALLER"] == "agent"


def test_verbose_before_demo_still_runs(capsys):
    assert main(["-v", "demo"]) == 0
    assert "DEMO complete." in capsys.readouterr().out
