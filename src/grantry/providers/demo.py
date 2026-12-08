"""A mock Identity Center for `grantry demo`.

No network, no browser, and no real credentials. Login succeeds locally, the
identity list is fixed, and minted keys are obviously fake. The demo command is
the only caller. It keeps secrets in memory and files in a temporary directory.
"""

from __future__ import annotations

import time

from grantry.identity import Identity
from grantry.providers.base import (
    Credentials,
    InteractionHandler,
    RefreshExpiredError,
    Session,
)

DEMO_START_URL = "https://demo.grantry.local/start"
DEMO_REGION = "us-east-1"
DEMO_VERIFICATION_URI = "https://demo.grantry.local/device"
DEMO_USER_CODE = "DEMO-1234"

# Obviously not AWS access keys (those start with AKIA or ASIA) and not a
# secret anyone could mistake for a live credential.
DEMO_ACCESS_KEY_ID = "DEMOACCESSKEY00000001"
DEMO_SECRET_ACCESS_KEY = "demo-secret-not-a-real-key"
DEMO_SESSION_PREFIX = "demo-session-"

DEMO_DEV = Identity("000000000001", "acme-dev", "AWSReadOnlyAccess")
DEMO_PROD = Identity("000000000002", "acme-prod", "AWSReadOnlyAccess")
DEMO_SANDBOX = Identity("000000000003", "acme-sandbox", "AWSPowerUserAccess")
DEMO_IDENTITIES: tuple[Identity, ...] = (DEMO_DEV, DEMO_PROD, DEMO_SANDBOX)

_SESSION_TTL = 8 * 3600


class DemoProvider:
    """In-process stand-in for IAM Identity Center. Every method returns
    immediately. None of them open a socket or read the caller's AWS config.
    """

    def __init__(self) -> None:
        self.start_url = DEMO_START_URL
        self.region = DEMO_REGION

    def name(self) -> str:
        return "demo"

    def start_login(self, handler: InteractionHandler) -> Session:
        handler.on_verification(DEMO_VERIFICATION_URI, DEMO_USER_CODE)
        handler.wait()
        return self._session(access_token="demo-access-token")

    def refresh(self, session: Session) -> Session:
        if not session.refresh_token:
            raise RefreshExpiredError("demo session has no refresh token")
        return self._session(access_token="demo-access-token-refreshed", session=session)

    def list_identities(self, session: Session) -> list[Identity]:
        if not session.access_token:
            return []
        return list(DEMO_IDENTITIES)

    def mint(self, session: Session, ident: Identity, ttl: int) -> Credentials:
        if not session.access_token:
            raise RuntimeError("demo provider requires a session")
        if ttl < 0:
            raise ValueError("ttl must be non-negative")
        # Honor the policy cap. Real AWS SSO credentials cannot be shortened
        # client-side; the demo provider can, so the transcript shows the cap
        # actually applied.
        return Credentials(
            access_key_id=DEMO_ACCESS_KEY_ID,
            secret_access_key=DEMO_SECRET_ACCESS_KEY,
            session_token=f"{DEMO_SESSION_PREFIX}{ident.key}-{ttl}",
            expiration=time.time() + ttl,
        )

    def _session(self, access_token: str, session: Session | None = None) -> Session:
        client_secret = "demo-client-secret"
        if session is not None and session.client_secret:
            client_secret = session.client_secret
        return Session(
            start_url=self.start_url,
            region=self.region,
            access_token=access_token,
            expires_at=time.time() + _SESSION_TTL,
            refresh_token="demo-refresh-token",
            client_id="demo-client",
            client_secret=client_secret,
        )
