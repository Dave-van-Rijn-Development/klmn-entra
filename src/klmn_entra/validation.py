from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import jwt
from jwt import PyJWKClient

from klmn_entra.errors import InvalidToken, KeySetUnavailable
from klmn_entra.settings import EntraSettings

ALGORITHMS = ['RS256']
REQUIRED_CLAIMS = ['exp', 'iat', 'nbf', 'aud', 'iss', 'tid', 'oid']
# Keys are refetched earlier when a token names an unknown `kid`.
JWKS_LIFESPAN_SECONDS = 3600
JWKS_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class EntraClaims:
    oid: str
    tid: str
    azp: str | None
    scopes: frozenset[str]
    preferred_username: str | None
    email: str | None
    name: str | None
    raw: Mapping[str, Any] = field(repr=False, compare=False)

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> 'EntraClaims':
        return cls(
            oid=str(payload['oid']).lower(),
            tid=str(payload['tid']).lower(),
            azp=_lower_or_none(payload.get('azp')),
            scopes=frozenset(str(payload.get('scp') or '').split()),
            preferred_username=_str_or_none(payload.get('preferred_username')),
            email=_str_or_none(payload.get('email')),
            name=_str_or_none(payload.get('name')),
            raw=dict(payload),
        )

    def candidate_emails(self) -> list[str]:
        """Lower-cased `preferred_username`, then `email`, for first-login linking."""
        emails: list[str] = []
        for value in (self.preferred_username, self.email):
            if value and (email := value.strip().lower()) not in emails:
                emails.append(email)
        return emails


class TokenValidator:
    def __init__(self, settings: EntraSettings, jwks_client: PyJWKClient | None = None):
        self.settings = settings
        self._jwks_client = jwks_client or PyJWKClient(
            settings.jwks_uri, cache_jwk_set=True, lifespan=JWKS_LIFESPAN_SECONDS, timeout=JWKS_TIMEOUT_SECONDS
        )

    def validate(self, token: str) -> EntraClaims:
        """Return the claims of a valid Entra v2 access token for our API, or raise."""
        try:
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
        except jwt.PyJWKClientConnectionError as exc:
            raise KeySetUnavailable(str(exc)) from exc
        except jwt.PyJWTError as exc:
            raise InvalidToken(str(exc)) from exc
        try:
            payload = jwt.decode(
                token, signing_key.key, algorithms=ALGORITHMS, audience=self.settings.api_client_id,
                issuer=self.settings.issuer, options={'require': REQUIRED_CLAIMS},
            )
        except jwt.PyJWTError as exc:
            raise InvalidToken(str(exc)) from exc

        claims = EntraClaims.from_payload(payload)
        if claims.tid != self.settings.tenant_id:
            raise InvalidToken(f'Token is for tenant {claims.tid}')
        if self.settings.required_scope not in claims.scopes:
            raise InvalidToken(f'Token lacks scope {self.settings.required_scope}')
        if self.settings.allowed_client_ids and claims.azp not in self.settings.allowed_client_ids:
            raise InvalidToken(f'Token was requested by client {claims.azp}, which is not allowed')
        return claims


def _str_or_none(value: Any) -> str | None:
    return str(value) if value else None


def _lower_or_none(value: Any) -> str | None:
    return str(value).lower() if value else None
