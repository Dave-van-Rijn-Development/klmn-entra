import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

AUTHORITY = 'https://login.microsoftonline.com'

TENANT_ID = 'entra_tenant_id'
API_CLIENT_ID = 'entra_api_client_id'
REQUIRED_SCOPE = 'entra_required_scope'
ALLOWED_CLIENT_IDS = 'entra_allowed_client_ids'


@dataclass(frozen=True)
class EntraSettings:
    tenant_id: str
    api_client_id: str
    required_scope: str
    # Empty means every client ID is accepted.
    allowed_client_ids: frozenset[str] = frozenset()

    @property
    def issuer(self) -> str:
        return f'{AUTHORITY}/{self.tenant_id}/v2.0'

    @property
    def jwks_uri(self) -> str:
        return f'{AUTHORITY}/{self.tenant_id}/discovery/v2.0/keys'

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> 'EntraSettings':
        """Read the `entra_*` keys from Pyramid settings (the `.ini` app section)."""
        values = {key: _clean(settings.get(key)) for key in (TENANT_ID, API_CLIENT_ID, REQUIRED_SCOPE)}
        if missing := [key for key, value in values.items() if not value]:
            raise ValueError(f'Missing Entra settings: {", ".join(missing)}')
        return cls(
            tenant_id=values[TENANT_ID].lower(),
            api_client_id=values[API_CLIENT_ID].lower(),
            required_scope=values[REQUIRED_SCOPE],
            allowed_client_ids=frozenset(client_id.lower() for client_id in _split(settings.get(ALLOWED_CLIENT_IDS))),
        )


def _clean(value: Any) -> str:
    return str(value).strip() if value is not None else ''


def _split(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part for part in re.split(r'[\s,]+', value) if part]
    if isinstance(value, Iterable):
        return [cleaned for part in value if (cleaned := _clean(part))]
    raise TypeError(f'{ALLOWED_CLIENT_IDS} must be a string or a list of strings')
