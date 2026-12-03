from collections.abc import Collection
from dataclasses import dataclass

AUTHORITY = 'https://login.microsoftonline.com'


@dataclass(frozen=True)
class EntraSettings:
    tenant_id: str
    api_client_id: str
    required_scope: str
    # Empty means every client ID is accepted.
    allowed_client_ids: Collection[str] = frozenset()

    def __post_init__(self):
        values = {
            'tenant_id': _clean(self.tenant_id).lower(),
            'api_client_id': _clean(self.api_client_id).lower(),
            'required_scope': _clean(self.required_scope),
        }
        if missing := [name for name, value in values.items() if not value]:
            raise ValueError(f'Missing Entra settings: {", ".join(missing)}')
        if isinstance(self.allowed_client_ids, str):
            raise TypeError('allowed_client_ids must be a collection of client IDs, not a string')
        values['allowed_client_ids'] = frozenset(
            cleaned.lower() for client_id in self.allowed_client_ids if (cleaned := _clean(client_id)))
        for name, value in values.items():
            object.__setattr__(self, name, value)

    @property
    def issuer(self) -> str:
        return f'{AUTHORITY}/{self.tenant_id}/v2.0'

    @property
    def jwks_uri(self) -> str:
        return f'{AUTHORITY}/{self.tenant_id}/discovery/v2.0/keys'


def _clean(value: str | None) -> str:
    return value.strip() if value is not None else ''
