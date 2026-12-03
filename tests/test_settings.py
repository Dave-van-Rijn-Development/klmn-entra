import pytest

from klmn_entra import EntraSettings
from tests.conftest import API_CLIENT_ID, ISSUER, JWKS_URI, SCOPE, TENANT_ID


def test_normalizes_values():
    settings = EntraSettings(tenant_id=f' {TENANT_ID.upper()} ', api_client_id=API_CLIENT_ID.upper(),
                             required_scope=f'{SCOPE} ', allowed_client_ids=['AAAA', ' bbbb ', ''])
    assert settings.tenant_id == TENANT_ID
    assert settings.api_client_id == API_CLIENT_ID
    assert settings.required_scope == SCOPE
    assert settings.allowed_client_ids == {'aaaa', 'bbbb'}
    assert settings.issuer == ISSUER
    assert settings.jwks_uri == JWKS_URI


def test_allowed_client_ids_default_to_empty(entra_fields):
    assert EntraSettings(**entra_fields).allowed_client_ids == frozenset()


def test_rejects_allowed_client_ids_as_one_string(entra_fields):
    with pytest.raises(TypeError, match='not a string'):
        EntraSettings(**entra_fields, allowed_client_ids='aaaa bbbb')


def test_names_every_missing_setting():
    with pytest.raises(ValueError, match='tenant_id, api_client_id, required_scope'):
        EntraSettings(tenant_id='  ', api_client_id='', required_scope=None)
