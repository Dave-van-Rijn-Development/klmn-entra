import pytest

from klmn_entra import EntraSettings
from tests.conftest import API_CLIENT_ID, ISSUER, JWKS_URI, SCOPE, TENANT_ID


def test_reads_and_normalizes_ini_settings():
    settings = EntraSettings.from_settings({
        'entra_tenant_id': f' {TENANT_ID.upper()} ',
        'entra_api_client_id': API_CLIENT_ID.upper(),
        'entra_required_scope': SCOPE,
        'entra_allowed_client_ids': 'AAAA, bbbb\n cccc',
    })
    assert settings.tenant_id == TENANT_ID
    assert settings.api_client_id == API_CLIENT_ID
    assert settings.required_scope == SCOPE
    assert settings.allowed_client_ids == {'aaaa', 'bbbb', 'cccc'}
    assert settings.issuer == ISSUER
    assert settings.jwks_uri == JWKS_URI


def test_allowed_client_ids_default_to_empty(ini_settings):
    assert EntraSettings.from_settings(ini_settings).allowed_client_ids == frozenset()


def test_accepts_a_list_of_allowed_client_ids(ini_settings):
    settings = EntraSettings.from_settings({**ini_settings, 'entra_allowed_client_ids': ['AAAA', ' bbbb ', '']})
    assert settings.allowed_client_ids == {'aaaa', 'bbbb'}


def test_names_every_missing_setting():
    with pytest.raises(ValueError, match='entra_tenant_id, entra_api_client_id, entra_required_scope'):
        EntraSettings.from_settings({'entra_tenant_id': '  '})
