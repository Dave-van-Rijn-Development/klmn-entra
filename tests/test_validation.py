import dataclasses
import time

import pytest
from jwt import PyJWKClient

from klmn_entra import InvalidToken, KeySetUnavailable, TokenValidator
from tests.conftest import FRONTEND_CLIENT_ID, JWKS_URI, OID, TENANT_ID, public_jwk

OTHER_ID = '99999999-9999-9999-9999-999999999999'


@pytest.fixture
def validator(settings, jwks_endpoint):
    return TokenValidator(settings)


def test_valid_token_returns_claims(validator, make_token, jwks_endpoint):
    claims = validator.validate(make_token())
    assert claims.oid == OID
    assert claims.tid == TENANT_ID
    assert claims.azp == FRONTEND_CLIENT_ID
    assert claims.scopes == {'access_as_user'}
    assert claims.name == 'Jan Jansen'
    assert claims.candidate_emails() == ['jan.jansen@example.nl']
    assert jwks_endpoint.requests == [JWKS_URI]


def test_accepts_required_scope_among_others(validator, make_token):
    assert validator.validate(make_token(scp='User.Read access_as_user')).scopes == {'User.Read', 'access_as_user'}


@pytest.mark.parametrize('overrides', [
    pytest.param({'aud': OTHER_ID}, id='wrong audience'),
    pytest.param({'aud': 'api://22222222-2222-2222-2222-222222222222'}, id='v1 audience'),
    pytest.param({'iss': f'https://sts.windows.net/{TENANT_ID}/'}, id='v1 issuer'),
    pytest.param({'iss': f'https://login.microsoftonline.com/{OTHER_ID}/v2.0'}, id='wrong issuer'),
    pytest.param({'tid': OTHER_ID}, id='wrong tenant'),
    pytest.param({'scp': 'User.Read'}, id='missing scope'),
    pytest.param({'exp': int(time.time()) - 10, 'iat': int(time.time()) - 3600}, id='expired'),
    pytest.param({'nbf': int(time.time()) + 600}, id='not yet valid'),
])
def test_rejects_invalid_claims(validator, make_token, overrides):
    with pytest.raises(InvalidToken):
        validator.validate(make_token(**overrides))


@pytest.mark.parametrize('claim', ['oid', 'tid', 'exp', 'aud'])
def test_rejects_missing_claim(validator, make_token, claim):
    with pytest.raises(InvalidToken):
        validator.validate(make_token(remove=(claim,)))


def test_rejects_unknown_kid(validator, make_token):
    with pytest.raises(InvalidToken, match='key-2'):
        validator.validate(make_token(kid='key-2'))


def test_rejects_signature_by_another_key(validator, make_token, signing_keys):
    with pytest.raises(InvalidToken):
        validator.validate(make_token(kid='key-1', key=signing_keys['key-2']))


def test_rejects_hmac_signed_token(validator, make_token):
    with pytest.raises(InvalidToken):
        validator.validate(make_token(key='a-shared-secret-of-at-least-32-bytes', algorithm='HS256'))


def test_rejects_malformed_token(validator):
    with pytest.raises(InvalidToken):
        validator.validate('not-a-jwt')


def test_rejects_client_not_in_allow_list(settings, jwks_endpoint, make_token):
    validator = TokenValidator(dataclasses.replace(settings, allowed_client_ids=frozenset({OTHER_ID})))
    with pytest.raises(InvalidToken, match='not allowed'):
        validator.validate(make_token())


def test_accepts_client_in_allow_list(settings, jwks_endpoint, make_token):
    validator = TokenValidator(dataclasses.replace(settings, allowed_client_ids=frozenset({FRONTEND_CLIENT_ID})))
    assert validator.validate(make_token()).azp == FRONTEND_CLIENT_ID


def test_caches_signing_keys(validator, make_token, jwks_endpoint):
    validator.validate(make_token())
    validator.validate(make_token())
    assert len(jwks_endpoint.requests) == 1


def test_refetches_keys_for_a_new_kid(settings, jwks_endpoint, make_token, signing_keys):
    client = PyJWKClient(settings.jwks_uri, cache_jwk_set=True, lifespan=3600, cooldown_duration=0)
    validator = TokenValidator(settings, client)
    validator.validate(make_token())
    jwks_endpoint.serve(*(public_jwk(kid, key) for kid, key in signing_keys.items()))
    assert validator.validate(make_token(kid='key-2')).oid == OID
    assert len(jwks_endpoint.requests) == 2


def test_unreachable_key_endpoint(validator, make_token, jwks_endpoint):
    jwks_endpoint.down = True
    with pytest.raises(KeySetUnavailable):
        validator.validate(make_token())
