import io
import json
import time
import urllib.request
from urllib.error import URLError

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from klmn_entra import EntraSettings

TENANT_ID = '11111111-1111-1111-1111-111111111111'
API_CLIENT_ID = '22222222-2222-2222-2222-222222222222'
FRONTEND_CLIENT_ID = '33333333-3333-3333-3333-333333333333'
OID = '44444444-4444-4444-4444-444444444444'
SCOPE = 'access_as_user'
ISSUER = f'https://login.microsoftonline.com/{TENANT_ID}/v2.0'
JWKS_URI = f'https://login.microsoftonline.com/{TENANT_ID}/discovery/v2.0/keys'


@pytest.fixture(scope='session')
def signing_keys():
    return {kid: rsa.generate_private_key(public_exponent=65537, key_size=2048) for kid in ('key-1', 'key-2')}


def public_jwk(kid, private_key) -> dict:
    jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update(kid=kid, use='sig', alg='RS256')
    return jwk


class JWKSEndpoint:
    """Replaces the HTTP call to Entra's keys endpoint; everything else in PyJWKClient runs for real."""

    def __init__(self):
        self.keys = []
        self.requests = []
        self.down = False

    def serve(self, *jwks):
        self.keys = list(jwks)

    def open(self, request, timeout=None):
        self.requests.append(request.full_url)
        if self.down:
            raise URLError('unreachable')
        return io.BytesIO(json.dumps({'keys': self.keys}).encode())


@pytest.fixture
def jwks_endpoint(monkeypatch, signing_keys):
    endpoint = JWKSEndpoint()
    endpoint.serve(public_jwk('key-1', signing_keys['key-1']))
    monkeypatch.setattr(urllib.request, 'build_opener', lambda *handlers: endpoint)
    return endpoint


@pytest.fixture
def settings():
    return EntraSettings(tenant_id=TENANT_ID, api_client_id=API_CLIENT_ID, required_scope=SCOPE)


@pytest.fixture
def ini_settings():
    return {'entra_tenant_id': TENANT_ID, 'entra_api_client_id': API_CLIENT_ID, 'entra_required_scope': SCOPE}


@pytest.fixture
def make_token(signing_keys):
    def make(kid='key-1', key=None, algorithm='RS256', remove=(), **overrides) -> str:
        now = int(time.time())
        claims = {
            'aud': API_CLIENT_ID, 'iss': ISSUER, 'tid': TENANT_ID, 'oid': OID, 'scp': SCOPE,
            'azp': FRONTEND_CLIENT_ID, 'preferred_username': 'Jan.Jansen@Example.nl', 'name': 'Jan Jansen',
            'ver': '2.0', 'iat': now, 'nbf': now, 'exp': now + 3600,
        }
        claims.update(overrides)
        for name in remove:
            claims.pop(name)
        return jwt.encode(claims, key or signing_keys[kid], algorithm=algorithm, headers={'kid': kid})

    return make
