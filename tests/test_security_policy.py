from dataclasses import dataclass

import pytest
from pyramid.authorization import Allow, Authenticated, Everyone
from pyramid.config import Configurator
from pyramid.response import Response
from webob import Request

from klmn_entra import NoAccount, configure, get_auth_result
from tests.conftest import OID


@dataclass
class FakeUser:
    id: int
    email: str


class RootACL:
    __acl__ = [(Allow, Everyone, 'public'), (Allow, Authenticated, 'private')]

    def __init__(self, request):
        pass


class Resolver:
    def __init__(self, user):
        self.user = user
        self.calls = 0

    def __call__(self, request, claims):
        self.calls += 1
        return self.user


def make_app(entra_fields, resolver):
    config = Configurator(root_factory=RootACL)
    configure(config, **entra_fields, resolve_user=resolver)
    config.add_request_method(lambda request: request.identity, 'user', reify=True)

    def private_view(request):
        assert request.identity is request.user
        return Response(f'{request.user.email} {request.authenticated_userid}')

    def forbidden_view(request):
        error = get_auth_result(request).error
        return Response(type(error).__name__ if error else 'anonymous', status=403)

    config.add_route('private', '/private')
    config.add_view(private_view, route_name='private', permission='private')
    config.add_route('public', '/public')
    config.add_view(lambda request: Response('public'), route_name='public', permission='public')
    config.add_forbidden_view(forbidden_view)
    return config.make_wsgi_app()


def get(app, path, authorization=None):
    headers = {'Authorization': authorization} if authorization else {}
    return Request.blank(path, headers=headers).get_response(app)


@pytest.fixture
def resolver():
    return Resolver(FakeUser(id=7, email='jan.jansen@example.nl'))


@pytest.fixture
def app(entra_fields, jwks_endpoint, resolver):
    return make_app(entra_fields, resolver)


def test_private_view_with_valid_token(app, make_token, resolver):
    response = get(app, '/private', f'Bearer {make_token()}')
    assert response.status_code == 200
    assert response.text == 'jan.jansen@example.nl 7'
    assert resolver.calls == 1


def test_private_view_without_token(app):
    response = get(app, '/private')
    assert response.status_code == 403
    assert response.text == 'anonymous'


def test_private_view_with_other_scheme(app, make_token):
    assert get(app, '/private', f'Basic {make_token()}').text == 'anonymous'


def test_private_view_with_invalid_token(app, make_token):
    response = get(app, '/private', f'Bearer {make_token(remove=("oid",))}')
    assert response.status_code == 403
    assert response.text == 'InvalidToken'


def test_private_view_without_account(entra_fields, jwks_endpoint, make_token):
    response = get(make_app(entra_fields, Resolver(None)), '/private', f'Bearer {make_token()}')
    assert response.status_code == 403
    assert response.text == NoAccount.__name__


def test_resolver_errors_are_reported(entra_fields, jwks_endpoint, make_token):
    def resolver(request, claims):
        assert claims.oid == OID
        raise NoAccount('nobody')

    assert get(make_app(entra_fields, resolver), '/private', f'Bearer {make_token()}').text == 'NoAccount'


def test_public_view_without_token(app):
    assert get(app, '/public').text == 'public'


def test_configure_requires_settings():
    with pytest.raises(ValueError, match='Missing Entra settings'):
        configure(Configurator(), tenant_id='', api_client_id='', required_scope='',
                  resolve_user=lambda request, claims: None)
