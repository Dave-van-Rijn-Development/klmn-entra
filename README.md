# klmn-entra

Shared Microsoft Entra ID sign-in for the Koeleman Pyramid backends (klmn-api, Exactkoppeling, WeCo). The frontends
sign in with MSAL.js and send the Entra access token as `Authorization: Bearer …`. This package validates that token
and maps it to the backend's own user. Authorization stays in each backend.

## Install

In the backend's `requirements.txt` (PEP 508 form; klmn-api and Exactkoppeling read this file as wheel dependencies):

```
klmn_entra @ git+https://github.com/Dave-van-Rijn-Development/klmn-entra.git@<tag>
```

Requires pyramid 2.1, PyJWT 2.15.1 and cryptography 50.0.2 or newer.

## Settings

`configure` takes the values as arguments; the backend loads them however it likes. IDs are compared
case-insensitively. An empty `allowed_client_ids` accepts tokens requested by any client; otherwise only tokens
requested by these frontend registrations (`azp`) are accepted.

```python
configure(
    config,
    tenant_id='<directory (tenant) id>',
    api_client_id='<client id of the API registration>',
    required_scope='access_as_user',
    allowed_client_ids=['<client id>', '<client id>'],
    resolve_user=...,
)
```

## Wiring

A backend with its own `user` table implements `UserStore` and uses `resolve_user`. It finds the user by
`entra_oid`, otherwise by the lower-cased `preferred_username` and then `email` claim, and stores the object id on
first sign-in. A user already linked to another object id is not relinked (`AccountConflict`).

```python
from klmn_entra import configure, resolve_user


class UserStore:
    def find_by_oid(self, oid): ...
    def find_by_email(self, email): ...
    def get_oid(self, user): return user.entra_oid
    def set_oid(self, user, oid): user.entra_oid = oid
    def is_active(self, user): ...


configure(config, tenant_id=..., api_client_id=..., required_scope=..., allowed_client_ids=...,
          resolve_user=lambda request, claims: resolve_user(UserStore(), claims))
config.add_request_method(lambda request: request.identity, 'user', reify=True)
```

`resolve_user` passed to `configure` can be any callable `(request, claims) -> user | None`; Exactkoppeling uses
one that asks klmn-api for the user. The user id defaults to `str(user.id)`; pass `userid=` otherwise.

The policy uses the root factory's ACL: every request has `Everyone`, a resolved user also has `Authenticated`, so
`(Allow, Authenticated, 'private')` protects `permission='private'` views. The outcome is computed once per request.

To tell the user why access was refused, read the cached outcome in the forbidden view:

```python
from klmn_entra import get_auth_result


def forbidden_view(request):
    error = get_auth_result(request).error  # None when no bearer token was sent
    ...
```

## Development

```
python -m venv env
env/bin/pip install -e ".[test]"
env/bin/pytest
```
