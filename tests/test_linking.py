from dataclasses import dataclass

import pytest

from klmn_entra import AccountConflict, EntraClaims, InactiveAccount, NoAccount, resolve_user
from tests.conftest import OID, TENANT_ID


@dataclass
class FakeUser:
    id: int
    email: str
    entra_oid: str | None = None
    active: bool = True


class FakeStore:
    def __init__(self, *users: FakeUser):
        self.users = list(users)

    def find_by_oid(self, oid):
        return next((user for user in self.users if user.entra_oid == oid), None)

    def find_by_email(self, email):
        return next((user for user in self.users if user.email == email), None)

    def get_oid(self, user):
        return user.entra_oid

    def set_oid(self, user, oid):
        user.entra_oid = oid

    def is_active(self, user):
        return user.active


def make_claims(**overrides) -> EntraClaims:
    payload = {'oid': OID, 'tid': TENANT_ID, 'scp': 'access_as_user', 'preferred_username': 'Jan.Jansen@Example.nl'}
    payload.update(overrides)
    return EntraClaims.from_payload(payload)


def test_finds_linked_user_by_oid():
    user = FakeUser(id=1, email='other@example.nl', entra_oid=OID)
    assert resolve_user(FakeStore(user), make_claims()) is user


def test_links_by_preferred_username_on_first_sign_in():
    user = FakeUser(id=1, email='jan.jansen@example.nl')
    assert resolve_user(FakeStore(user), make_claims()) is user
    assert user.entra_oid == OID


def test_falls_back_to_email_claim():
    user = FakeUser(id=1, email='jan@example.nl')
    assert resolve_user(FakeStore(user), make_claims(email='Jan@Example.nl')) is user
    assert user.entra_oid == OID


def test_no_account():
    with pytest.raises(NoAccount):
        resolve_user(FakeStore(FakeUser(id=1, email='someone.else@example.nl')), make_claims())


def test_inactive_linked_user():
    with pytest.raises(InactiveAccount):
        resolve_user(FakeStore(FakeUser(id=1, email='x@example.nl', entra_oid=OID, active=False)), make_claims())


def test_inactive_user_is_not_linked():
    user = FakeUser(id=1, email='jan.jansen@example.nl', active=False)
    with pytest.raises(InactiveAccount):
        resolve_user(FakeStore(user), make_claims())
    assert user.entra_oid is None


def test_does_not_relink_a_user_linked_to_another_oid():
    user = FakeUser(id=1, email='jan.jansen@example.nl', entra_oid='55555555-5555-5555-5555-555555555555')
    with pytest.raises(AccountConflict):
        resolve_user(FakeStore(user), make_claims())
    assert user.entra_oid == '55555555-5555-5555-5555-555555555555'
