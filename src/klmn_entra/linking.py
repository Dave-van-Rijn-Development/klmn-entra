import logging
from typing import Protocol, TypeVar

from klmn_entra.errors import AccountConflict, InactiveAccount, NoAccount
from klmn_entra.validation import EntraClaims

logger = logging.getLogger(__name__)

U = TypeVar('U')


class UserStore(Protocol[U]):
    """How a backend finds and links its own users."""

    def find_by_oid(self, oid: str) -> U | None: ...

    def find_by_email(self, email: str) -> U | None: ...

    def get_oid(self, user: U) -> str | None: ...

    def set_oid(self, user: U, oid: str) -> None: ...

    def is_active(self, user: U) -> bool: ...


def resolve_user(store: UserStore[U], claims: EntraClaims) -> U:
    """Find the user for a validated token, linking it by email on first sign-in.

    A user found by email that is already linked to another object id is not relinked: that would let a new Entra
    account with a reused UPN take over the existing user. An admin has to clear the stored object id first.
    """
    user = store.find_by_oid(claims.oid)
    newly_found = user is None
    if user is None:
        user = _find_by_email(store, claims)
    if not store.is_active(user):
        raise InactiveAccount(f'User for oid {claims.oid} is not active')
    if newly_found:
        store.set_oid(user, claims.oid)
        logger.info('Linked Entra oid %s to an existing user by email', claims.oid)
    return user


def _find_by_email(store: UserStore[U], claims: EntraClaims) -> U:
    for email in claims.candidate_emails():
        if (user := store.find_by_email(email)) is None:
            continue
        if store.get_oid(user):
            raise AccountConflict(f'User matched by email is linked to another oid than {claims.oid}')
        return user
    raise NoAccount(f'No user for oid {claims.oid}')
