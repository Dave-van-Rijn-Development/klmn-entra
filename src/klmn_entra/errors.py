class AuthenticationError(Exception):
    """The request carries a bearer token, but it does not lead to a usable user."""


class InvalidToken(AuthenticationError):
    """Signature, issuer, audience, tenant, scope, client or expiry check failed."""


class KeySetUnavailable(AuthenticationError):
    """Entra's signing keys could not be fetched."""


class NoAccount(AuthenticationError):
    """The token is valid, but no user in this application matches it."""


class InactiveAccount(AuthenticationError):
    """The matching user is not active."""


class AccountConflict(AuthenticationError):
    """The user found by email is already linked to another Entra object id."""
