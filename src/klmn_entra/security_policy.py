import logging
from collections.abc import Callable, Collection
from dataclasses import dataclass
from typing import Any

from jwt import PyJWKClient
from pyramid.authorization import ACLHelper, Authenticated, Everyone
from pyramid.config import Configurator
from pyramid.interfaces import ISecurityPolicy
from pyramid.request import Request, RequestLocalCache

from klmn_entra.errors import AuthenticationError, KeySetUnavailable, NoAccount
from klmn_entra.settings import EntraSettings
from klmn_entra.validation import EntraClaims, TokenValidator

logger = logging.getLogger(__name__)

ResolveUser = Callable[[Request, EntraClaims], Any]
UserId = Callable[[Any], str]


@dataclass(frozen=True)
class AuthResult:
    user: Any | None = None
    claims: EntraClaims | None = None
    error: AuthenticationError | None = None


def default_userid(user: Any) -> str:
    return str(user.id)


class EntraSecurityPolicy:
    """Pyramid 2 security policy: the identity is the user resolved from the Entra bearer token.

    Authorization uses the context's ACL, with `Everyone` for every request and `Authenticated` plus the user id
    once a user is resolved.
    """

    def __init__(self, validator: TokenValidator, resolve_user: ResolveUser, userid: UserId = default_userid):
        self.validator = validator
        self._resolve_user = resolve_user
        self._userid = userid
        self._cache = RequestLocalCache(self._authenticate)
        self._acl = ACLHelper()

    def authenticate(self, request: Request) -> AuthResult:
        return self._cache.get_or_create(request)

    def identity(self, request: Request) -> Any | None:
        return self.authenticate(request).user

    def authenticated_userid(self, request: Request) -> str | None:
        user = self.identity(request)
        return None if user is None else self._userid(user)

    def permits(self, request: Request, context: Any, permission: str):
        principals = [Everyone]
        if (userid := self.authenticated_userid(request)) is not None:
            principals += [Authenticated, userid]
        return self._acl.permits(context, principals, permission)

    def remember(self, request: Request, userid: str, **kw) -> list:
        return []

    def forget(self, request: Request, **kw) -> list:
        return []

    def _authenticate(self, request: Request) -> AuthResult:
        if (token := bearer_token(request)) is None:
            return AuthResult()
        try:
            claims = self.validator.validate(token)
        except AuthenticationError as exc:
            _log_rejection(exc)
            return AuthResult(error=exc)
        try:
            if (user := self._resolve_user(request, claims)) is None:
                raise NoAccount(f'No user for oid {claims.oid}')
        except AuthenticationError as exc:
            _log_rejection(exc, claims)
            return AuthResult(claims=claims, error=exc)
        return AuthResult(user=user, claims=claims)


def bearer_token(request: Request) -> str | None:
    scheme, _, token = request.headers.get('Authorization', '').partition(' ')
    if scheme.lower() != 'bearer' or not (token := token.strip()):
        return None
    return token


def get_auth_result(request: Request) -> AuthResult:
    """The cached authentication outcome, e.g. for a forbidden view that explains why access was refused."""
    policy = request.registry.queryUtility(ISecurityPolicy)
    if not isinstance(policy, EntraSecurityPolicy):
        raise RuntimeError('EntraSecurityPolicy is not configured')
    return policy.authenticate(request)


def configure(config: Configurator, *, tenant_id: str, api_client_id: str, required_scope: str,
              allowed_client_ids: Collection[str] = (), resolve_user: ResolveUser,
              userid: UserId = default_userid, jwks_client: PyJWKClient | None = None) -> EntraSecurityPolicy:
    """Install the security policy. An empty `allowed_client_ids` accepts every client ID."""
    settings = EntraSettings(tenant_id=tenant_id, api_client_id=api_client_id, required_scope=required_scope,
                             allowed_client_ids=allowed_client_ids)
    policy = EntraSecurityPolicy(TokenValidator(settings, jwks_client), resolve_user, userid)
    config.set_security_policy(policy)
    return policy


def _log_rejection(error: AuthenticationError, claims: EntraClaims | None = None):
    level = logging.ERROR if isinstance(error, KeySetUnavailable) else logging.INFO
    if claims is None:
        logger.log(level, 'Rejected bearer token: %s', error)
    else:
        logger.log(level, 'Rejected bearer token for oid %s from client %s: %s', claims.oid, claims.azp, error)
