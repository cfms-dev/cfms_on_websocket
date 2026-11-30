"""
OIDC SSO extension for CFMS, providing OpenID Connect Single Sign-On support.

This extension was primarily written by a large language model and was created for
experimental purposes. We make no guarantees regarding the functional reliability
of this extension.
"""

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any

import jwt
import msgspec
import requests
from authlib.integrations.requests_client import OAuth2Session
from loguru import logger as log
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from include.config.options import OptionDefinition, SettingMetadata, read_options
from include.config.settings import global_config
from include.database.models.identity import User, UserGroup, UserMembership
from include.database.session import Session
from include.domains.identity.auth.base import (
    AuthFactorCategory,
    AuthVerificationResult,
    BaseAuthMethodProvider,
)
from include.domains.identity.auth.flows import (
    AuthenticationAttempt,
    AuthenticationFailure,
)
from include.domains.identity.auth.types import (
    AuthPurpose,
    RegisteredCredential,
)
from include.domains.identity.commands.auth_policies import replace_auth_policy
from include.domains.identity.handlers.auth import authenticate_request
from include.extensions.manager import hookimpl
from include.extensions.oidc_sso.credentials import (
    bind_oidc_identity,
    find_oidc_credential,
)
from include.extensions.oidc_sso.models import UserOidcCredential
from include.providers.manager import ProviderManager
from include.transport.client_address import get_client_ip
from include.transport.request_handler import (
    REQUEST_UNSET,
    Omittable,
    RequestDataModel,
    RequestHandler,
    Result,
)
from include.types import NonEmptyString
lazy from include.transport.connection import ConnectionHandler

logger = log.bind(name="oidc_sso")

STATE_CACHE_PREFIX = "oidc_sso:state:"
METADATA_CACHE_PREFIX = "oidc_sso:metadata:"
DEFAULT_STATE_TTL_SECONDS = 300
DEFAULT_HTTP_TIMEOUT_SECONDS = 10
DEFAULT_SCOPE = "openid profile email"


class OIDCConfigurationError(ValueError):
    pass


class OIDCAuthenticationError(ValueError):
    pass


def _as_plain(value: Any) -> Any:
    if hasattr(value, "unwrap"):
        return value.unwrap()
    return value


def _get_oidc_deployment_config() -> dict[str, Any]:
    extensions_cfg = _as_plain(global_config.get("extensions", {})) or {}
    oidc_cfg = _as_plain(extensions_cfg.get("oidc_sso", {})) or {}

    issuer = str(oidc_cfg.get("issuer", "")).rstrip("/")
    client_id = str(oidc_cfg.get("client_id", ""))
    redirect_uri = str(oidc_cfg.get("redirect_uri", ""))

    return {
        "issuer": issuer,
        "client_id": client_id,
        "client_secret": str(oidc_cfg.get("client_secret", "")),
        "redirect_uri": redirect_uri,
        "state_ttl_seconds": int(
            oidc_cfg.get("state_ttl_seconds", DEFAULT_STATE_TTL_SECONDS)
        ),
        "scope": str(oidc_cfg.get("scope", DEFAULT_SCOPE)),
    }


POLICY_OPTIONS = (
    OptionDefinition(
        "username_claim",
        1,
        NonEmptyString,
        "preferred_username",
        setting=SettingMetadata(
            "Username claim",
            "OIDC claim used as the local username for subsequent sign-ins. Existing usernames are not rewritten.",
        ),
    ),
    OptionDefinition(
        "auto_provision",
        1,
        bool,
        False,
        setting=SettingMetadata(
            "Automatically provision accounts",
            "Allow subsequent OIDC sign-ins to create local accounts when no matching identity exists.",
        ),
    ),
    OptionDefinition(
        "default_groups",
        1,
        list[NonEmptyString],
        ["user"],
        setting=SettingMetadata(
            "Default account groups",
            "Group names assigned to subsequently provisioned OIDC accounts. Existing memberships are preserved; replace the whole array to change it.",
        ),
    ),
)


@hookimpl
def ext_register_options() -> dict[str, tuple["OptionDefinition[Any]", ...]]:
    return {"identity.oidc": POLICY_OPTIONS}


def _get_oidc_config() -> dict[str, Any]:
    with Session() as session:
        options = read_options(session, "identity.oidc", POLICY_OPTIONS)
    return _get_oidc_deployment_config() | {
        key: option.value for key, option in options.items()
    }


def _get_validated_oidc_config() -> dict[str, Any]:
    cfg = _get_oidc_config()
    missing = [
        name for name in ("issuer", "client_id", "redirect_uri") if not cfg.get(name)
    ]
    if missing:
        raise OIDCConfigurationError(
            "OIDC SSO configuration is missing: " + ", ".join(missing)
        )

    if cfg["state_ttl_seconds"] <= 0:
        raise OIDCConfigurationError("OIDC state_ttl_seconds must be positive")

    return cfg


def _cache_get(key: str) -> Any:
    return ProviderManager().caching.get(key)


def _cache_set(key: str, value: Any, ttl: float, nx: bool = False) -> bool:
    return ProviderManager().caching.set(key, value, ttl=ttl, nx=nx)


def _cache_delete(key: str) -> None:
    ProviderManager().caching.delete(key)


def _load_cached_json(key: str) -> dict[str, Any] | None:
    raw = _cache_get(key)
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray, memoryview)):
        raw = bytes(raw)
    try:
        return msgspec.json.decode(raw)
    except msgspec.DecodeError:
        _cache_delete(key)
        return None


def _store_json(key: str, value: dict[str, Any], ttl: float, nx: bool = False) -> bool:
    return _cache_set(key, msgspec.json.encode(value).decode("utf-8"), ttl=ttl, nx=nx)


def _fetch_discovery_document(issuer: str) -> dict[str, Any]:
    response = requests.get(
        f"{issuer}/.well-known/openid-configuration",
        timeout=DEFAULT_HTTP_TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    metadata = response.json()
    if not isinstance(metadata, dict):
        raise OIDCConfigurationError("OIDC discovery document is invalid")
    return metadata


def _get_provider_metadata(cfg: dict[str, Any]) -> dict[str, Any]:
    cache_key = (
        METADATA_CACHE_PREFIX
        + hashlib.sha256(cfg["issuer"].encode("utf-8")).hexdigest()
    )
    cached = _load_cached_json(cache_key)
    if cached is not None:
        return cached

    metadata = _fetch_discovery_document(cfg["issuer"])
    metadata_issuer = str(metadata.get("issuer", "")).rstrip("/")
    if metadata_issuer != cfg["issuer"]:
        raise OIDCConfigurationError("OIDC discovery issuer does not match config")

    required = ("authorization_endpoint", "token_endpoint", "jwks_uri")
    missing = [field for field in required if not metadata.get(field)]
    if missing:
        raise OIDCConfigurationError(
            "OIDC discovery document is missing: " + ", ".join(missing)
        )

    _store_json(cache_key, metadata, ttl=3600)
    return metadata


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _new_pkce_verifier() -> str:
    return _base64url(secrets.token_bytes(32))


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return _base64url(digest)


def _state_cache_key(state: str) -> str:
    return STATE_CACHE_PREFIX + state


def _save_state(cfg: dict[str, Any], state_data: dict[str, Any]) -> bool:
    return _store_json(
        _state_cache_key(state_data["state"]),
        state_data,
        ttl=cfg["state_ttl_seconds"],
        nx=True,
    )


def _pop_state(state: str) -> dict[str, Any] | None:
    cache_key = _state_cache_key(state)
    state_data = _load_cached_json(cache_key)
    _cache_delete(cache_key)
    return state_data


def _make_oauth_client(cfg: dict[str, Any], redirect_uri: str) -> OAuth2Session:
    token_auth_method = "client_secret_basic" if cfg["client_secret"] else "none"
    return OAuth2Session(
        client_id=cfg["client_id"],
        client_secret=cfg["client_secret"] or None,
        scope=cfg["scope"],
        redirect_uri=redirect_uri,
        token_endpoint_auth_method=token_auth_method,
    )


def _create_authorization_url(
    cfg: dict[str, Any],
    metadata: dict[str, Any],
    redirect_uri: str,
) -> tuple[str, dict[str, Any]]:
    for _attempt in range(3):
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = _new_pkce_verifier()

        client = _make_oauth_client(cfg, redirect_uri)
        authorization_url, returned_state = client.create_authorization_url(
            metadata["authorization_endpoint"],
            state=state,
            nonce=nonce,
            code_challenge=_pkce_challenge(code_verifier),
            code_challenge_method="S256",
        )
        state_data = {
            "state": returned_state,
            "nonce": nonce,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "created_at": time.time(),
        }
        if _save_state(cfg, state_data):
            return authorization_url, state_data

    raise OIDCConfigurationError("Could not allocate a unique OIDC state")


def _exchange_code_for_token(
    cfg: dict[str, Any],
    metadata: dict[str, Any],
    code: str,
    state_data: dict[str, Any],
) -> dict[str, Any]:
    client = _make_oauth_client(cfg, state_data["redirect_uri"])
    token = client.fetch_token(
        metadata["token_endpoint"],
        code=code,
        grant_type="authorization_code",
        redirect_uri=state_data["redirect_uri"],
        code_verifier=state_data["code_verifier"],
    )
    return dict(token)


def _validate_id_token(
    cfg: dict[str, Any],
    metadata: dict[str, Any],
    token: dict[str, Any],
    expected_nonce: str,
) -> dict[str, Any]:
    id_token = token.get("id_token")
    if not id_token:
        raise OIDCAuthenticationError("OIDC provider did not return an ID token")

    jwks_client = jwt.PyJWKClient(metadata["jwks_uri"])
    signing_key = jwks_client.get_signing_key_from_jwt(id_token)
    supported_algs = metadata.get("id_token_signing_alg_values_supported") or ["RS256"]
    algorithms = [alg for alg in supported_algs if alg != "none"]
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=algorithms,
        audience=cfg["client_id"],
        issuer=metadata["issuer"],
        options={"require": ["exp", "iat", "iss", "sub", "aud"]},
    )

    if claims.get("nonce") != expected_nonce:
        raise OIDCAuthenticationError("OIDC nonce validation failed")

    audience = claims.get("aud")
    if (
        isinstance(audience, list)
        and len(audience) > 1
        and claims.get("azp") != cfg["client_id"]
    ):
        raise OIDCAuthenticationError("OIDC authorized party validation failed")

    return claims


@dataclass(frozen=True)
class VerifiedOidcIdentity:
    issuer: str
    subject: str


class OIDCCredentialSchema(BaseModel):
    state: str
    code: str = Field(repr=False)


class OIDCAuthProvider(BaseAuthMethodProvider):
    method_id = "oidc"
    category = AuthFactorCategory.FEDERATED
    throttle_factor = "oidc"
    credential_schema = OIDCCredentialSchema
    supported_purposes = frozenset({AuthPurpose.LOGIN})

    def authenticate(
        self,
        handler: ConnectionHandler,
        attempt: AuthenticationAttempt,
        payload: dict[str, Any],
    ) -> None:
        request = _OIDCCallbackRequest.model_validate(payload)
        if request.error is not REQUEST_UNSET:
            raise AuthenticationFailure(401, request.error, {"error": request.error})
        if request.code is REQUEST_UNSET:
            raise AuthenticationFailure(400, "OIDC authorization code is required")
        try:
            cfg = _get_validated_oidc_config()
            state_data = _pop_state(request.state)
            if state_data is None:
                raise AuthenticationFailure(401, "Invalid or expired OIDC state")
            if (
                request.redirect_uri is not REQUEST_UNSET
                and request.redirect_uri != state_data["redirect_uri"]
            ):
                raise AuthenticationFailure(401, "OIDC redirect_uri mismatch")
            metadata = _get_provider_metadata(cfg)
            oidc_token = _exchange_code_for_token(
                cfg, metadata, request.code, state_data
            )
            claims = _validate_id_token(cfg, metadata, oidc_token, state_data["nonce"])
            with Session() as session:
                user = _resolve_or_create_user(session, cfg, claims)
                if user is None:
                    raise AuthenticationFailure(401, "Invalid credentials")
                attempt.bind(session, user)
                attempt.check_throttle(self)
                verified = (
                    self.verify(
                        session,
                        user,
                        {},
                        {
                            "verified_identity": VerifiedOidcIdentity(
                                claims["iss"], claims["sub"]
                            )
                        },
                    )
                    if attempt.permitted_credentials(session, user)
                    else AuthVerificationResult(success=False)
                )
                progress = attempt.accept(session, user, self, verified)
                if not progress.satisfied and progress.purpose == AuthPurpose.LOGIN:
                    raise AuthenticationFailure(
                        403, "OIDC authentication cannot satisfy this policy"
                    )
        except (
            OIDCConfigurationError,
            OIDCAuthenticationError,
            jwt.PyJWTError,
            IntegrityError,
        ) as exc:
            raise AuthenticationFailure(401, "Invalid credentials") from exc

    def list_credentials(self, session, user: User) -> list[RegisteredCredential]:
        issuer = _get_oidc_deployment_config()["issuer"]
        return [
            RegisteredCredential(
                method=self.method_id,
                credential_id=c.id,
                active=c.issuer == issuer,
                label=c.issuer,
            )
            for c in session.scalars(
                select(UserOidcCredential)
                .where(UserOidcCredential.user_id == user.id)
                .order_by(UserOidcCredential.id)
            )
        ]

    def verify(self, session, user: User, payload, context) -> AuthVerificationResult:
        identity = context.get("verified_identity")
        if not isinstance(identity, VerifiedOidcIdentity):
            return AuthVerificationResult(
                success=False, error_message="OIDC callback verification required"
            )
        credential = find_oidc_credential(session, identity.issuer, identity.subject)
        if (
            credential is None
            or credential.user_id != user.id
            or identity.issuer != _get_oidc_deployment_config()["issuer"]
        ):
            return AuthVerificationResult(
                success=False, error_message="Invalid credentials"
            )
        return AuthVerificationResult(success=True, credential_id=credential.id)


def _resolve_or_create_user(
    session, cfg: dict[str, Any], claims: dict[str, Any]
) -> User | None:
    credential = find_oidc_credential(session, claims["iss"], claims["sub"])
    if credential is not None:
        return session.get(User, credential.user_id)
    if not cfg["auto_provision"]:
        return None
    username = claims.get(cfg["username_claim"])
    if not isinstance(username, str) or not username:
        raise OIDCAuthenticationError(
            f"OIDC claim '{cfg['username_claim']}' is missing"
        )
    if session.scalar(select(User.id).where(User.username == username)) is not None:
        raise OIDCAuthenticationError("OIDC identity is not linked to this account")
    default_groups = cfg["default_groups"]
    existing_groups = set(
        session.scalars(
            select(UserGroup.group_name).where(UserGroup.group_name.in_(default_groups))
        )
    )
    missing_groups = set(default_groups) - existing_groups
    if missing_groups:
        raise OIDCConfigurationError(
            "OIDC auto_provision references missing groups: "
            + ", ".join(sorted(missing_groups))
        )
    user = User(
        username=username,
        nickname=claims.get("name") or username,
        last_login=0,
        created_time=time.time(),
    )
    session.add(user)
    session.flush()
    credential = bind_oidc_identity(session, user, claims["iss"], claims["sub"])
    session.add_all(
        [
            UserMembership(user=user, group_name=name, start_time=time.time())
            for name in default_groups
        ]
    )
    replace_auth_policy(
        session,
        user,
        AuthPurpose.LOGIN,
        [
            [
                {
                    "method": "oidc",
                    "credential_ids": [credential.id],
                }
            ]
        ],
        expected_revision=0,
    )
    return user


class _OIDCStartRequest(RequestDataModel):
    redirect_uri: Omittable[NonEmptyString] = REQUEST_UNSET


class RequestOIDCStartHandler(RequestHandler[_OIDCStartRequest]):
    request_model = _OIDCStartRequest
    rate_limit_cost = 3

    def handle(self, handler, request) -> Result | None:
        try:
            cfg = _get_validated_oidc_config()
            requested_redirect_uri = (
                request.redirect_uri
                if request.redirect_uri is not REQUEST_UNSET
                else None
            )
            if requested_redirect_uri and requested_redirect_uri != cfg["redirect_uri"]:
                raise OIDCConfigurationError(
                    "OIDC redirect_uri must match the configured redirect URI"
                )
            redirect_uri = cfg["redirect_uri"]
            metadata = _get_provider_metadata(cfg)
            authorization_url, state_data = _create_authorization_url(
                cfg, metadata, redirect_uri
            )
        except OIDCConfigurationError as exc:
            handler.conclude_request(400, {}, str(exc))
            return Result(code=400)
        except Exception as exc:
            logger.exception("Failed to start OIDC SSO")
            handler.report_error(exc, context="Failed to start OIDC SSO")
            return None

        handler.conclude_request(
            200,
            {
                "authorization_url": authorization_url,
                "state": state_data["state"],
                "expires_in": cfg["state_ttl_seconds"],
            },
            "OIDC authorization URL created",
        )
        return Result(code=200)


class _OIDCCallbackRequest(RequestDataModel):
    state: NonEmptyString
    code: Omittable[NonEmptyString] = Field(default=REQUEST_UNSET, repr=False)
    redirect_uri: Omittable[NonEmptyString] = REQUEST_UNSET
    error: Omittable[NonEmptyString] = REQUEST_UNSET
    error_description: Omittable[str] = REQUEST_UNSET


class RequestOIDCCallbackHandler(RequestHandler[_OIDCCallbackRequest]):
    request_model = _OIDCCallbackRequest
    rate_limit_cost = 10

    def handle(self, handler, request) -> Result:
        attempt = AuthenticationAttempt(
            "oidc",
            AuthPurpose.LOGIN,
            get_client_ip(handler.stream.connection._ws),
            self.rate_limit_cost,
        )
        return authenticate_request(
            handler, attempt, request.model_dump(mode="json", exclude_unset=True)
        )


@hookimpl
def ext_register_handlers() -> dict[str, type[RequestHandler]]:
    return {
        "oidc_sso.session.start": RequestOIDCStartHandler,
        "oidc_sso.session.callback": RequestOIDCCallbackHandler,
    }


@hookimpl
def ext_register_whitelisted_actions() -> set[str]:
    return {"oidc_sso.session.start", "oidc_sso.session.callback"}


@hookimpl
def ext_register_extension_flags() -> set[str]:
    return {"oidc_sso"}


@hookimpl
def ext_register_auth_methods() -> list["BaseAuthMethodProvider"]:
    return [OIDCAuthProvider()]
