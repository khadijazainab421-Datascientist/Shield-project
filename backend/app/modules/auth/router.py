"""Authentication routes (plan Section 5.5).

Public: register, login, verify-email, resend-verification, forgot-password,
reset-password. Everything else needs a session and declares one action of the
permission matrix; state-changing routes also require the CSRF header.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.dependencies import client_address, get_app_settings, get_limiter, user_agent
from app.core.permissions import Action, Role, permissions_for, protected
from app.core.rate_limit import RateLimiter, enforce
from app.core.security import sha256_hex
from app.db.session import get_db
from app.modules.auth import service
from app.modules.auth.dependencies import Principal, get_current_principal, get_mailer
from app.modules.auth.mailer import Mailer
from app.modules.auth.models import User, UserSession
from app.modules.auth.schemas import (
    ChangePasswordRequest,
    EmailRequest,
    LoginRequest,
    MeOut,
    MessageOut,
    OrganizationOut,
    RegisterRequest,
    ResetPasswordRequest,
    SessionListOut,
    SessionOut,
    TokenRequest,
    UpdateProfileRequest,
    UserOut,
)
from app.modules.auth.service import AuthResult, RequestContext
from app.modules.organizations.models import Organization

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# The same answer for every address, so the endpoints cannot be used to find out which accounts exist.
EMAIL_SENT_MESSAGE = "If an account exists for that address, an email has been sent."


def _context(request: Request, settings: Settings) -> RequestContext:
    return RequestContext(ip_address=client_address(request, settings), user_agent=user_agent(request))


def _set_cookies(response: Response, result: AuthResult, settings: Settings) -> None:
    max_age = settings.session_absolute_timeout_seconds
    response.set_cookie(
        settings.SESSION_COOKIE_NAME,
        result.session_token,
        max_age=max_age,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        path="/",
        domain=settings.COOKIE_DOMAIN,
    )
    # Readable by the frontend so that it can send the token back in the header.
    response.set_cookie(
        settings.CSRF_COOKIE_NAME,
        result.session.csrf_token,
        max_age=max_age,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite="lax",
        path="/",
        domain=settings.COOKIE_DOMAIN,
    )


def _clear_cookies(response: Response, settings: Settings) -> None:
    for name in (settings.SESSION_COOKIE_NAME, settings.CSRF_COOKIE_NAME):
        response.delete_cookie(name, path="/", domain=settings.COOKIE_DOMAIN, samesite="lax")


def _me(user: User, organization: Organization, role: Role, user_session: UserSession) -> MeOut:
    return MeOut(
        user=UserOut(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            email_verified=user.email_verified_at is not None,
            created_at=user.created_at,
        ),
        organization=OrganizationOut(id=organization.id, name=organization.name, slug=organization.slug),
        role=role,
        permissions=permissions_for(role),
        session_id=user_session.id,
        csrf_token=user_session.csrf_token,
    )


def _session_out(row: UserSession, current_id: uuid.UUID) -> SessionOut:
    return SessionOut(
        id=row.id,
        created_at=row.created_at,
        last_seen_at=row.last_seen_at,
        expires_at=row.expires_at,
        ip_address=row.ip_address,
        user_agent=row.user_agent,
        current=row.id == current_id,
    )


# --- Public routes ---------------------------------------------------------------------


@router.post("/register", response_model=MeOut, status_code=201, summary="Create an account and its organization")
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
    mailer: Mailer = Depends(get_mailer),
) -> MeOut:
    """Register a user, create their organization with the `owner` role, and sign them in."""
    address = client_address(request, settings)
    enforce(
        limiter,
        bucket="register",
        identifier=address,
        limit=settings.REGISTRATION_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
    )
    result = service.register(
        db,
        settings,
        mailer,
        email=str(payload.email),
        password=payload.password,
        full_name=payload.full_name,
        organization_name=payload.organization_name,
        context=_context(request, settings),
    )
    _set_cookies(response, result, settings)
    return _me(result.user, result.organization, result.role, result.session)


@router.post("/login", response_model=MeOut, summary="Sign in")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> MeOut:
    """Verify the password and start a new session, replacing any session the request carried."""
    address = client_address(request, settings)
    enforce(
        limiter,
        bucket="login",
        identifier=address,
        limit=settings.LOGIN_RATE_LIMIT_PER_MINUTE,
        window_seconds=60,
    )
    previous = request.cookies.get(settings.SESSION_COOKIE_NAME)
    result = service.authenticate(
        db,
        settings,
        email=str(payload.email),
        password=payload.password,
        context=_context(request, settings),
        previous_token_hash=sha256_hex(previous) if previous else None,
    )
    _set_cookies(response, result, settings)
    return _me(result.user, result.organization, result.role, result.session)


@router.post("/verify-email", response_model=MessageOut, summary="Confirm an email address")
def verify_email(
    payload: TokenRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> MessageOut:
    enforce(
        limiter,
        bucket="email-verification",
        identifier=client_address(request, settings),
        limit=settings.VERIFICATION_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
    )
    service.verify_email(db, token=payload.token, context=_context(request, settings))
    return MessageOut(message="Your email address has been verified.")


@router.post("/resend-verification", response_model=MessageOut, status_code=202, summary="Send a new verification link")
def resend_verification(
    payload: EmailRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
    mailer: Mailer = Depends(get_mailer),
) -> MessageOut:
    enforce(
        limiter,
        bucket="email-verification",
        identifier=client_address(request, settings),
        limit=settings.VERIFICATION_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
    )
    service.resend_verification(db, settings, mailer, email=str(payload.email), context=_context(request, settings))
    return MessageOut(message=EMAIL_SENT_MESSAGE)


@router.post("/forgot-password", response_model=MessageOut, status_code=202, summary="Request a password reset link")
def forgot_password(
    payload: EmailRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
    mailer: Mailer = Depends(get_mailer),
) -> MessageOut:
    enforce(
        limiter,
        bucket="password-reset",
        identifier=client_address(request, settings),
        limit=settings.PASSWORD_RESET_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
    )
    service.request_password_reset(db, settings, mailer, email=str(payload.email), context=_context(request, settings))
    return MessageOut(message=EMAIL_SENT_MESSAGE)


@router.post("/reset-password", response_model=MessageOut, summary="Choose a new password with a reset link")
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    limiter: RateLimiter = Depends(get_limiter),
) -> MessageOut:
    enforce(
        limiter,
        bucket="password-reset",
        identifier=client_address(request, settings),
        limit=settings.PASSWORD_RESET_RATE_LIMIT_PER_HOUR,
        window_seconds=3600,
    )
    service.reset_password(
        db, settings, token=payload.token, new_password=payload.new_password, context=_context(request, settings)
    )
    return MessageOut(message="Your password has been reset. You can sign in now.")


# --- Authenticated routes ---------------------------------------------------------------


@router.post("/logout", response_model=MessageOut, **protected(Action.SESSION_REVOKE, summary="Sign out", csrf=True))
def logout(
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> MessageOut:
    service.logout(db, principal=principal, context=_context(request, settings))
    _clear_cookies(response, settings)
    return MessageOut(message="You have been signed out.")


@router.get("/me", response_model=MeOut, **protected(Action.PROFILE_UPDATE, summary="The signed-in user"))
def me(principal: Principal = Depends(get_current_principal)) -> MeOut:
    return _me(principal.user, principal.organization, principal.role, principal.session)


@router.patch("/me", response_model=MeOut, **protected(Action.PROFILE_UPDATE, summary="Update the profile", csrf=True))
def update_me(
    payload: UpdateProfileRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> MeOut:
    service.update_profile(db, principal=principal, full_name=payload.full_name, context=_context(request, settings))
    return _me(principal.user, principal.organization, principal.role, principal.session)


@router.post(
    "/change-password",
    response_model=MessageOut,
    **protected(Action.PASSWORD_CHANGE, summary="Change the password", csrf=True),
)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> MessageOut:
    service.change_password(
        db,
        settings,
        principal=principal,
        current_password=payload.current_password,
        new_password=payload.new_password,
        context=_context(request, settings),
    )
    return MessageOut(message="Your password has been changed. Other sessions have been signed out.")


@router.get(
    "/sessions",
    response_model=SessionListOut,
    **protected(Action.SESSION_REVOKE, summary="List the caller's active sessions"),
)
def list_sessions(
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> SessionListOut:
    rows = service.list_sessions(db, settings, user_id=principal.user.id)
    return SessionListOut(items=[_session_out(row, principal.session.id) for row in rows])


@router.delete(
    "/sessions/{session_id}",
    response_model=MessageOut,
    **protected(Action.SESSION_REVOKE, summary="Revoke one of the caller's sessions", csrf=True),
)
def revoke_session(
    session_id: uuid.UUID,
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> MessageOut:
    current = service.revoke_session(
        db, principal=principal, session_id=session_id, context=_context(request, settings)
    )
    if current:
        _clear_cookies(response, settings)
    return MessageOut(message="Session revoked.")
