"""Authentication endpoints (/auth/register, /auth/login, /auth/me)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import secrets

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.api.rate_limit import enforce_rate_limit
from backend.audit.service import record_audit_event
from backend.auth.dependencies import get_current_user, get_optional_user
from backend.auth.security import create_access_token, hash_secret, verify_secret
from backend.config import get_settings
from backend.database import get_db
from backend.models.user import PasswordResetOTP, User
from backend.services.email_service import send_otp_email
from backend.schemas.auth import (
    ForgotPasswordRequest,
    ResetPasswordRequest,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(
    payload: UserRegisterRequest,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_user),
    _: None = Depends(enforce_rate_limit),
) -> User:
    """Register a new user. Creating an Administrator requires an existing Administrator unless bootstrapping."""
    existing = db.query(User).filter(User.username == payload.username).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{payload.username}' is already registered.",
        )

    if payload.role == "Administrator":
        admin_exists = db.query(User).filter(User.role == "Administrator").first() is not None
        if admin_exists and (current_user is None or current_user.role != "Administrator"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only an authenticated Administrator can register another Administrator.",
            )

    normalized_email = payload.email.strip().lower() if payload.email and payload.email.strip() else None
    if normalized_email:
        email_exists = db.query(User).filter(User.email == normalized_email).first()
        if email_exists is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email address is already registered.",
            )

    user = User(
        username=payload.username,
        email=normalized_email,
        password_hash=hash_secret(payload.password),
        role=payload.role,
        status="ACTIVE",
    )
    db.add(user)
    db.flush()

    record_audit_event(
        db,
        event_type="USER_REGISTERED",
        actor_id=current_user.username if current_user else user.username,
        action="register_user",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={"registered_username": user.username, "role": user.role},
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse)
def login_user(
    payload: UserLoginRequest,
    db: Session = Depends(get_db),
    _: None = Depends(enforce_rate_limit),
) -> TokenResponse:
    """Authenticate user credentials and issue a signed JWT."""
    user = db.query(User).filter(User.username == payload.username).first()
    if user is None or not verify_secret(payload.password, user.password_hash):
        record_audit_event(
            db,
            event_type="USER_LOGIN_FAILED",
            actor_id=payload.username,
            action="login",
            decision="DENY",
            execution_status="REJECTED",
            details={"reason": "Invalid username or password"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    if user.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    token, expires_in = create_access_token(subject=user.username, role=user.role, user_id=user.id)
    record_audit_event(
        db,
        event_type="USER_LOGIN_SUCCESS",
        actor_id=user.username,
        action="login",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={"role": user.role},
    )
    return TokenResponse(
        access_token=token,
        expires_in_seconds=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> User:
    """Return the currently authenticated user profile."""
    return current_user


@router.post("/forgot-password")
def forgot_password(
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
    _: None = Depends(enforce_rate_limit),
) -> dict[str, str]:
    """Generate a 6-digit OTP for password reset."""
    normalized_email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == normalized_email).first()
    if user is None or user.status != "ACTIVE":
        return {"message": "If an account with that email exists, a 6-digit OTP has been sent."}

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)

    otp_record = PasswordResetOTP(
        user_id=user.id,
        email=normalized_email,
        otp_hash=hash_secret(otp_code),
        expires_at=expires_at,
        used=False,
    )
    db.add(otp_record)
    db.commit()

    record_audit_event(
        db,
        event_type="PASSWORD_RESET_REQUESTED",
        actor_id=user.username,
        action="forgot_password",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={"email": normalized_email},
    )

    email_sent = send_otp_email(normalized_email, otp_code, user.username)

    response: dict[str, str] = {
        "message": "If an account with that email exists, a 6-digit OTP has been sent."
    }
    if not email_sent and not get_settings().is_production:
        response["dev_otp"] = otp_code
    return response


@router.post("/reset-password")
def reset_password(
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
    _: None = Depends(enforce_rate_limit),
) -> dict[str, str]:
    """Verify 6-digit OTP and reset the user's password."""
    normalized_email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == normalized_email).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid email or OTP.",
        )

    otp_record = (
        db.query(PasswordResetOTP)
        .filter(
            PasswordResetOTP.user_id == user.id,
            PasswordResetOTP.email == normalized_email,
            PasswordResetOTP.used.is_(False),
        )
        .order_by(PasswordResetOTP.id.desc())
        .first()
    )

    if otp_record is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OTP.",
        )

    expires_at = otp_record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) > expires_at:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OTP has expired. Please request a new one.",
        )

    if not verify_secret(payload.otp, otp_record.otp_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OTP.",
        )

    user.password_hash = hash_secret(payload.new_password)
    otp_record.used = True
    db.commit()

    record_audit_event(
        db,
        event_type="PASSWORD_RESET_COMPLETED",
        actor_id=user.username,
        action="reset_password",
        decision="PERMIT",
        execution_status="SUCCESS",
        details={"email": normalized_email},
    )
    return {"message": "Password has been reset successfully. You can now sign in."}
