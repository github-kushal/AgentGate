"""SMTP email delivery service for password reset OTPs."""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from backend.config import get_settings

logger = logging.getLogger("agentgate.email")


def send_otp_email(recipient_email: str, otp_code: str, username: str) -> bool:
    """Send a 6-digit OTP email via configured SMTP server.

    Returns True if sent, False if SMTP is not configured or delivery failed.
    """
    settings = get_settings()
    if not settings.smtp_host or not settings.smtp_user or not settings.smtp_password:
        logger.warning("SMTP is not configured; skipping email delivery for %s.", recipient_email)
        return False

    sender = settings.smtp_from.strip() or settings.smtp_user
    msg = EmailMessage()
    msg["Subject"] = "AGENTGATE — Your Password Reset OTP"
    msg["From"] = sender
    msg["To"] = recipient_email
    msg.set_content(
        f"Hello {username},\n\n"
        f"Your AGENTGATE password reset OTP is: {otp_code}\n\n"
        f"This code expires in 10 minutes. If you did not request this, please ignore this email.\n"
    )

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
            if settings.smtp_use_tls:
                server.starttls()
            server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
        logger.info("Sent OTP email to %s", recipient_email)
        return True
    except Exception as exc:
        logger.error("Failed to send OTP email to %s: %s", recipient_email, type(exc).__name__)
        return False
