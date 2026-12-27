
import os
import smtplib
from datetime import datetime
from email.message import EmailMessage

from flask import current_app

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


PURPOSE = {
    "reset": ("CoralCare password reset code", "password reset code",
              "If you did not ask to reset your password, you can ignore this e-mail."),
    "verify": ("Verify your CoralCare account", "account verification code",
               "If you did not create a CoralCare account, you can ignore this e-mail."),
}


def send_reset_code(to_email, name, code, minutes):
    return send_code(to_email, name, code, minutes, "reset")


def send_verification_code(to_email, name, code, minutes):
    return send_code(to_email, name, code, minutes, "verify")


def _send_brevo(api_key, to_email, name, subject, text):
    """Send through the Brevo e-mail API over HTTPS (cloud hosts such as Hugging Face block SMTP ports)."""
    import requests
    sender = os.environ.get("MAIL_FROM_EMAIL") or os.environ.get("SMTP_USER", "")
    r = requests.post("https://api.brevo.com/v3/smtp/email", timeout=15,
                      headers={"api-key": api_key, "accept": "application/json", "content-type": "application/json"},
                      json={"sender": {"name": os.environ.get("MAIL_FROM_NAME", "CoralCare"), "email": sender},
                            "to": [{"email": to_email, "name": name or to_email}],
                            "subject": subject, "textContent": text})
    if r.status_code >= 300:
        raise RuntimeError(f"Brevo error {r.status_code}: {r.text[:200]}")
    return "email"


def send_code(to_email, name, code, minutes, purpose="reset"):
    subject, what, ignore = PURPOSE[purpose]
    text = (f"Hello {name},\n\nYour CoralCare {what} is: {code}\n\n"
            f"The code is valid for {minutes} minutes. {ignore}\n\nCoralCare")
    brevo = os.environ.get("BREVO_API_KEY")
    if brevo and not current_app.config.get("TESTING"):
        return _send_brevo(brevo, to_email, name, subject, text)
    host = current_app.config.get("SMTP_HOST") or os.environ.get("SMTP_HOST")
    if not host:
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {to_email}  {purpose} code {code}  (valid {minutes} min)"
        current_app.logger.warning("[DEV MODE] %s for %s: %s", what, to_email, code)
        if not current_app.config.get("TESTING"):
            try:
                with open(os.environ.get("CODE_LOG", os.path.join(HERE, "reset_codes.log")), "a") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass
        return "log"
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER")
    msg["To"] = to_email
    msg.set_content(text)
    with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=15) as s:
        s.starttls()
        if os.environ.get("SMTP_USER"):
            s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
        s.send_message(msg)
    return "email"
