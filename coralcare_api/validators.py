"""Input validation shared by all endpoints (examiner feedback: improve input validation).

Every function returns an error message for the user, or None when the value is valid.
The same rules are also checked in the Android app, but the server never trusts the app:
a request sent by another tool must pass the same checks.
"""
import re
import unicodedata

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$")
# letters (any language), spaces and . ' - @ / between words, e.g. "Nurul Aina", "Ahmad bin Ali", "O'Brien"
NAME_RE = re.compile(r"^[^\W\d_]+([ .'\-@/]+[^\W\d_]+)*\.?$")
PHONE_RE = re.compile(r"^\+?\d{9,15}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.]{3,30}$")
TAG_RE = re.compile(r"<[^>]*>")

NAME_MAX, EMAIL_MAX, PASSWORD_MIN, PASSWORD_MAX = 100, 100, 8, 128   # e-mail column is VARCHAR(100)


def clean_text(value, limit):
    """Free text (site name, notes, announcements): remove HTML tags and control characters,
    collapse repeated spaces and cut to the column size. Returns None for an empty value."""
    if value is None:
        return None
    v = TAG_RE.sub("", str(value))
    v = "".join(ch for ch in v if ch in "\n\t" or unicodedata.category(ch)[0] != "C")
    v = re.sub(r"[ \t]+", " ", v).strip()
    return v[:limit] if v else None


def normalise_email(value):
    return (value or "").strip().lower()


def normalise_phone(value):
    """'012-345 6789' -> '0123456789'; '' -> None."""
    v = re.sub(r"[\s\-()]", "", str(value or ""))
    return v or None


def check_name(name):
    name = (name or "").strip()
    if not name:
        return "Full name is required."
    if len(name) < 2 or len(name) > NAME_MAX:
        return f"Full name must be 2 to {NAME_MAX} characters."
    if not NAME_RE.match(name):
        return "Full name can contain only letters, spaces and . ' - characters."
    return None


def check_email(email):
    if not email:
        return "Email is required."
    if len(email) > EMAIL_MAX or not EMAIL_RE.match(email):
        return "Please enter a valid email address."
    return None


def check_phone(phone):
    if phone is None:
        return None                      # optional field
    if not PHONE_RE.match(phone):
        return "Phone number must be 9 to 15 digits, for example 0123456789."
    return None


def check_password(pw, email=None, name=None):
    """Password policy: 8-128 characters with at least one letter and one number,
    and not the same as the e-mail or name."""
    pw = pw or ""
    if len(pw) < PASSWORD_MIN:
        return f"Password must be at least {PASSWORD_MIN} characters."
    if len(pw) > PASSWORD_MAX:
        return f"Password must be at most {PASSWORD_MAX} characters."
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        return "Password must contain at least one letter and one number."
    low = pw.lower()
    if email and (low == email.lower() or low == email.split("@")[0].lower()):
        return "Password must not be the same as your email."
    if name and low == name.replace(" ", "").lower():
        return "Password must not be the same as your name."
    return None


def check_code(code):
    return None if re.fullmatch(r"\d{6}", code or "") else "Please enter the 6-digit code."
