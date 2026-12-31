"""REST API for the CoralCare mobile application.

Module -> endpoints (proposal Table 5.2):
  FR1 User Management       /api/auth/register, /api/auth/verify-email, /api/auth/resend-verification,
                            /api/auth/login, /api/auth/forgot-password, /api/auth/reset-password, /api/profile
  FR2-FR4 Upload/Preprocess/Classify   /api/predict
  FR5 Coral Mapping (GPS + SST)        /api/predict (SST lookup), /api/map, /api/map/zones
  FR6 History & Records     /api/records
  FR7 Dashboard & Analytics /api/dashboard, /api/admin/stats
  FR8 Admin Management      /api/admin/*  (dashboard, record review, users, announcements, CSV export,
                            PDF report)
  Announcements             /api/announcements
"""
import csv
import io
import secrets
import json
import os
import re
import time
import uuid
from datetime import date, datetime

from flask import Blueprint, Response, current_app, g, jsonify, request, send_from_directory
from PIL import Image, ImageOps, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

from .auth import login_required, make_token
from .db import get_db
from .mailer import send_reset_code, send_verification_code
from .security import audit, rate_limit
from .validators import (check_code, check_email, check_name, check_password, check_phone, clean_text,
                         normalise_email, normalise_phone)
from .sst import get_sst
from .classifier import CORAL_REJECT, CORAL_UNSURE

api = Blueprint("api", __name__)
ALLOWED_EXT = {"jpg", "jpeg", "png"}
LABELS = ("Healthy Coral", "Bleached Coral")
REVIEW_STATUSES = ("Pending", "Verified", "Rejected")
# the administrator chooses the reason for a review decision from a fixed list; only the comment is free text
REVIEW_REASONS = {
    "Verified": ("Healthy colour and tissue clearly visible", "Pale or white colour clearly visible",
                 "Partial bleaching visible", "AI result corrected after checking the photo"),
    "Rejected": ("Photo is blurry or too dark", "Coral is not clearly visible", "Not a coral photo",
                 "Duplicate observation", "Location is incorrect"),
}
LEVELS = ("Info", "Warning", "Alert")
FINAL = "COALESCE(r.reviewed_label, r.prediction)"   # label after expert review, else the model's label


# ---------------------------------------------------------------- helpers
def _err(msg, code=400):
    return jsonify(error=msg), code


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _fmt_dt(v):
    return v.strftime("%Y-%m-%d %H:%M:%S") if isinstance(v, datetime) else (
        v.isoformat() if isinstance(v, date) else v)


def _float_or_none(v):
    try:
        f = float(v)
        return f if f == f else None
    except (TypeError, ValueError):
        return None


def _record_json(r):
    return {
        "record_id": r["record_id"],
        "image_url": f"/images/{os.path.basename(r['image_path'])}",
        "prediction": r["prediction"],
        "confidence": round(float(r["confidence"]), 4),
        "upload_date": _fmt_dt(r["upload_date"]),
        "latitude": r.get("latitude"),
        "longitude": r.get("longitude"),
        "sst": r.get("sea_surface_temperature"),
        "site_name": r.get("site_name"),
        "notes": r.get("notes"),
        "review_status": r.get("review_status") or "Pending",
        "reviewed_label": r.get("reviewed_label"),
        "review_note": r.get("review_note"),
        "review_reason": r.get("review_reason"),
        "ai_explanation": r.get("ai_explanation"),
        "reviewed_at": _fmt_dt(r.get("reviewed_at")),
        "final_label": r.get("reviewed_label") or r["prediction"],
        **({"user_name": r["full_name"]} if "full_name" in r else {}),
        **({"user_id": r["user_id"]} if "full_name" in r else {}),
    }


def _user_json(u):
    return {"user_id": u["user_id"], "full_name": u["full_name"], "email": u["email"],
            "phone_number": u["phone_number"], "registration_date": _fmt_dt(u["registration_date"]),
            "account_status": u.get("account_status") or "active", "last_login": _fmt_dt(u.get("last_login")),
            "email_verified": bool(int(u.get("email_verified", 1) if u.get("email_verified") is not None else 1))}


RECORD_COLS = """r.record_id, r.user_id, r.image_path, r.prediction, r.confidence, r.upload_date,
                  r.site_name, r.notes, r.review_status, r.reviewed_label, r.review_note, r.reviewed_at, r.review_reason, r.ai_explanation,
                  l.latitude, l.longitude, l.sea_surface_temperature"""
RECORD_SELECT = ("SELECT " + RECORD_COLS +
                 " FROM coral_record r LEFT JOIN coral_location l ON l.record_id = r.record_id")
ADMIN_RECORD_SELECT = ("SELECT " + RECORD_COLS + ", u.full_name FROM coral_record r "
                       "JOIN user u ON u.user_id = r.user_id LEFT JOIN coral_location l ON l.record_id = r.record_id")


def _clean_text(v, limit):
    return clean_text(v, limit)


def _dirs():
    base = current_app.config["UPLOAD_DIR"]
    pending, images = os.path.join(base, "pending"), os.path.join(base, "images")
    os.makedirs(pending, exist_ok=True)
    os.makedirs(images, exist_ok=True)
    return pending, images


def _cleanup_pending(pending_dir, max_age=24 * 3600):
    cutoff = time.time() - max_age
    for name in os.listdir(pending_dir):
        p = os.path.join(pending_dir, name)
        if os.path.getmtime(p) < cutoff:
            os.remove(p)


# ---------------------------------------------------------------- health
@api.get("/api/health")
def health():
    return jsonify(status="ok", model=current_app.extensions["classifier"].name)


# ---------------------------------------------------------------- FR1 user management
CODE_MINUTES = 15          # verification and reset codes expire after 15 minutes
CODE_MAX_ATTEMPTS = 5      # a code is cancelled after 5 wrong tries
CODE_MAX_PER_WINDOW = 3    # at most 3 codes per account in 15 minutes
MAX_FAILED_LOGINS = 5      # wrong passwords in a row before the account is locked
LOCK_MINUTES = 15
RESET_MINUTES = CODE_MINUTES          # kept for older code
CODE_TABLES = {"reset": ("password_reset", "reset_id", send_reset_code),
               "verify": ("email_verification", "verification_id", send_verification_code)}


def _at(minutes_from_now):
    return datetime.fromtimestamp(time.time() + minutes_from_now * 60).strftime("%Y-%m-%d %H:%M:%S")


def _issue_code(db, u, purpose):
    """Create a 6-digit code for the account, store only its hash and send it by e-mail.
    Returns None on success, or an error response."""
    table, _, sender = CODE_TABLES[purpose]
    recent = db.query(f"SELECT COUNT(*) AS n FROM {table} WHERE user_id = ? AND created_at >= ?",
                      (u["user_id"], _at(-CODE_MINUTES)), one=True)["n"]
    if int(recent) >= CODE_MAX_PER_WINDOW:
        return _err(f"Too many codes requested. Please wait {CODE_MINUTES} minutes and try again.", 429)
    code = f"{secrets.randbelow(1000000):06d}"          # cryptographically secure random number
    db.execute(f"UPDATE {table} SET used = 1 WHERE user_id = ? AND used = 0", (u["user_id"],))
    db.execute(f"INSERT INTO {table} (user_id, code_hash, expires_at, attempts, used, created_at) "
               "VALUES (?, ?, ?, 0, 0, ?)", (u["user_id"], generate_password_hash(code), _at(CODE_MINUTES), _now()))
    db.commit()
    try:
        current_app.extensions.get("code_sender", {}).get(purpose, sender)(u["email"], u["full_name"], code, CODE_MINUTES)
    except Exception as e:  # e-mail server problem: tell the user instead of failing silently
        current_app.logger.error("Could not send %s e-mail: %s", purpose, e)
        return _err("The code could not be sent. Please try again later.", 502)
    return None


def _check_code(db, u, purpose, code):
    """Returns None when the code is right (and marks it used), otherwise an error response."""
    table, idcol, _ = CODE_TABLES[purpose]
    r = db.query(f"SELECT * FROM {table} WHERE user_id = ? AND used = 0 ORDER BY {idcol} DESC LIMIT 1",
                 (u["user_id"],), one=True) if u else None
    if not r or str(_fmt_dt(r["expires_at"])) < _now():
        return _err("The code has expired or is not valid. Please request a new code.", 400)
    if int(r["attempts"]) >= CODE_MAX_ATTEMPTS:
        db.execute(f"UPDATE {table} SET used = 1 WHERE {idcol} = ?", (r[idcol],))
        db.commit()
        return _err("Too many wrong codes. Please request a new code.", 429)
    if check_code(code) or not check_password_hash(r["code_hash"], code):
        db.execute(f"UPDATE {table} SET attempts = attempts + 1 WHERE {idcol} = ?", (r[idcol],))
        db.commit()
        left = CODE_MAX_ATTEMPTS - int(r["attempts"]) - 1
        return _err(f"Incorrect code. {left} attempt{'s' if left != 1 else ''} left.", 400)
    db.execute(f"UPDATE {table} SET used = 1 WHERE user_id = ?", (u["user_id"],))
    return None


def _locked_for(acc):
    """Minutes left on a temporary lock, or 0."""
    until = acc.get("locked_until")
    if not until or str(_fmt_dt(until)) <= _now():
        return 0
    left = datetime.strptime(str(_fmt_dt(until)), "%Y-%m-%d %H:%M:%S") - datetime.now()
    return max(1, int(left.total_seconds() // 60) + 1)


def _failed_login(db, table, key, acc):
    """Count a wrong password; lock the account after MAX_FAILED_LOGINS in a row."""
    n = int(acc.get("failed_logins") or 0) + 1
    if n >= MAX_FAILED_LOGINS:
        db.execute(f"UPDATE {table} SET failed_logins = 0, locked_until = ? WHERE {key} = ?",
                   (_at(LOCK_MINUTES), acc[key]))
        audit(db, "LOGIN_LOCKED", f"{table}:{acc[key]}", f"{MAX_FAILED_LOGINS} wrong passwords",
              actor_role="system", actor_id=None)
        db.commit()
        return _err(f"Too many wrong passwords. The account is locked for {LOCK_MINUTES} minutes.", 429)
    db.execute(f"UPDATE {table} SET failed_logins = ? WHERE {key} = ?", (n, acc[key]))
    db.commit()
    return None


@api.post("/api/auth/register")
@rate_limit(10, 600, "register")
def register():
    """Step 1 of registration: check the input, create the account (not yet verified) and e-mail a code."""
    d = request.get_json(silent=True) or {}
    name = (d.get("full_name") or "").strip()
    email = normalise_email(d.get("email"))
    pw = d.get("password") or ""
    phone = normalise_phone(d.get("phone_number"))
    for problem in (check_name(name), check_email(email), check_phone(phone), check_password(pw, email, name)):
        if problem:
            return _err(problem)
    db = get_db()
    u = db.query("SELECT * FROM user WHERE email = ?", (email,), one=True)
    if u and int(u.get("email_verified", 1)):
        return _err("An account with this email already exists.", 409)
    if u:   # registered before but never verified: update the details and send a new code
        db.execute("UPDATE user SET full_name = ?, password = ?, phone_number = ? WHERE user_id = ?",
                   (name, generate_password_hash(pw), phone, u["user_id"]))
    else:
        db.execute("INSERT INTO user (full_name, email, password, phone_number, registration_date, email_verified) "
                   "VALUES (?, ?, ?, ?, ?, 0)", (name, email, generate_password_hash(pw), phone, date.today().isoformat()))
    db.commit()
    u = db.query("SELECT * FROM user WHERE email = ?", (email,), one=True)
    failed = _issue_code(db, u, "verify")
    if failed:
        return failed
    return jsonify(verification_required=True, email=email, expires_minutes=CODE_MINUTES,
                   message=f"A 6-digit verification code has been sent to {email}."), 201


@api.post("/api/auth/verify-email")
@rate_limit(20, 600, "verify")
def verify_email():
    """Step 2 of registration: the user enters the code from the e-mail; the account becomes active."""
    d = request.get_json(silent=True) or {}
    email, code = normalise_email(d.get("email")), (d.get("code") or "").strip()
    db = get_db()
    u = db.query("SELECT * FROM user WHERE email = ?", (email,), one=True)
    if u and int(u.get("email_verified", 1)):
        return _err("This email is already verified. Please log in.", 409)
    problem = _check_code(db, u, "verify", code)
    if problem:
        return problem
    db.execute("UPDATE user SET email_verified = 1, last_login = ? WHERE user_id = ?", (_now(), u["user_id"]))
    audit(db, "EMAIL_VERIFIED", f"user:{u['user_id']}", actor_role="user", actor_id=u["user_id"])
    db.commit()
    u = db.query("SELECT * FROM user WHERE user_id = ?", (u["user_id"],), one=True)
    return jsonify(token=make_token(u["user_id"], "user", u.get("token_version")), role="user",
                   name=u["full_name"], user=_user_json(u))


@api.post("/api/auth/resend-verification")
@rate_limit(5, 600, "resend")
def resend_verification():
    email = normalise_email((request.get_json(silent=True) or {}).get("email"))
    if check_email(email):
        return _err(check_email(email))
    ok = jsonify(message="If this email is waiting for verification, a new code has been sent.",
                 expires_minutes=CODE_MINUTES)
    db = get_db()
    u = db.query("SELECT * FROM user WHERE email = ?", (email,), one=True)
    if not u or int(u.get("email_verified", 1)):
        return ok
    return _issue_code(db, u, "verify") or ok


@api.post("/api/auth/login")
@rate_limit(20, 300, "login")
def login():
    d = request.get_json(silent=True) or {}
    ident = (d.get("identifier") or d.get("email") or "").strip()
    pw = d.get("password") or ""
    if not ident or not pw:
        return _err("Email/username and password are required.")
    if len(ident) > 254 or len(pw) > 128:
        return _err("Incorrect email/username or password.", 401)
    db = get_db()
    u = db.query("SELECT * FROM user WHERE email = ?", (ident.lower(),), one=True)
    if u:
        mins = _locked_for(u)
        if mins:
            return _err(f"Too many wrong passwords. Please try again in {mins} minute{'s' if mins > 1 else ''}.", 429)
        if not check_password_hash(u["password"], pw):
            return _failed_login(db, "user", "user_id", u) or _err("Incorrect email/username or password.", 401)
        if (u.get("account_status") or "active") == "suspended":
            return _err("Your account has been suspended. Please contact the administrator.", 403)
        if not int(u.get("email_verified", 1)):
            return jsonify(error="Please verify your email first. Enter the code we sent you.",
                           code="EMAIL_NOT_VERIFIED", email=u["email"]), 403
        db.execute("UPDATE user SET last_login = ?, failed_logins = 0, locked_until = NULL WHERE user_id = ?",
                   (_now(), u["user_id"]))
        db.commit()
        return jsonify(token=make_token(u["user_id"], "user", u.get("token_version")), role="user",
                       name=u["full_name"])
    a = db.query("SELECT * FROM admin WHERE username = ?", (ident,), one=True)
    if a:
        mins = _locked_for(a)
        if mins:
            return _err(f"Too many wrong passwords. Please try again in {mins} minute{'s' if mins > 1 else ''}.", 429)
        if not check_password_hash(a["password"], pw):
            return _failed_login(db, "admin", "admin_id", a) or _err("Incorrect email/username or password.", 401)
        db.execute("UPDATE admin SET failed_logins = 0, locked_until = NULL WHERE admin_id = ?", (a["admin_id"],))
        audit(db, "ADMIN_LOGIN", f"admin:{a['admin_id']}", actor_role="admin", actor_id=a["admin_id"])
        db.commit()
        return jsonify(token=make_token(a["admin_id"], "admin", a.get("token_version")), role="admin",
                       name=a["username"])
    return _err("Incorrect email/username or password.", 401)


@api.post("/api/auth/forgot-password")
@rate_limit(5, 600, "forgot")
def forgot_password():
    """Step 1: send a 6-digit code to the account's e-mail. The reply is the same whether or not the e-mail
    exists, so the endpoint cannot be used to find out which e-mails are registered."""
    email = normalise_email((request.get_json(silent=True) or {}).get("email"))
    if check_email(email):
        return _err(check_email(email))
    ok = jsonify(message="If an account exists for this email, a reset code has been sent.",
                 expires_minutes=CODE_MINUTES)
    db = get_db()
    u = db.query("SELECT * FROM user WHERE email = ?", (email,), one=True)
    if not u:
        return ok
    return _issue_code(db, u, "reset") or ok


@api.post("/api/auth/reset-password")
@rate_limit(20, 600, "reset")
def reset_password():
    """Step 2: check the code and set the new password. All old sessions are logged out."""
    d = request.get_json(silent=True) or {}
    email, code = normalise_email(d.get("email")), (d.get("code") or "").strip()
    new_pw = d.get("new_password") or ""
    db = get_db()
    u = db.query("SELECT * FROM user WHERE email = ?", (email,), one=True)
    problem = check_password(new_pw, email, u["full_name"] if u else None)
    if problem:
        return _err(problem)
    problem = _check_code(db, u, "reset", code)
    if problem:
        return problem
    # the code proves the user owns the e-mail, so the e-mail also counts as verified
    db.execute("UPDATE user SET password = ?, token_version = token_version + 1, failed_logins = 0, "
               "locked_until = NULL, email_verified = 1 WHERE user_id = ?", (generate_password_hash(new_pw), u["user_id"]))
    audit(db, "PASSWORD_RESET", f"user:{u['user_id']}", actor_role="user", actor_id=u["user_id"])
    db.commit()
    return jsonify(message="Your password has been reset. You can now log in with the new password.")


@api.get("/api/profile")
@login_required("user")
def get_profile():
    u = get_db().query("SELECT * FROM user WHERE user_id = ?", (g.account_id,), one=True)
    if not u:
        return _err("Account not found.", 404)
    return jsonify(_user_json(u))


@api.put("/api/profile")
@login_required("user")
def update_profile():
    d = request.get_json(silent=True) or {}
    db = get_db()
    u = db.query("SELECT * FROM user WHERE user_id = ?", (g.account_id,), one=True)
    if not u:
        return _err("Account not found.", 404)
    name = (d.get("full_name") or u["full_name"]).strip()
    phone = normalise_phone(d["phone_number"]) if "phone_number" in d else u["phone_number"]
    for problem in (check_name(name), check_phone(phone)):
        if problem:
            return _err(problem)
    new_token = None
    new_pw = d.get("new_password")
    if new_pw:
        if not check_password_hash(u["password"], d.get("current_password") or ""):
            return _err("Current password is incorrect.", 403)
        problem = check_password(new_pw, u["email"], name)
        if problem:
            return _err(problem)
        if check_password_hash(u["password"], new_pw):
            return _err("The new password must be different from the current password.")
        db.execute("UPDATE user SET password = ?, token_version = token_version + 1 WHERE user_id = ?",
                   (generate_password_hash(new_pw), g.account_id))
        audit(db, "PASSWORD_CHANGED", f"user:{g.account_id}")
        new_token = make_token(g.account_id, "user", int(u.get("token_version") or 0) + 1)
    db.execute("UPDATE user SET full_name = ?, phone_number = ? WHERE user_id = ?", (name, phone, g.account_id))
    db.commit()
    out = _user_json(db.query("SELECT * FROM user WHERE user_id = ?", (g.account_id,), one=True))
    if new_token:      # this phone stays logged in; other devices must log in again
        out["token"] = new_token
    return jsonify(out)


# ---------------------------------------------------------------- FR2-FR5 upload, preprocess, classify, SST
MIN_SIDE, MAX_PIXELS = 100, 40_000_000      # reject tiny thumbnails and "decompression bomb" images
Image.MAX_IMAGE_PIXELS = MAX_PIXELS


@api.post("/api/predict")
@login_required("user")
@rate_limit(30, 60, "predict")
def predict():
    f = request.files.get("image")
    if f is None or not f.filename:
        return _err("Please attach a coral image.")
    ext = f.filename.rsplit(".", 1)[-1].lower() if "." in f.filename else ""
    if ext not in ALLOWED_EXT:
        return _err("Unsupported format. Please upload a JPG or PNG image.")
    try:
        img = Image.open(f.stream)
        img.load()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError):
        return _err("The file is not a valid image.")
    # check the real content, not only the file name: a renamed .exe or .gif is rejected
    if img.format not in ("JPEG", "PNG"):
        return _err("Unsupported format. Please upload a JPG or PNG image.")
    if min(img.size) < MIN_SIDE:
        return _err(f"The image is too small. Please use a photo of at least {MIN_SIDE} x {MIN_SIDE} pixels.")

    clf = current_app.extensions["classifier"]
    if hasattr(clf, "analyse"):
        a = clf.analyse(img)
    else:
        label, conf = clf.predict(img)
        a = {"label": label, "confidence": conf, "coral_score": None, "explanation": None}
    label, conf, score = a["label"], a["confidence"], a["coral_score"]
    if score is not None and score < CORAL_REJECT:
        return _err("This photo does not look like a coral. Please take a clear, close photo of a coral "
                    "and try again.", 422)
    coral_check = "unknown" if score is None else ("uncertain" if score < CORAL_UNSURE else "ok")
    explanation = a["explanation"]
    lat = _float_or_none(request.form.get("latitude"))
    lon = _float_or_none(request.form.get("longitude"))
    if (lat is None) != (lon is None):
        return _err("Send both latitude and longitude, or neither.")
    if lat is not None and not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return _err("The location is not valid.")
    sst, sst_source = current_app.extensions["sst"](lat, lon)

    pending, _ = _dirs()
    _cleanup_pending(pending)
    image_id = uuid.uuid4().hex
    clean = ImageOps.exif_transpose(img).convert("RGB")
    clean.thumbnail((1600, 1600))
    clean.save(os.path.join(pending, image_id + ".jpg"), "JPEG", quality=88)
    meta = {"user_id": g.account_id, "prediction": label, "confidence": conf,
            "latitude": lat, "longitude": lon, "sst": sst, "timestamp": _now(),
            "explanation": explanation["summary"] if explanation else None}
    with open(os.path.join(pending, image_id + ".json"), "w") as fh:
        json.dump(meta, fh)
    return jsonify(image_id=image_id, prediction=label, confidence=round(conf, 4),
                   latitude=lat, longitude=lon, sst=sst, sst_source=sst_source,
                   timestamp=meta["timestamp"], explanation=explanation, coral_check=coral_check,
                   coral_score=None if score is None else round(score, 3))


# ---------------------------------------------------------------- FR6 history & records
@api.post("/api/records")
@login_required("user")
def save_record():
    d = request.get_json(silent=True) or {}
    image_id = d.get("image_id") or ""
    if not re.fullmatch(r"[0-9a-f]{32}", image_id):
        return _err("Invalid image reference.")
    pending, images = _dirs()
    meta_path = os.path.join(pending, image_id + ".json")
    if not os.path.exists(meta_path):
        return _err("This prediction has expired or was already saved.", 404)
    with open(meta_path) as fh:
        meta = json.load(fh)
    if meta["user_id"] != g.account_id:
        return _err("Not allowed.", 403)
    os.replace(os.path.join(pending, image_id + ".jpg"), os.path.join(images, image_id + ".jpg"))
    os.remove(meta_path)
    db = get_db()
    try:
        rid = db.execute("INSERT INTO coral_record (user_id, image_path, prediction, confidence, upload_date, "
                         "site_name, notes, review_status, ai_explanation) VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending', ?)",
                         (g.account_id, f"images/{image_id}.jpg", meta["prediction"],
                          meta["confidence"], meta["timestamp"],
                          _clean_text(d.get("site_name"), 100), _clean_text(d.get("notes"), 500),
                          (meta.get("explanation") or None) and meta["explanation"][:400]))
        db.execute("INSERT INTO coral_location (record_id, latitude, longitude, sea_surface_temperature) "
                   "VALUES (?, ?, ?, ?)", (rid, meta["latitude"], meta["longitude"], meta["sst"]))
        if current_app.config.get("IMAGE_DB"):       # photos survive a restart of the cloud server
            with open(os.path.join(images, image_id + ".jpg"), "rb") as fh:
                db.execute("INSERT INTO image_store (name, data, created_at) VALUES (?, ?, ?)",
                           (image_id + ".jpg", fh.read(), _now()))
        db.commit()
    except Exception:
        db.rollback()
        raise
    r = db.query(RECORD_SELECT + " WHERE r.record_id = ?", (rid,), one=True)
    return jsonify(_record_json(r)), 201


@api.get("/api/records")
@login_required("user")
def list_records():
    sql, params = _record_filters(RECORD_SELECT + " WHERE r.user_id = ?", [g.account_id],
                                  search_cols=("r.site_name", "r.notes"))
    rows = get_db().query(sql + " ORDER BY r.upload_date DESC, r.record_id DESC", tuple(params))
    return jsonify([_record_json(r) for r in rows])


def _record_filters(sql, params, search_cols):
    """Apply ?prediction=, ?status= and ?q= filters shared by the user and admin record lists."""
    flt, status, q = request.args.get("prediction"), request.args.get("status"), (request.args.get("q") or "").strip()
    if flt in LABELS:
        sql += f" AND {FINAL} = ?"
        params.append(flt)
    if status in REVIEW_STATUSES:
        sql += " AND r.review_status = ?"
        params.append(status)
    if q:
        sql += " AND (" + " OR ".join(f"LOWER({c}) LIKE ?" for c in search_cols) + ")"
        params += [f"%{q.lower()}%"] * len(search_cols)
    return sql, params


@api.put("/api/records/<int:rid>")
@login_required("user")
def update_own_record(rid):
    d = request.get_json(silent=True) or {}
    db = get_db()
    if not db.query("SELECT record_id FROM coral_record WHERE record_id = ? AND user_id = ?", (rid, g.account_id), one=True):
        return _err("Record not found.", 404)
    db.execute("UPDATE coral_record SET site_name = ?, notes = ? WHERE record_id = ?",
               (_clean_text(d.get("site_name"), 100), _clean_text(d.get("notes"), 500), rid))
    db.commit()
    return jsonify(_record_json(db.query(RECORD_SELECT + " WHERE r.record_id = ?", (rid,), one=True)))


@api.get("/api/records/<int:rid>")
@login_required("user")
def get_record(rid):
    r = get_db().query(RECORD_SELECT + " WHERE r.record_id = ? AND r.user_id = ?", (rid, g.account_id), one=True)
    return jsonify(_record_json(r)) if r else _err("Record not found.", 404)


@api.delete("/api/records/<int:rid>")
@login_required("user")
def delete_own_record(rid):
    return _delete_record(rid, owner=g.account_id)


def _delete_record(rid, owner=None):
    db = get_db()
    sql, params = "SELECT * FROM coral_record WHERE record_id = ?", [rid]
    if owner is not None:
        sql += " AND user_id = ?"
        params.append(owner)
    r = db.query(sql, tuple(params), one=True)
    if not r:
        return _err("Record not found.", 404)
    db.execute("DELETE FROM coral_location WHERE record_id = ?", (rid,))
    db.execute("DELETE FROM coral_record WHERE record_id = ?", (rid,))
    db.commit()
    if current_app.config.get("IMAGE_DB"):
        db.execute("DELETE FROM image_store WHERE name = ?", (os.path.basename(r["image_path"]),))
        db.commit()
    p = os.path.join(current_app.config["UPLOAD_DIR"], r["image_path"])
    try:
        if os.path.exists(p):
            os.remove(p)
    except OSError:          # the file may still be open (being sent to a phone); the record is already deleted
        current_app.logger.warning("Could not remove %s", p)
    return jsonify(deleted=rid)


# ---------------------------------------------------------------- FR5 map
@api.get("/api/map")
@login_required()
def map_points():
    rows = get_db().query(RECORD_SELECT + " WHERE l.latitude IS NOT NULL AND l.longitude IS NOT NULL "
                                          "AND r.review_status <> 'Rejected' ORDER BY r.upload_date DESC")
    out = []
    for r in rows:
        j = _record_json(r)
        j["mine"] = g.role == "user" and r["user_id"] == g.account_id
        out.append(j)
    return jsonify(out)


# Bleaching risk zones (heat map). Observations are grouped into grid cells of about 5.5 km
# (0.05 degrees). NOAA Coral Reef Watch treats SST about 1 degree C above the warmest monthly
# mean as the bleaching threshold; for Malaysian reefs this project uses 30.5 degrees C.
ZONE_CELL_DEG = 0.05
HEAT_STRESS_SST = 30.5


def _risk(total, bleached, avg_sst):
    share = bleached / total if total else 0.0
    hot = avg_sst is not None and avg_sst >= HEAT_STRESS_SST
    if share >= 0.5 or (bleached and hot):
        return "High"
    if bleached or hot:
        return "Moderate"
    return "Low"


@api.get("/api/map/zones")
@login_required()
def map_zones():
    return jsonify(_zones())


def _zones():
    rows = get_db().query(RECORD_SELECT + " WHERE l.latitude IS NOT NULL AND l.longitude IS NOT NULL "
                                          "AND r.review_status <> 'Rejected' ORDER BY r.upload_date")
    cells = {}
    for r in rows:
        key = (round(float(r["latitude"]) / ZONE_CELL_DEG), round(float(r["longitude"]) / ZONE_CELL_DEG))
        cells.setdefault(key, []).append(r)
    zones = []
    for recs in cells.values():
        total = len(recs)
        bleached = [r for r in recs if (r["reviewed_label"] or r["prediction"]) == "Bleached Coral"]
        ssts = [float(r["sea_surface_temperature"]) for r in recs if r["sea_surface_temperature"] is not None]
        avg_sst = round(sum(ssts) / len(ssts), 2) if ssts else None
        zones.append({
            "latitude": round(sum(float(r["latitude"]) for r in recs) / total, 5),
            "longitude": round(sum(float(r["longitude"]) for r in recs) / total, 5),
            "total": total,
            "bleached": len(bleached),
            "healthy": total - len(bleached),
            "bleached_percent": round(100 * len(bleached) / total, 1),
            "average_sst": avg_sst,
            "max_sst": round(max(ssts), 2) if ssts else None,
            "first_observed": _fmt_dt(recs[0]["upload_date"]),
            "last_observed": _fmt_dt(recs[-1]["upload_date"]),
            "last_bleached": _fmt_dt(bleached[-1]["upload_date"]) if bleached else None,
            "risk": _risk(total, len(bleached), avg_sst),
        })
    order = {"High": 0, "Moderate": 1, "Low": 2}
    zones.sort(key=lambda z: (order[z["risk"]], -z["bleached"]))
    return zones


# ---------------------------------------------------------------- FR7 dashboard
def _stats(where="", params=()):
    """Counts exclude records rejected by an administrator and use the reviewed label when there is one."""
    db = get_db()
    where = (where + " AND " if where else "WHERE ") + "r.review_status <> 'Rejected'"
    row = db.query("SELECT COUNT(*) AS total, "
                   f"SUM(CASE WHEN {FINAL} = 'Healthy Coral' THEN 1 ELSE 0 END) AS healthy, "
                   f"SUM(CASE WHEN {FINAL} = 'Bleached Coral' THEN 1 ELSE 0 END) AS bleached, "
                   "SUM(CASE WHEN r.review_status = 'Verified' THEN 1 ELSE 0 END) AS verified, "
                   "SUM(CASE WHEN r.review_status = 'Pending' THEN 1 ELSE 0 END) AS pending "
                   "FROM coral_record r " + where, params, one=True)
    loc = db.query("SELECT COUNT(*) AS n FROM (SELECT DISTINCT ROUND(l.latitude, 3) AS la, ROUND(l.longitude, 3) AS lo "
                   "FROM coral_record r JOIN coral_location l ON l.record_id = r.record_id "
                   + where + " AND l.latitude IS NOT NULL) t", params, one=True)
    sst = db.query("SELECT AVG(l.sea_surface_temperature) AS avg_sst FROM coral_record r "
                   "JOIN coral_location l ON l.record_id = r.record_id " + where, params, one=True)
    total = int(row["total"] or 0)
    healthy, bleached = int(row["healthy"] or 0), int(row["bleached"] or 0)
    return {"total": total, "healthy": healthy, "bleached": bleached,
            "bleached_percent": round(100 * bleached / total, 1) if total else 0.0,
            "locations": int(loc["n"] or 0),
            "verified": int(row["verified"] or 0), "pending": int(row["pending"] or 0),
            "average_sst": round(float(sst["avg_sst"]), 2) if sst["avg_sst"] is not None else None}


@api.get("/api/dashboard")
@login_required("user")
def dashboard():
    s = _stats("WHERE r.user_id = ?", (g.account_id,))
    recent = get_db().query(RECORD_SELECT + " WHERE r.user_id = ? ORDER BY r.upload_date DESC, r.record_id DESC LIMIT 5",
                            (g.account_id,))
    s["recent"] = [_record_json(r) for r in recent]
    return jsonify(s)


# ---------------------------------------------------------------- announcements (all accounts)
def _announcement_json(a):
    return {"announcement_id": a["announcement_id"], "title": a["title"], "message": a["message"],
            "level": a["level"], "is_active": bool(a["is_active"]), "created_at": _fmt_dt(a["created_at"])}


@api.get("/api/announcements")
@login_required()
def announcements():
    rows = get_db().query("SELECT * FROM announcement WHERE is_active = 1 "
                          "ORDER BY created_at DESC, announcement_id DESC LIMIT 5")
    return jsonify([_announcement_json(a) for a in rows])


# ---------------------------------------------------------------- FR8 admin: dashboard
def _month_keys(n=6):
    today = date.today()
    y, m = today.year, today.month
    keys = []
    for _ in range(n):
        keys.append(f"{y:04d}-{m:02d}")
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return list(reversed(keys))


@api.get("/api/admin/stats")
@login_required("admin")
def admin_stats():
    db = get_db()
    s = _stats()
    s["total_users"] = int(db.query("SELECT COUNT(*) AS n FROM user", one=True)["n"])
    s["suspended_users"] = int(db.query("SELECT COUNT(*) AS n FROM user WHERE account_status = 'suspended'",
                                        one=True)["n"])
    s["rejected"] = int(db.query("SELECT COUNT(*) AS n FROM coral_record WHERE review_status = 'Rejected'",
                                 one=True)["n"])
    week_ago = (datetime.now().timestamp() - 7 * 86400)
    week_ago = datetime.fromtimestamp(week_ago).strftime("%Y-%m-%d %H:%M:%S")
    s["new_users_7d"] = int(db.query("SELECT COUNT(*) AS n FROM user WHERE registration_date >= ?",
                                     (week_ago[:10],), one=True)["n"])
    s["observations_7d"] = int(db.query("SELECT COUNT(*) AS n FROM coral_record WHERE upload_date >= ?",
                                        (week_ago,), one=True)["n"])
    # monthly trend of healthy and bleached observations (last 6 months)
    keys = _month_keys()
    trend = {k: {"month": k, "healthy": 0, "bleached": 0} for k in keys}
    for r in db.query(f"SELECT r.upload_date, {FINAL} AS label FROM coral_record r "
                      "WHERE r.review_status <> 'Rejected'"):
        k = str(_fmt_dt(r["upload_date"]))[:7]
        if k in trend:
            trend[k]["bleached" if r["label"] == "Bleached Coral" else "healthy"] += 1
    s["trend"] = [trend[k] for k in keys]
    zones = _zones()
    s["high_risk_areas"] = sum(1 for z in zones if z["risk"] == "High")
    s["risk_areas"] = [z for z in zones if z["risk"] != "Low"][:5]
    s["top_contributors"] = [
        {"user_id": u["user_id"], "full_name": u["full_name"], "records": int(u["n"]), "bleached": int(u["b"] or 0)}
        for u in db.query(f"SELECT u.user_id, u.full_name, COUNT(*) AS n, "
                          f"SUM(CASE WHEN {FINAL} = 'Bleached Coral' THEN 1 ELSE 0 END) AS b "
                          "FROM coral_record r JOIN user u ON u.user_id = r.user_id "
                          "WHERE r.review_status <> 'Rejected' GROUP BY u.user_id, u.full_name "
                          "ORDER BY n DESC LIMIT 5")]
    s.update(_admin_details(db))
    rows = db.query(ADMIN_RECORD_SELECT + " ORDER BY r.upload_date DESC, r.record_id DESC LIMIT 10")
    s["recent"] = [_record_json(r) for r in rows]
    return jsonify(s)


def _admin_details(db):
    """Detailed analytics shown under the dashboard figures: observations per site and sea surface temperature."""
    rows = db.query(f"SELECT COALESCE(r.site_name, '') AS site, {FINAL} AS label, l.sea_surface_temperature AS sst, "
                    "r.upload_date FROM coral_record r LEFT JOIN coral_location l ON l.record_id = r.record_id "
                    "WHERE r.review_status <> 'Rejected'")
    sites = {}
    for r in rows:
        name = (r["site"] or "").strip() or "Site not named"
        x = sites.setdefault(name, {"site_name": name, "total": 0, "healthy": 0, "bleached": 0, "_sst": [],
                                    "last_observed": None})
        x["total"] += 1
        x["bleached" if r["label"] == "Bleached Coral" else "healthy"] += 1
        if r["sst"] is not None:
            x["_sst"].append(float(r["sst"]))
        when = _fmt_dt(r["upload_date"])
        if when and (x["last_observed"] is None or str(when) > str(x["last_observed"])):
            x["last_observed"] = when
    site_list = []
    for x in sites.values():
        ssts = x.pop("_sst")
        x["average_sst"] = round(sum(ssts) / len(ssts), 2) if ssts else None
        x["bleached_percent"] = round(100 * x["bleached"] / x["total"], 1)
        site_list.append(x)
    site_list.sort(key=lambda x: (-x["total"], x["site_name"]))

    def avg(vals):
        return round(sum(vals) / len(vals), 2) if vals else None
    all_sst = [float(r["sst"]) for r in rows if r["sst"] is not None]
    sst = {"average": avg(all_sst), "minimum": round(min(all_sst), 2) if all_sst else None,
           "maximum": round(max(all_sst), 2) if all_sst else None,
           "healthy_average": avg([float(r["sst"]) for r in rows if r["sst"] is not None and r["label"] != "Bleached Coral"]),
           "bleached_average": avg([float(r["sst"]) for r in rows if r["sst"] is not None and r["label"] == "Bleached Coral"]),
           "readings": len(all_sst)}
    reasons = [{"reason": r["review_reason"], "count": int(r["n"])} for r in db.query(
        "SELECT review_reason, COUNT(*) AS n FROM coral_record WHERE review_reason IS NOT NULL "
        "GROUP BY review_reason ORDER BY n DESC")]
    return {"sites": site_list[:10], "sst_summary": sst, "review_reasons": reasons}


# ---------------------------------------------------------------- FR8 admin: users
@api.get("/api/admin/users")
@login_required("admin")
def admin_users():
    sql = (f"SELECT u.*, (SELECT COUNT(*) FROM coral_record r WHERE r.user_id = u.user_id) AS records, "
           f"(SELECT COUNT(*) FROM coral_record r WHERE r.user_id = u.user_id AND {FINAL} = 'Bleached Coral' "
           f"AND r.review_status <> 'Rejected') AS bleached FROM user u WHERE 1 = 1")
    params = []
    q, status = (request.args.get("q") or "").strip().lower(), request.args.get("status")
    if q:
        sql += " AND (LOWER(u.full_name) LIKE ? OR LOWER(u.email) LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
    if status in ("active", "suspended"):
        sql += " AND u.account_status = ?"
        params.append(status)
    rows = get_db().query(sql + " ORDER BY u.user_id DESC", tuple(params))
    return jsonify([{**_user_json(u), "records": int(u["records"]), "bleached": int(u["bleached"] or 0)} for u in rows])


@api.put("/api/admin/users/<int:uid>")
@login_required("admin")
def admin_update_user(uid):
    d = request.get_json(silent=True) or {}
    db = get_db()
    u = db.query("SELECT * FROM user WHERE user_id = ?", (uid,), one=True)
    if not u:
        return _err("User not found.", 404)
    email = normalise_email(d.get("email") or u["email"])
    name = (d.get("full_name") or u["full_name"]).strip()
    phone = normalise_phone(d["phone_number"]) if "phone_number" in d else u["phone_number"]
    for problem in (check_name(name), check_email(email), check_phone(phone)):
        if problem:
            return _err(problem)
    clash = db.query("SELECT user_id FROM user WHERE email = ? AND user_id <> ?", (email, uid), one=True)
    if clash:
        return _err("Another account already uses this email.", 409)
    status = d.get("account_status", u.get("account_status") or "active")
    if status not in ("active", "suspended"):
        return _err("Account status must be active or suspended.")
    db.execute("UPDATE user SET full_name = ?, email = ?, phone_number = ?, account_status = ? WHERE user_id = ?",
               (name, email, phone, status, uid))
    if status != (u.get("account_status") or "active"):
        if status == "suspended":       # log the user out of every device at once
            db.execute("UPDATE user SET token_version = token_version + 1 WHERE user_id = ?", (uid,))
        audit(db, "USER_SUSPENDED" if status == "suspended" else "USER_REACTIVATED", f"user:{uid}", u["email"])
    else:
        audit(db, "USER_EDITED", f"user:{uid}", email)
    db.commit()
    return jsonify(_user_json(db.query("SELECT * FROM user WHERE user_id = ?", (uid,), one=True)))


@api.post("/api/admin/users/<int:uid>/reset-password")
@login_required("admin")
def admin_reset_password(uid):
    db = get_db()
    if not db.query("SELECT user_id FROM user WHERE user_id = ?", (uid,), one=True):
        return _err("User not found.", 404)
    temp = "CC-" + secrets.token_hex(4).upper()          # e.g. CC-4F9A1B2C (letters and numbers)
    db.execute("UPDATE user SET password = ?, token_version = token_version + 1, failed_logins = 0, "
               "locked_until = NULL WHERE user_id = ?", (generate_password_hash(temp), uid))
    audit(db, "USER_PASSWORD_RESET_BY_ADMIN", f"user:{uid}")
    db.commit()
    return jsonify(user_id=uid, temporary_password=temp)


@api.delete("/api/admin/users/<int:uid>")
@login_required("admin")
def admin_delete_user(uid):
    db = get_db()
    if not db.query("SELECT user_id FROM user WHERE user_id = ?", (uid,), one=True):
        return _err("User not found.", 404)
    u = db.query("SELECT email FROM user WHERE user_id = ?", (uid,), one=True)
    for r in db.query("SELECT record_id FROM coral_record WHERE user_id = ?", (uid,)):
        _delete_record(r["record_id"])
    db.execute("DELETE FROM user WHERE user_id = ?", (uid,))
    audit(db, "USER_DELETED", f"user:{uid}", u["email"] if u else None)
    db.commit()
    return jsonify(deleted=uid)


# ---------------------------------------------------------------- FR8 admin: records and expert review
@api.get("/api/admin/records")
@login_required("admin")
def admin_records():
    sql, params = ADMIN_RECORD_SELECT + " WHERE 1 = 1", []
    uid = request.args.get("user_id")
    if uid and uid.isdigit():
        sql += " AND r.user_id = ?"
        params.append(int(uid))
    sql, params = _record_filters(sql, params, search_cols=("u.full_name", "r.site_name"))
    rows = get_db().query(sql + " ORDER BY r.upload_date DESC, r.record_id DESC", tuple(params))
    return jsonify([_record_json(r) for r in rows])


@api.put("/api/admin/records/<int:rid>/review")
@login_required("admin")
def admin_review_record(rid):
    """Expert review: confirm or correct the model's label (Verified) or reject an unusable image."""
    d = request.get_json(silent=True) or {}
    status, label, reason = d.get("status"), d.get("label"), d.get("reason")
    if status not in REVIEW_STATUSES:
        return _err("Status must be Pending, Verified or Rejected.")
    if status == "Verified" and label not in LABELS:
        return _err("Choose Healthy Coral or Bleached Coral to verify the record.")
    if status in REVIEW_REASONS and reason not in REVIEW_REASONS[status]:
        return _err("Choose a reason from the list.")
    db = get_db()
    if not db.query("SELECT record_id FROM coral_record WHERE record_id = ?", (rid,), one=True):
        return _err("Record not found.", 404)
    pending = status == "Pending"
    db.execute("UPDATE coral_record SET review_status = ?, reviewed_label = ?, review_reason = ?, review_note = ?, "
               "reviewed_at = ? WHERE record_id = ?",
               (status, label if status == "Verified" else None, None if pending else reason,
                None if pending else _clean_text(d.get("note"), 255), None if pending else _now(), rid))
    audit(db, "RECORD_REVIEWED", f"record:{rid}", f"{status} {label or ''} {reason or ''}".strip())
    db.commit()
    return jsonify(_record_json(db.query(ADMIN_RECORD_SELECT + " WHERE r.record_id = ?", (rid,), one=True)))


@api.delete("/api/admin/records/<int:rid>")
@login_required("admin")
def admin_delete_record(rid):
    resp = _delete_record(rid)
    if getattr(resp, "status_code", 200) == 200:
        db = get_db()
        audit(db, "RECORD_DELETED", f"record:{rid}")
        db.commit()
    return resp


@api.get("/api/admin/export")
@login_required("admin")
def admin_export():
    """All coral records as a CSV file for researchers (opens in Excel)."""
    db = get_db()
    rows = db.query(ADMIN_RECORD_SELECT + " ORDER BY r.upload_date, r.record_id")
    audit(db, "RECORDS_EXPORTED", None, f"{len(rows)} records")
    db.commit()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["record_id", "date", "observer", "site_name", "latitude", "longitude", "sst_c",
                "model_prediction", "confidence", "review_status", "final_label", "review_note", "notes"])
    for r in rows:
        w.writerow([r["record_id"], _fmt_dt(r["upload_date"]), r["full_name"], r["site_name"] or "",
                    r["latitude"] if r["latitude"] is not None else "",
                    r["longitude"] if r["longitude"] is not None else "",
                    r["sea_surface_temperature"] if r["sea_surface_temperature"] is not None else "",
                    r["prediction"], round(float(r["confidence"]), 4), r["review_status"],
                    r["reviewed_label"] or r["prediction"], r["review_note"] or "", r["notes"] or ""])
    name = f"coralcare_records_{date.today().isoformat()}.csv"
    return Response("﻿" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@api.get("/api/admin/report")
@login_required("admin")
def admin_report():
    """Printable PDF report: summary figures, monthly trend, sites, risk areas and all observations."""
    try:
        from .report import build_report
    except ImportError:
        return _err("PDF reports are not available on this server.", 503)
    db = get_db()
    s = _stats()
    s["total_users"] = int(db.query("SELECT COUNT(*) AS n FROM user", one=True)["n"])
    s["rejected"] = int(db.query("SELECT COUNT(*) AS n FROM coral_record WHERE review_status = 'Rejected'",
                                 one=True)["n"])
    keys = _month_keys()
    trend = {k: {"month": k, "healthy": 0, "bleached": 0} for k in keys}
    for r in db.query(f"SELECT r.upload_date, {FINAL} AS label FROM coral_record r WHERE r.review_status <> 'Rejected'"):
        k = str(_fmt_dt(r["upload_date"]))[:7]
        if k in trend:
            trend[k]["bleached" if r["label"] == "Bleached Coral" else "healthy"] += 1
    s["trend"] = [trend[k] for k in keys]
    s["zones"] = [z for z in _zones() if z["risk"] != "Low"]
    s.update(_admin_details(db))
    records = [_record_json(r) for r in db.query(ADMIN_RECORD_SELECT + " ORDER BY r.upload_date DESC, r.record_id DESC")]
    pdf = build_report(s, records, datetime.now())
    audit(db, "REPORT_EXPORTED", None, f"{len(records)} records")
    db.commit()
    name = f"coralcare_report_{date.today().isoformat()}.pdf"
    return Response(pdf, mimetype="application/pdf", headers={"Content-Disposition": f"attachment; filename={name}"})


# ---------------------------------------------------------------- FR8 admin: announcements
@api.get("/api/admin/announcements")
@login_required("admin")
def admin_announcements():
    rows = get_db().query("SELECT * FROM announcement ORDER BY created_at DESC, announcement_id DESC")
    return jsonify([_announcement_json(a) for a in rows])


@api.post("/api/admin/announcements")
@login_required("admin")
def admin_create_announcement():
    d = request.get_json(silent=True) or {}
    title, message = _clean_text(d.get("title"), 120), _clean_text(d.get("message"), 1000)
    level = d.get("level") or "Info"
    if not title or not message:
        return _err("Title and message are required.")
    if level not in LEVELS:
        return _err("Level must be Info, Warning or Alert.")
    db = get_db()
    aid = db.execute("INSERT INTO announcement (admin_id, title, message, level, is_active, created_at) "
                     "VALUES (?, ?, ?, ?, 1, ?)", (g.account_id, title, message, level, _now()))
    audit(db, "ANNOUNCEMENT_PUBLISHED", f"announcement:{aid}", title)
    db.commit()
    return jsonify(_announcement_json(db.query("SELECT * FROM announcement WHERE announcement_id = ?",
                                               (aid,), one=True))), 201


@api.put("/api/admin/announcements/<int:aid>")
@login_required("admin")
def admin_update_announcement(aid):
    d = request.get_json(silent=True) or {}
    db = get_db()
    a = db.query("SELECT * FROM announcement WHERE announcement_id = ?", (aid,), one=True)
    if not a:
        return _err("Announcement not found.", 404)
    db.execute("UPDATE announcement SET is_active = ? WHERE announcement_id = ?",
               (1 if d.get("is_active", bool(a["is_active"])) else 0, aid))
    db.commit()
    return jsonify(_announcement_json(db.query("SELECT * FROM announcement WHERE announcement_id = ?",
                                               (aid,), one=True)))


@api.delete("/api/admin/announcements/<int:aid>")
@login_required("admin")
def admin_delete_announcement(aid):
    db = get_db()
    if not db.query("SELECT announcement_id FROM announcement WHERE announcement_id = ?", (aid,), one=True):
        return _err("Announcement not found.", 404)
    db.execute("DELETE FROM announcement WHERE announcement_id = ?", (aid,))
    audit(db, "ANNOUNCEMENT_DELETED", f"announcement:{aid}")
    db.commit()
    return jsonify(deleted=aid)


# ---------------------------------------------------------------- FR8 admin: own account
@api.put("/api/admin/password")
@login_required("admin")
def admin_change_password():
    d = request.get_json(silent=True) or {}
    db = get_db()
    a = db.query("SELECT * FROM admin WHERE admin_id = ?", (g.account_id,), one=True)
    if not a or not check_password_hash(a["password"], d.get("current_password") or ""):
        return _err("Current password is incorrect.", 403)
    new_pw = d.get("new_password") or ""
    problem = check_password(new_pw, name=a["username"])
    if problem:
        return _err(problem)
    db.execute("UPDATE admin SET password = ?, token_version = token_version + 1 WHERE admin_id = ?",
               (generate_password_hash(new_pw), g.account_id))
    audit(db, "ADMIN_PASSWORD_CHANGED", f"admin:{g.account_id}")
    db.commit()
    return jsonify(changed=True, token=make_token(g.account_id, "admin", int(a.get("token_version") or 0) + 1))


@api.get("/api/admin/audit")
@login_required("admin")
def admin_audit_log():
    """Security audit log: logins, lockouts, password changes and every administrator action."""
    try:
        limit = max(1, min(int(request.args.get("limit", 100)), 500))
    except ValueError:
        limit = 100
    rows = get_db().query("SELECT * FROM audit_log ORDER BY log_id DESC LIMIT ?", (limit,))
    return jsonify([{"log_id": r["log_id"], "actor_role": r["actor_role"], "actor_id": r["actor_id"],
                     "action": r["action"], "target": r["target"], "details": r["details"],
                     "ip_address": r["ip_address"], "created_at": _fmt_dt(r["created_at"])} for r in rows])


# ---------------------------------------------------------------- images
@api.get("/images/<name>")
def image(name):
    if not re.fullmatch(r"[0-9a-f]{32}\.jpg", name):
        return _err("Not found.", 404)
    folder = os.path.join(current_app.config["UPLOAD_DIR"], "images")
    path = os.path.join(folder, name)
    if not os.path.exists(path) and current_app.config.get("IMAGE_DB"):
        row = get_db().query("SELECT data FROM image_store WHERE name = ?", (name,), one=True)
        if not row:
            return _err("Not found.", 404)
        os.makedirs(folder, exist_ok=True)
        with open(path, "wb") as fh:                 # cache on disk for the next request
            fh.write(row["data"])
    return send_from_directory(folder, name)
