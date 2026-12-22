import os
import re
import json
import random
import string
import threading
import uuid
import time
import secrets
import hashlib
import hmac
import logging
from functools import wraps
from datetime import datetime, timezone, timedelta
from flask import Flask, render_template, render_template_string, request, jsonify, redirect, url_for, flash, session, send_from_directory
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix

logger = logging.getLogger("examguard.app")

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

from database import (
    init_db,
    get_connection,
    get_setting,
    set_setting,
    save_generation_job,
    update_generation_job,
    get_generation_job,
    create_user,
    authenticate_user,
    get_user_by_id,
    get_student_submissions,
    save_persistent_asset,
    get_persistent_asset,
    publish_student_sync_event,
    record_exam_time_extension
)
from cloud_services import (
    upload_image_to_cloud,
    send_transactional_email
)
from security import (
    record_security_event,
    get_incident_details,
    transition_incident_status,
    add_incident_note,
    generate_mfa_secret,
    get_totp_uri,
    verify_totp_code,
    generate_recovery_codes,
    verify_and_consume_recovery_code,
    encrypt_mfa_secret,
    decrypt_mfa_secret,
    rotate_session,
    check_session_validity,
    review_security_recommendation,
    get_recommendation_details,
    assess_account_risk,
    assess_session_risk,
    assess_device_risk,
    assess_ip_context_risk,
    assess_examination_risk,
    sanitize_security_details,
    anonymize_session_identifier,
)
import base64
from ai_service import (
    extract_text_from_pdf,
    extract_figures_from_pdf,
    generate_questions_with_gemini,
    generate_questions_with_groq,
    generate_questions_unified,
    parse_pasted_paper_unified,
    generate_mock_questions,
    evaluate_answer_with_ai,
    verify_faces_with_gemini,
    generate_viva_defense_questions
)

IST = timezone(timedelta(hours=5, minutes=30))

def get_current_time():
    """Returns the current datetime in IST (Indian Standard Time, UTC+5:30) naive representation for comparison."""
    return datetime.now(IST).replace(tzinfo=None)

app = Flask(__name__, static_url_path=None)
# Session Security: Enforce HttpOnly, SameSite=Lax, and Secure flags
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("FLASK_ENV") == "production" or os.environ.get("RENDER"))
# Apply Werkzeug ProxyFix to correctly resolve X-Forwarded-For, X-Forwarded-Proto, and X-Forwarded-Host behind Render / Cloudflare reverse proxies
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1, x_prefix=1)
# Ensure strong secret key in production (prevent default key session hijacking)
DEFAULT_DEV_SECRET = "examguard-super-secret-key-2026"
def resolve_secret_key(environ=None):
    """Resolves and validates the application SECRET_KEY.

    In production environments (FLASK_ENV='production' or RENDER detected),
    a non-empty SECRET_KEY must be explicitly configured via environment variables.
    Fails fast with a RuntimeError if missing, preventing ephemeral key generation
    that would invalidate active student sessions and past certificate HMAC signatures.
    """
    env = environ if environ is not None else os.environ
    configured = env.get("SECRET_KEY") or ""
    is_prod = env.get("FLASK_ENV") == "production" or bool(env.get("RENDER"))

    if is_prod:
        if not configured.strip():
            raise RuntimeError(
                "CRITICAL SECURITY CONFIGURATION ERROR: SECRET_KEY is not set or is empty. "
                "In production (FLASK_ENV='production' or Render deployment), an explicit, persistent "
                "SECRET_KEY environment variable is mandatory to preserve active examination sessions "
                "and cryptographic certificate HMAC integrity across worker restarts. "
                "Generate a strong 64-character hex key via `secrets.token_hex(32)` and set it in your environment."
            )
        return configured

    return configured or DEFAULT_DEV_SECRET


app.secret_key = resolve_secret_key()

# Cookie & Session Security Hardening
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production" or bool(os.environ.get("RENDER")),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8)
)

# --- IN-MEMORY RATE LIMITING & BRUTE-FORCE LOCKOUT STORE ---
_login_attempts = {} # {ip: {"count": int, "lockout_until": float}}
_rate_limit_lock = threading.Lock()
_api_last_request = {} # {f"{client_ip}:{endpoint}": timestamp}

def is_ip_locked_out(client_ip):
    now = time.time()
    with _rate_limit_lock:
        data = _login_attempts.get(client_ip)
        if not data:
            return False, 0
        if data.get("lockout_until", 0) > now:
            return True, int(data["lockout_until"] - now)
        elif data.get("lockout_until", 0) > 0 and data["lockout_until"] <= now:
            del _login_attempts[client_ip]
    return False, 0

def record_failed_login(client_ip):
    now = time.time()
    with _rate_limit_lock:
        data = _login_attempts.setdefault(client_ip, {"count": 0, "lockout_until": 0})
        data["count"] += 1
        # Lockout after 6 failed attempts for 10 minutes (600s)
        if data["count"] >= 6:
            data["lockout_until"] = now + 600

def reset_login_attempts(client_ip):
    with _rate_limit_lock:
        if client_ip in _login_attempts:
            del _login_attempts[client_ip]

@app.after_request
def apply_security_headers(response):
    """
    Enforces defense-in-depth HTTP security headers, modern Content-Security-Policy (CSP),
    and masks server headers to prevent fingerprinting and automated scanner version heuristics.
    """
    response.headers["Server"] = "WebServer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"

    # OWASP Permissions-Policy (restricts sensor access to explicit examination needs)
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(self), geolocation=(), display-capture=(self), payment=(), usb=()"

    # Modern Content Security Policy (allows necessary CDNs for Tailwind, SweetAlert, Lucide, MathJax, and webcam media)
    csp_directives = [
        "default-src 'self'",
        "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdn.jsdelivr.net https://unpkg.com",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net",
        "font-src 'self' https://fonts.gstatic.com data:",
        "img-src 'self' data: blob: https:",
        "media-src 'self' blob: data:",
        "connect-src 'self' blob: data: https://generativelanguage.googleapis.com https://api.groq.com https://openrouter.ai https://cdn.jsdelivr.net https://storage.googleapis.com https://*.googleapis.com https://tfhub.dev https://*.kaggle.com",
        "frame-ancestors 'none'"
    ]
    response.headers["Content-Security-Policy"] = "; ".join(csp_directives)

    # Apply HSTS over HTTPS / Render reverse proxy
    if request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    # Prevent search engines from indexing private candidate, tutor, exam, or API endpoints
    private_prefixes = ("/student", "/tutor", "/exam", "/api", "/asset", "/submission")
    if request.path.startswith(private_prefixes):
        response.headers["X-Robots-Tag"] = "noindex, nofollow"

    return response

@app.route("/health")
@app.route("/ping")
def health_check():
    """Lightweight endpoint for uptime monitoring and keeping Render instance awake."""
    return jsonify({
        "status": "healthy",
        "service": "Online Examination System",
        "timestamp": get_current_time().isoformat()
    }), 200

@app.route("/robots.txt")
def robots_txt():
    """Serve search engine crawling directives."""
    return send_from_directory(app.static_folder, "robots.txt", mimetype="text/plain")

@app.route("/sitemap.xml")
def sitemap_xml():
    """Serve XML sitemap for public pages."""
    return send_from_directory(app.static_folder, "sitemap.xml", mimetype="application/xml")

@app.route("/favicon.ico")
def favicon_ico():
    """Serve SVG favicon for legacy / standard root favicon requests."""
    return send_from_directory(app.static_folder, "favicon.svg", mimetype="image/svg+xml")

@app.route("/googlede1ba37c9959b88b.html")
def google_verification():
    """Serve Google Search Console ownership verification file directly without authentication."""
    return send_from_directory(app.root_path, "googlede1ba37c9959b88b.html", mimetype="text/html")

# --- CYBERSECURITY HELPERS (Integrity & SIEM Classification) ---
SECURITY_EVENT_CLASSIFICATION = {
    "virtual_camera_detected": {"code": "SEC-001", "severity": "CRITICAL", "desc": "Virtual Video Device / Stream Spoofing Attempt"},
    "devtools_tamper": {"code": "SEC-002", "severity": "CRITICAL", "desc": "Client-Side DOM / JS Reverse Engineering & Tampering"},
    "devtools_attempt": {"code": "SEC-002", "severity": "HIGH", "desc": "Developer Inspection Shortcut Triggered"},
    "impersonation_mismatch": {"code": "SEC-003", "severity": "CRITICAL", "desc": "Biometric Identity Mismatch / Impersonation"},
    "multiple_faces": {"code": "SEC-004", "severity": "HIGH", "desc": "Physical Perimeter Breach: Multiple Persons Detected"},
    "no_face": {"code": "SEC-005", "severity": "MEDIUM", "desc": "Webcam Feed Obscured / Candidate Absence"},
    "mobile_phone_detected": {"code": "SEC-006", "severity": "CRITICAL", "desc": "Unauthorized Communication Device Detected"},
    "tab_switch": {"code": "SEC-007", "severity": "HIGH", "category": "browser_focus", "desc": "Session Window Blur / Unauthorized Tab Switch"},
    "window_blur": {"code": "SEC-008", "severity": "MEDIUM", "category": "browser_focus", "desc": "Operating System Focus Loss / External Overlay"},
    "fullscreen_exit": {"code": "SEC-009", "severity": "HIGH", "category": "fullscreen", "desc": "Kiosk Environment / Fullscreen Sandbox Escape"},
    "clipboard_attempt": {"code": "SEC-010", "severity": "HIGH", "category": "clipboard", "desc": "Restricted Clipboard Injection / Extraction"},
    "clipboard_copy": {"code": "SEC-010A", "severity": "WARNING", "category": "clipboard", "desc": "Unauthorized Copy Attempt on Examination Content"},
    "clipboard_cut": {"code": "SEC-010B", "severity": "WARNING", "category": "clipboard", "desc": "Unauthorized Cut Attempt on Examination Field"},
    "clipboard_paste": {"code": "SEC-010C", "severity": "WARNING", "category": "clipboard", "desc": "Unauthorized Paste Attempt into Answer Field"},
    "right_click": {"code": "SEC-011", "severity": "INFO", "category": "browser_focus", "desc": "Unauthorized Context Menu Invocation"},
    "voice_detected": {"code": "SEC-012", "severity": "WARNING", "category": "audio", "desc": "Acoustic Anomaly / Unauthorized Speech Detected"},
    "session_anomaly": {"code": "SEC-013", "severity": "CRITICAL", "category": "session", "desc": "Concurrent Session / Device Hijacking Attempt"},
    "keystroke_anomaly": {"code": "SEC-014", "severity": "CRITICAL", "category": "input", "desc": "Biometric Keystroke Anomaly / Fast-Type AI Injector Detected"},
    "extension_tamper": {"code": "SEC-015", "severity": "CRITICAL", "category": "dom_integrity", "desc": "Browser Extension / Suspicious Script or DOM Injection Detected"},
    "dom_mutation_detected": {"code": "SEC-015B", "severity": "WARNING", "category": "dom_integrity", "desc": "Suspicious Script or DOM Injection Detected"},
    "secondary_cam_disconnect": {"code": "SEC-016", "severity": "HIGH", "category": "camera", "desc": "Secondary Mobile Camera Disconnected / Obscured"}
}

def row_get(record, key, default=None):
    """
    Safe attribute/item lookup supporting both dict and database Row objects (sqlite3.Row, dict_row).
    Avoids AttributeError: 'sqlite3.Row' object has no attribute 'get'.
    """
    if record is None:
        return default
    if isinstance(record, dict):
        return record.get(key, default)
    try:
        if key in record.keys():
            val = record[key]
            return default if val is None else val
        return default
    except Exception:
        return getattr(record, key, default)


def user_can_access_submission(submission, user_session=None, live_user=None):
    """
    Fail-closed authorization helper checking whether the authenticated user
    may access a submission record.

    - Strictly uses authenticated Flask session identity (never request parameters).
    - Resolves live account status and role via _get_live_user_account_state()
      (cached per request on Flask `g`) unless an explicit `live_user` dict is supplied.
    - Deleted, disabled, or invalid live account records always fail closed (False).
    - Grants admin-level access strictly when the live database role is 'admin'
      (never trusts a potentially stale session['user_role']).
    - For live role 'student':
      * Modern submission (user_id present): requires exact integer match with session['user_id'].
      * Legacy submission (user_id is NULL or empty): requires both submission roll_number
        and session roll_number to be non-empty and match case-insensitively after trim.
    - All other roles or missing/ambiguous states fail closed (False).
    """
    if submission is None:
        return False

    sess = user_session if user_session is not None else session
    auth_uid = sess.get("user_id")
    if not auth_uid:
        return False

    if live_user is None:
        try:
            account_state = _get_live_user_account_state(auth_uid)
        except Exception:
            return False
    else:
        account_state = live_user

    if not isinstance(account_state, dict) or not _is_account_active(account_state):
        return False

    try:
        if account_state.get("id") is None or int(account_state["id"]) != int(auth_uid):
            return False
    except (TypeError, ValueError):
        return False

    live_role = (account_state.get("role") or "").strip().lower()
    if not live_role:
        return False

    if live_role == "admin":
        return True

    if live_role != "student":
        return False

    sub_uid = row_get(submission, "user_id")
    if sub_uid is not None and str(sub_uid).strip() != "":
        try:
            return int(sub_uid) == int(auth_uid)
        except (TypeError, ValueError):
            return False

    # Legacy submission fallback (user_id is NULL/empty): require unambiguous single active student owner
    sub_roll = str(row_get(submission, "roll_number") or "").strip().upper()
    sess_roll = str(sess.get("roll_number") or "").strip().upper()
    if not sub_roll or not sess_roll or sub_roll != sess_roll:
        return False

    conn = None
    try:
        conn = get_connection()
        cursor = conn.cursor()
        has_is_active = _users_has_is_active_column(conn)
        if has_is_active is None:
            return False
        if has_is_active:
            cursor.execute(
                "SELECT id, role, is_active FROM users WHERE LOWER(TRIM(roll_number)) = LOWER(?) LIMIT 2",
                (sub_roll,),
            )
        else:
            cursor.execute(
                "SELECT id, role FROM users WHERE LOWER(TRIM(roll_number)) = LOWER(?) LIMIT 2",
                (sub_roll,),
            )
        matches = cursor.fetchall()
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    # Deny if no account matches or multiple accounts share this roll number
    if len(matches) != 1:
        return False

    owner = dict(matches[0])
    if not _is_account_active(owner):
        return False
    if (owner.get("role") or "").strip().lower() != "student":
        return False
    try:
        return int(owner["id"]) == int(auth_uid)
    except (TypeError, ValueError):
        return False


def _record_unauthorized_submission_access(submission_id, reason="Unauthorized submission access blocked"):
    """Records an authorization event without logging PII, credentials, or biometric data."""
    # Rely on Werkzeug ProxyFix (x_for=1) instead of raw client-controlled leftmost X-Forwarded-For
    client_ip = (request.remote_addr or "127.0.0.1").strip()
    record_security_event(
        event_type="authorization.idor_attempt",
        severity="HIGH",
        event_category="authorization",
        actor_id=session.get("user_id"),
        actor_role=session.get("user_role"),
        target_resource="submission",
        target_resource_id=str(submission_id),
        source_ip=client_ip,
        user_agent=request.user_agent.string if request.user_agent else None,
        endpoint=request.path,
        details={"reason": reason}
    )


def _canonical_answers_digest(answers_json):
    """Return a stable SHA-256 digest for submitted answers, regardless of JSON key order."""
    if answers_json in (None, ""):
        parsed_answers = {}
    elif isinstance(answers_json, str):
        try:
            parsed_answers = json.loads(answers_json)
        except (TypeError, ValueError):
            parsed_answers = answers_json
    else:
        parsed_answers = answers_json
    canonical = json.dumps(parsed_answers, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def generate_submission_integrity_hash(
    submission_id, roll_number, score, total_points, warnings_count, status,
    answers_json=None
):
    """Generate a V2 HMAC covering metadata and a canonical digest of submitted answers."""
    secret = app.secret_key.encode("utf-8")
    payload = {
        "version": 2,
        "submission_id": submission_id,
        "roll_number": roll_number or "",
        "score": float(score or 0.0),
        "total_points": float(total_points or 0.0),
        "warnings_count": int(warnings_count or 0),
        "status": status or "",
        "answers_sha256": _canonical_answers_digest(answers_json),
    }
    message = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def generate_legacy_submission_integrity_hash(
    submission_id, roll_number, score, total_points, warnings_count, status
):
    """Verify historical V1 records during the transition to answer-bound V2 hashes."""
    secret = app.secret_key.encode("utf-8")
    payload = (
        f"EXAMGUARD_V1|SUB:{submission_id}|ROLL:{roll_number}|"
        f"SCORE:{score}/{total_points}|STRK:{warnings_count}|STATUS:{status}"
    ).encode("utf-8")
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def validate_password_strength(password):
    """Return an explanatory error for weak passwords, or None when valid."""
    if not isinstance(password, str) or len(password) < 12:
        return "Password must contain at least 12 characters."
    if not any(char.isupper() for char in password):
        return "Password must contain at least one uppercase letter."
    if not any(char.islower() for char in password):
        return "Password must contain at least one lowercase letter."
    if not any(char.isdigit() for char in password):
        return "Password must contain at least one number."
    return None

def classify_security_event(violation_type):
    """SIEM-style classification for anti-cheat and security violations."""
    return SECURITY_EVENT_CLASSIFICATION.get(violation_type, {
        "code": "SEC-999",
        "severity": "MEDIUM",
        "desc": violation_type.replace('_', ' ').title()
    })

# --- BACKGROUND JOB STORE (thread-safe + database persistent) ---
# Stores AI generation jobs in memory and in the database so any Gunicorn worker process can poll it
_job_store = {}
_job_lock = threading.Lock()

def _cleanup_old_jobs():
    """Remove jobs older than 30 minutes from memory to prevent memory leaks."""
    cutoff = time.time() - 1800
    with _job_lock:
        old = [k for k, v in _job_store.items() if v.get("created_at", 0) < cutoff]
        for k in old:
            del _job_store[k]

def _run_generation_job(job_id, fn, kwargs, extracted_figures=None):
    """Worker thread: runs AI generation, stores result in memory and in database."""
    try:
        result = fn(**kwargs)
        if result and extracted_figures and "extracted_figures" not in result:
            result["extracted_figures"] = extracted_figures
        with _job_lock:
            _job_store[job_id]["status"] = "done"
            _job_store[job_id]["result"] = result
        # Persist to database so any worker process can see it
        try:
            update_generation_job(job_id, "done", result)
        except Exception as db_err:
            print(f"Warning: Failed to update job in DB: {db_err}")
    except Exception as e:
        err_result = {"success": False, "error": str(e)}
        with _job_lock:
            _job_store[job_id]["status"] = "error"
            _job_store[job_id]["result"] = err_result
        try:
            update_generation_job(job_id, "error", err_result)
        except Exception:
            pass

def _parse_to_ist(val):
    """Helper to parse a date/time object or string (stored in UTC) into an IST datetime."""
    if not val:
        return None
    try:
        if isinstance(val, datetime):
            if val.tzinfo is None:
                return val.replace(tzinfo=timezone.utc).astimezone(IST)
            return val.astimezone(IST)
        val_str = str(val).strip().replace('T', ' ')
        if '.' in val_str:
            val_str = val_str.split('.')[0]
        dt = None
        if len(val_str) == 16:
            dt = datetime.strptime(val_str, "%Y-%m-%d %H:%M")
        elif len(val_str) >= 19:
            dt = datetime.strptime(val_str[:19], "%Y-%m-%d %H:%M:%S")
        if dt:
            return dt.replace(tzinfo=timezone.utc).astimezone(IST)
    except Exception:
        pass
    return None

@app.template_filter('format_datetime_12h')
def format_datetime_12h_filter(val):
    if not val:
        return '—'
    try:
        dt_ist = _parse_to_ist(val)
        if dt_ist:
            return dt_ist.strftime("%b %d, %Y, %I:%M %p")
        return str(val)
    except Exception:
        return str(val)

@app.template_filter('format_date')
def format_date_filter(val):
    if not val:
        return '—'
    try:
        dt_ist = _parse_to_ist(val)
        if dt_ist:
            return dt_ist.strftime("%Y-%m-%d")
        val_str = str(val).strip()
        if len(val_str) >= 10:
            return val_str[:10]
        return val_str
    except Exception:
        return str(val)

@app.template_filter('format_time_12h')
def format_time_12h_filter(val):
    if not val:
        return '—'
    try:
        dt_ist = _parse_to_ist(val)
        if dt_ist:
            return dt_ist.strftime("%I:%M %p")
        return str(val)
    except Exception:
        return str(val)

UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB max upload

# Initialize DB on start
init_db()

def generate_exam_code(length=6):
    chars = string.ascii_uppercase + string.digits
    return "".join(random.choice(chars) for _ in range(length))


# --- ZERO-WIDTH CANARY STEGANOGRAPHY & AI HONEYPOT ENGINE ---
# Uses zero-width space (\u200B) for '0' and zero-width non-joiner (\u200C) for '1'
ZW_ZERO = "\u200B"
ZW_ONE = "\u200C"
ZW_DELIM = "\u200D"

def encode_canary_watermark(text, payload_str):
    """
    Silently injects an invisible zero-width binary token into question text.
    If copied to ChatGPT, Telegram, or Chegg, the invisible watermark follows the text!
    """
    if not text or not payload_str:
        return text
    binary = "".join(format(ord(c), "08b") for c in str(payload_str))
    zw_payload = "".join(ZW_ZERO if b == "0" else ZW_ONE for b in binary)
    # Insert invisible canary at the first word boundary
    words = text.split(" ", 1)
    if len(words) > 1:
        return f"{words[0]}{ZW_DELIM}{zw_payload}{ZW_DELIM} {words[1]}"
    return f"{text}{ZW_DELIM}{zw_payload}{ZW_DELIM}"

def decode_canary_watermark(text):
    """Extracts hidden student payload from pasted text, if present."""
    if not text or ZW_DELIM not in text:
        return None
    try:
        parts = text.split(ZW_DELIM)
        for part in parts:
            if all(c in (ZW_ZERO, ZW_ONE) for c in part) and len(part) >= 8 and len(part) % 8 == 0:
                binary = "".join("0" if c == ZW_ZERO else "1" for c in part)
                chars = [chr(int(binary[i:i+8], 2)) for i in range(0, len(binary), 8)]
                return "".join(chars)
    except Exception:
        pass
    return None



# --- AUTHENTICATION & ACCESS CONTROL HELPERS ---

def _users_has_is_active_column(conn):
    """
    Checks once per active DB target whether users.is_active exists (no DDL / no prod migration).
    Returns:
        True  - column exists (cached)
        False - column genuinely does not exist (cached)
        None  - schema inspection failed (not cached; callers must fail closed)
    """
    try:
        import database as _db_mod
        db_url = _db_mod.DATABASE_URL or ""
        if db_url:
            db_target = hashlib.sha256(db_url.encode("utf-8")).hexdigest()[:16]
            cache_key = ("pg", db_target)
        else:
            cache_key = ("sqlite", os.path.abspath(_db_mod.DB_PATH))
    except Exception:
        return None

    if not hasattr(app, "_users_is_active_cache"):
        app._users_is_active_cache = {}
    if cache_key in app._users_is_active_cache:
        return app._users_is_active_cache[cache_key]

    try:
        cur = conn.cursor()
        import database as _db_mod
        if _db_mod.DATABASE_URL:
            cur.execute("""
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'users'
                  AND column_name = 'is_active'
                LIMIT 1
            """)
            has_col = cur.fetchone() is not None
        else:
            rows = cur.execute("PRAGMA table_info(users)").fetchall()
            if not rows:
                return None
            cols = {
                (r["name"] if isinstance(r, dict) or hasattr(r, "keys") else r[1])
                for r in rows
            }
            has_col = "is_active" in cols
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return None

    app._users_is_active_cache[cache_key] = has_col
    return has_col


def _get_live_user_account_state(user_id):
    """
    Fetches minimal live account state (id, role, active_session_token, optional is_active)
    from the database and caches it on Flask `g` for the duration of the current request
    so protected decorators do not perform duplicate DB lookups per request.
    Never fetches password hashes or MFA secrets.
    Returns None (fail closed) if account does not exist or schema inspection fails.
    """
    from flask import g
    cache_map = getattr(g, "_examguard_live_users", None)
    if cache_map is None:
        cache_map = {}
        g._examguard_live_users = cache_map
    if user_id in cache_map:
        return cache_map[user_id]

    conn = get_connection()
    try:
        cursor = conn.cursor()
        has_is_active = _users_has_is_active_column(conn)
        if has_is_active is None:
            return None
        if has_is_active:
            cursor.execute("SELECT id, role, active_session_token, is_active FROM users WHERE id = ?", (user_id,))
        else:
            cursor.execute("SELECT id, role, active_session_token FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        state = dict(row) if row else None
    finally:
        conn.close()

    cache_map[user_id] = state
    return state


def _is_account_active(user_state):
    """Returns False if the user record is missing, invalid, or explicitly deactivated."""
    if not isinstance(user_state, dict) or not user_state:
        return False
    if "is_active" in user_state and user_state["is_active"] is not None:
        try:
            return int(user_state["is_active"]) == 1
        except (TypeError, ValueError):
            return False
    return True


DEVICE_SWITCH_STATUS_TOKEN_TTL_SECONDS = 900  # 15 minutes


def _get_device_switch_status_signing_key():
    """Derives a domain-separated HMAC-SHA256 signing key from app.secret_key."""
    return hmac.new(
        app.secret_key.encode("utf-8"),
        b"ExamGuard::device-switch-status-token::v1",
        hashlib.sha256,
    ).digest()


def _make_device_switch_status_token(request_id, student_id, ttl_seconds=DEVICE_SWITCH_STATUS_TOKEN_TTL_SECONDS, now_ts=None):
    """Generates a time-limited HMAC-SHA256 token bound to (request_id, student_id, expires_at)."""
    issued_ts = int(time.time()) if now_ts is None else int(now_ts)
    expires_at = issued_ts + int(ttl_seconds)
    msg = f"EXAMGUARD_DS_STATUS_V2:{int(request_id)}:{int(student_id)}:{expires_at}".encode("utf-8")
    sig = hmac.new(_get_device_switch_status_signing_key(), msg, hashlib.sha256).hexdigest()
    return f"{expires_at}.{sig}"


def _verify_device_switch_status_token(token, request_id, student_id, now_ts=None):
    """Verifies token format, 15-minute expiry, and constant-time HMAC signature."""
    if not token or not isinstance(token, str):
        return False
    parts = token.strip().split(".")
    if len(parts) != 2:
        return False
    exp_str, sig_hex = parts
    if not exp_str.isascii() or not exp_str.isdigit() or not sig_hex:
        return False
    try:
        expires_at = int(exp_str)
    except (TypeError, ValueError):
        return False

    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if current_ts >= expires_at:
        return False

    msg = f"EXAMGUARD_DS_STATUS_V2:{int(request_id)}:{int(student_id)}:{expires_at}".encode("utf-8")
    expected = hmac.new(_get_device_switch_status_signing_key(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig_hex, expected)


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": "Authentication required. Please log in."}), 401
            flash("Please sign in to access this page.", "warning")
            return redirect(url_for("login", next=request.path))

        # Verify live account exists and is active (cached per request on Flask g)
        live_user = _get_live_user_account_state(user_id)
        if not _is_account_active(live_user):
            session.clear()
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": "Your account is no longer active. Please contact an administrator."}), 401
            flash("Your account is no longer active. Please sign in again.", "danger")
            return redirect(url_for("login"))

        live_role = (live_user.get("role") or "").strip().lower()
        session_role = (session.get("user_role") or "").strip().lower()
        if not live_role or not session_role or session_role != live_role:
            session.clear()
            record_security_event(
                event_type="session.revocation_violation",
                severity="HIGH",
                event_category="session",
                actor_id=user_id,
                actor_role=live_role or "unknown",
                source_ip=(request.remote_addr or "127.0.0.1").strip(),
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint=request.path,
                details={
                    "session_role": session_role or "missing",
                    "live_role": live_role or "missing",
                    "reason": "Stale session role mismatch against live database role"
                }
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": "Your account role has changed. Please sign in again."}), 401
            flash("Your account role has changed. Please sign in again.", "warning")
            return redirect(url_for("login"))

        # Single-device session verification for students
        if live_role == "student":
            my_token = session.get("session_token")
            if my_token:
                active_token = (live_user.get("active_session_token") or "")
                # If active_session_token was cleared (terminated by tutor) or rotated (device replaced):
                if active_token != my_token or not active_token:
                    session.clear()
                    if request.path.startswith("/api/") or request.is_json:
                        return jsonify({
                            "success": False,
                            "error": "You have been signed out because your account was logged in from another device or your session was terminated by an administrator."
                        }), 401
                    flash("You have been signed out because your account was logged in from another device or your session was terminated by an administrator.", "danger")
                    return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function

# --- CSRF DEFENSE & CRYPTOGRAPHIC TOKEN ENGINE ---

@app.before_request
def csrf_protect_check():
    """
    Industry-Grade CSRF Defense:
    1. Origin / Referer Validation: Blocks cross-origin POST, PUT, DELETE, PATCH.
    2. Cryptographic Synchronizer / Double-Submit Token Verification:
       Validates that incoming state-changing requests contain a valid CSRF token matching
       the authenticated session (via 'X-CSRF-Token' header or 'csrf_token' form parameter).
    """
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        # Exempt public health checks, unauthenticated external pings, and companion pairing heartbeats
        if request.path in ("/health", "/ping") or request.path.endswith("/mobile-heartbeat"):
            return None

        # 1. Origin / Referer Host Validation
        origin = request.headers.get("Origin") or request.headers.get("Referer")
        if origin:
            from urllib.parse import urlparse
            origin_host = urlparse(origin).netloc.lower()
            forwarded_host = request.headers.get("X-Forwarded-Host", "").split(",")[0].strip().lower()
            current_host = request.host.lower()
            allowed_hosts = {h for h in (current_host, forwarded_host) if h}
            # Also allow configured public_url domain if set
            pub_url = get_setting("public_url", "")
            if pub_url:
                pub_netloc = urlparse(pub_url).netloc.lower()
                if pub_netloc:
                    allowed_hosts.add(pub_netloc)

            if origin_host and origin_host not in allowed_hosts:
                client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
                record_security_event(
                    event_type="csrf.origin_mismatch",
                    severity="HIGH",
                    event_category="csrf",
                    actor_id=session.get("user_id"),
                    actor_role=session.get("user_role"),
                    source_ip=client_ip,
                    user_agent=request.user_agent.string if request.user_agent else None,
                    endpoint=request.path,
                    details={"origin": origin_host, "allowed_hosts": list(allowed_hosts)}
                )
                return jsonify({
                    "success": False,
                    "error": "Cross-Site Request Blocked (CSRF Security Violation): Origin mismatch."
                }), 403

        # 2. Require a synchronizer token even when the client has no prior session.
        # This closes the login-CSRF gap where an attacker submits a first-ever POST
        # without first loading a page that creates the session token.
        session_token = get_csrf_token()
        request_token = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
        if not request_token and request.is_json:
            json_data = request.get_json(silent=True) or {}
            if isinstance(json_data, dict):
                request_token = json_data.get("csrf_token")

        if not request_token or not secrets.compare_digest(request_token, session_token):
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
            record_security_event(
                event_type="csrf.validation_failed",
                severity="HIGH",
                event_category="csrf",
                actor_id=session.get("user_id"),
                actor_role=session.get("user_role"),
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint=request.path,
                details={"reason": "Missing or mismatched synchronizer token", "method": request.method}
            )
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({
                    "success": False,
                    "code": "SEC-016",
                    "error": "CSRF token missing or invalid",
                    "reauthentication_required": False
                }), 403
            flash("Your security token expired or was invalid. Please try again.", "warning")
            return redirect(request.referrer or url_for("login"))

def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)
    return session["csrf_token"]

@app.context_processor
def inject_csrf_token():
    return dict(csrf_token=get_csrf_token())

@app.route("/api/csrf-token", methods=["GET"])
def api_get_csrf_token():
    """
    Dedicated endpoint to acquire or refresh the CSRF synchronizer token for the current session.
    Requirements:
    - Never exposes session cookies, hashes or auth secrets.
    - If an authenticated session has expired (idle timeout or max lifetime), returns 401 with reauthentication_required.
    - Prevents cross-origin reading via Origin check and No-Store Cache headers.
    - Does not invalidate/regenerate an active authenticated session.
    """
    # 1. Enforce Same-Origin policy
    origin = request.headers.get("Origin") or request.headers.get("Referer")
    if origin:
        from urllib.parse import urlparse
        origin_host = urlparse(origin).netloc.lower()
        forwarded_host = request.headers.get("X-Forwarded-Host", "").split(",")[0].strip().lower()
        current_host = request.host.lower()
        allowed_hosts = {h for h in (current_host, forwarded_host) if h}
        pub_url = get_setting("public_url", "")
        if pub_url:
            pub_netloc = urlparse(pub_url).netloc.lower()
            if pub_netloc:
                allowed_hosts.add(pub_netloc)
        if origin_host and origin_host not in allowed_hosts:
            return jsonify({
                "success": False,
                "error": "Cross-origin token retrieval prohibited."
            }), 403

    # 2. Check session validity if a user was previously logged in
    user_id = session.get("user_id")
    if user_id:
        valid, timeout_msg = check_session_validity()
        if not valid:
            session.clear()
            resp = jsonify({
                "success": False,
                "error": timeout_msg or "Session expired. Please sign in again.",
                "reauthentication_required": True
            })
            resp.status_code = 401
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            resp.headers["Pragma"] = "no-cache"
            return resp

    # 3. Retrieve or create synchronizer token
    token = get_csrf_token()
    resp = jsonify({
        "success": True,
        "csrf_token": token,
        "authenticated": bool(user_id)
    })
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    return resp

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get("user_id"):
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": "Admin authentication required. Please sign in."}), 401
            flash("Please sign in with your Admin ID and password to access the Tutor area.", "warning")
            return redirect(url_for("login", next=request.path, role="admin"))

        # Verify session validity (idle timeout and max lifetime)
        valid, timeout_msg = check_session_validity()
        if not valid:
            session.clear()
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": timeout_msg or "Session expired."}), 401
            flash(timeout_msg or "Your session has expired. Please sign in again.", "warning")
            return redirect(url_for("login", next=request.path, role="admin"))

        if session.get("user_role") != "admin":
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
            record_security_event(
                event_type="authorization.unauthorized_access",
                severity="MEDIUM",
                event_category="authorization",
                actor_id=session.get("user_id"),
                actor_role=session.get("user_role"),
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint=request.path,
                details={"target_role": "admin", "reason": "Non-admin attempted admin area access"}
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": "Access Restricted: Only Admin / Tutor accounts can access this endpoint."}), 403
            flash("Access Restricted: Only Admin / Tutor accounts can access this section.", "danger")
            return redirect(url_for("student_dashboard"))

        # Verify live account exists, is active, and still holds 'admin' role in DB (cached per request)
        live_user = _get_live_user_account_state(session.get("user_id"))
        if not _is_account_active(live_user):
            actor_id = session.get("user_id")
            session.clear()
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
            record_security_event(
                event_type="session.revocation_violation",
                severity="HIGH",
                event_category="session",
                actor_id=actor_id,
                actor_role="admin",
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint=request.path,
                details={"reason": "Deleted or deactivated admin account attempted access"}
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": "Admin account is inactive or no longer exists. Please sign in again."}), 401
            flash("Your administrator account is no longer active. Please sign in again.", "danger")
            return redirect(url_for("login", role="admin"))

        live_role = (live_user.get("role") or "").strip().lower()
        if live_role != "admin":
            actor_id = session.get("user_id")
            session.clear()
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
            record_security_event(
                event_type="authorization.unauthorized_access",
                severity="HIGH",
                event_category="authorization",
                actor_id=actor_id,
                actor_role=live_role or "unknown",
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint=request.path,
                details={"target_role": "admin", "reason": "Demoted account attempted admin access with stale session"}
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"success": False, "error": "Access Restricted: Administrator privileges have been revoked."}), 403
            flash("Your administrator privileges have been revoked. Please sign in again.", "danger")
            return redirect(url_for("login"))

        return f(*args, **kwargs)
    return decorated_function

# --- AUTHENTICATION ROUTES ---

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        confirm_device_switch = request.form.get("confirm_device_switch", "").strip()
        role = request.form.get("role", "student").strip()
        next_url = request.form.get("next", "").strip()
        client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()

        # Handle pending device-switch confirmation (when student confirms replacing existing device session)
        if confirm_device_switch == "1":
            form_switch_token = request.form.get("device_switch_token", "").strip()
            session_switch_token = session.get("pending_device_switch_token", "").strip()
            pending_user_id = session.get("pending_device_switch_user_id")
            pending_expires_at = session.get("pending_device_switch_expires_at", 0)
            now_ts = int(time.time())

            token_to_verify = form_switch_token or session_switch_token

            # Clean session tracking state immediately to prevent re-use
            session.pop("pending_device_switch_user_id", None)
            session.pop("pending_device_switch_token", None)
            session.pop("pending_device_switch_expires_at", None)

            if not pending_user_id or not token_to_verify or now_ts > pending_expires_at:
                session.pop("pending_device_switch_next", None)
                flash("Device switch confirmation expired or invalid. Please sign in again.", "warning")
                return render_template("login.html", role=role, next_url=next_url)

            user = get_user_by_id(pending_user_id)
            if not user or user.get("role") != "student":
                session.pop("pending_device_switch_next", None)
                flash("Student account could not be validated. Please log in again.", "danger")
                return render_template("login.html", role=role, next_url=next_url)

            conn = get_connection()
            cursor = conn.cursor()

            # 1. Acquire row lock on user record FIRST to ensure consistent lock hierarchy:
            # (Lock Order: users row -> pending_device_switches rows).
            # This completely eliminates lock-order inversion deadlocks with administrator termination.
            cursor.execute("SELECT id, active_session_token FROM users WHERE id = ? /* FOR UPDATE */", (user["id"],))
            locked_user = cursor.fetchone()
            current_active_token = (locked_user["active_session_token"] if locked_user else "") or ""

            if not locked_user or not current_active_token:
                conn.rollback()
                conn.close()
                session.pop("pending_device_switch_next", None)
                flash("Session was terminated or modified by administrator. Please sign in again.", "warning")
                return render_template("login.html", role=role, next_url=next_url)

            # 2. Acquire lock and atomically consume the pending confirmation record SECOND.
            # Conditional update guarantees:
            # 1. status must currently be 'PENDING'
            # 2. expires_at must be strictly greater than current timestamp
            # 3. current_session_token must match the user's active_session_token locked above
            #    (so a stale pending confirmation cannot overwrite a newer session or an admin termination)
            # 4. Exactly one simultaneous request will have rowcount == 1
            cursor.execute("""
                UPDATE pending_device_switches
                SET status = 'CONSUMED', consumed_at = CURRENT_TIMESTAMP
                WHERE student_id = ?
                  AND confirmation_token = ?
                  AND status = 'PENDING'
                  AND expires_at > ?
                  AND current_session_token = ?
            """, (user["id"], token_to_verify, now_ts, current_active_token))

            if cursor.rowcount != 1:
                conn.rollback()
                conn.close()
                session.pop("pending_device_switch_next", None)
                flash("Device switch confirmation expired, already used, or invalid. Please sign in again.", "warning")
                return render_template("login.html", role=role, next_url=next_url)

            # Consume redirect target
            next_url = session.pop("pending_device_switch_next", None) or next_url

            # Check for active in_progress or paused exam
            cursor.execute("""
                SELECT s.id, s.exam_id, s.status, s.device_switch_approved, e.title as exam_title
                FROM submissions s
                JOIN exams e ON s.exam_id = e.id
                WHERE (s.user_id = ? OR (s.user_id IS NULL AND s.roll_number = ?))
                  AND s.status IN ('in_progress', 'paused', 'pause_requested')
                ORDER BY s.started_at DESC LIMIT 1
            """, (user["id"], user.get("roll_number") or ""))
            active_exam = cursor.fetchone()

            had_active_exam = 1 if active_exam else 0
            exam_id_val = active_exam["exam_id"] if active_exam else None
            sub_id_val = active_exam["id"] if active_exam else None

            # 3. Atomically update user active_session_token with the locked token check
            new_session_token = secrets.token_hex(20)
            cursor.execute("""
                UPDATE users
                SET active_session_token = ?
                WHERE id = ?
                  AND active_session_token = ?
            """, (new_session_token, user["id"], current_active_token))

            if cursor.rowcount != 1:
                conn.rollback()
                conn.close()
                flash("Session was terminated or modified by administrator. Please sign in again.", "warning")
                return render_template("login.html", role=role, next_url=next_url)

            # Record in device_switch_history
            cursor.execute("""
                INSERT INTO device_switch_history (student_id, switch_type, had_active_exam, exam_id, submission_id, client_ip, user_agent)
                VALUES (?, 'automatic', ?, ?, ?, ?, ?)
            """, (user["id"], had_active_exam, exam_id_val, sub_id_val, client_ip, request.user_agent.string if request.user_agent else ""))

            # Publish sync event so the old device receives instant notification and shuts down
            publish_student_sync_event(
                event_type="session_replaced",
                target_student_id=user["id"],
                exam_id=exam_id_val,
                submission_id=sub_id_val,
                payload={
                    "reason": "Signed in from a new device.",
                    "had_active_exam": bool(had_active_exam),
                    "exam_title": active_exam["exam_title"] if active_exam else ""
                },
                conn=conn
            )

            record_security_event(
                event_type="auth.device_switch_completed",
                severity="INFO",
                event_category="session",
                actor_id=user["id"],
                actor_role="student",
                target_resource="exam" if active_exam else "account",
                target_resource_id=str(exam_id_val) if exam_id_val else str(user["id"]),
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint="/login",
                details={
                    "switch_type": "automatic",
                    "had_active_exam": bool(had_active_exam),
                    "submission_id": sub_id_val
                }
            )

            if active_exam and row_get(active_exam, "device_switch_approved"):
                cursor.execute("UPDATE submissions SET device_switch_approved = 0 WHERE id = ?", (active_exam["id"],))

            conn.commit()
            conn.close()

            # Set session attributes
            session["session_token"] = new_session_token
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["user_name"] = user["full_name"]
            session["user_role"] = user["role"]
            session["roll_number"] = user.get("roll_number") or ""
            session["class_name"] = user.get("class_name") or ""
            session["profile_photo"] = user.get("profile_photo") or ""

            # Rotate session upon successful authentication
            rotate_session()

            # Sync rotated session token to database in a conditional update matching new_session_token
            conn_rot = get_connection()
            cur_rot = conn_rot.cursor()
            cur_rot.execute("UPDATE users SET active_session_token = ? WHERE id = ? AND active_session_token = ?", (session["session_token"], user["id"], new_session_token))
            # Reset student sync cursor to latest event so previously broadcast termination events are never replayed upon new login
            cur_rot.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM student_sync_events")
            max_ev_row = cur_rot.fetchone()
            session["sync_cursor_seed"] = (max_ev_row["max_id"] if max_ev_row else 0) or 0
            conn_rot.commit()
            conn_rot.close()

            flash(f"Signed in successfully as {user['full_name']}! Your previous session was signed out.", "success")
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("student_dashboard"))

        # Standard login flow
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "").strip()

        # Brute-force credential stuffing check (IP-based sliding lockout)
        locked, rem_secs = is_ip_locked_out(client_ip)
        if locked:
            record_security_event(
                event_type="auth.repeated_failed_login",
                severity="HIGH",
                event_category="auth",
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint="/login",
                details={"remaining_seconds": rem_secs, "identifier_masked": identifier[:3] + "***" if len(identifier) > 3 else "***"}
            )
            flash(f"Security Lockout: Too many failed login attempts from this network. Access suspended for {rem_secs // 60 + 1} more minutes.", "danger")
            return render_template("login.html", role=role, prefill=identifier, next_url=next_url)

        user = authenticate_user(identifier, password)
        if user:
            reset_login_attempts(client_ip)
            record_security_event(
                event_type="auth.login_success",
                severity="INFO",
                event_category="auth",
                actor_id=user["id"],
                actor_role=user["role"],
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint="/login",
                details={"role": user["role"]}
            )
            # Check Multi-Factor Authentication requirement for Admins/Tutors
            if user["role"] == "admin" and user.get("mfa_enabled"):
                session["pending_mfa_user_id"] = user["id"]
                session["pending_mfa_next"] = next_url
                return redirect(url_for("mfa_verify_view"))

            # Check single-device & active-exam security rules for student accounts
            if user["role"] == "student":
                conn = get_connection()
                cursor = conn.cursor()

                # Check if this student currently has an active in_progress or paused exam
                cursor.execute("""
                    SELECT s.id, s.exam_id, s.status, s.device_switch_approved, e.title as exam_title
                    FROM submissions s
                    JOIN exams e ON s.exam_id = e.id
                    WHERE (s.user_id = ? OR (s.user_id IS NULL AND s.roll_number = ?))
                      AND s.status IN ('in_progress', 'paused', 'pause_requested')
                    ORDER BY s.started_at DESC LIMIT 1
                """, (user["id"], user.get("roll_number") or ""))
                active_exam = cursor.fetchone()

                existing_token = (user.get("active_session_token") or "").strip()

                # If student already has an active session on another device:
                # Create a database-backed one-time pending device-switch confirmation record (5-minute expiry)
                if existing_token:
                    confirmation_token = secrets.token_urlsafe(32)
                    expires_at_ts = int(time.time()) + 300

                    # Invalidate any older PENDING records for this student
                    cursor.execute("UPDATE pending_device_switches SET status = 'SUPERSEDED' WHERE student_id = ? AND status = 'PENDING'", (user["id"],))
                    cursor.execute("""
                        INSERT INTO pending_device_switches (student_id, confirmation_token, current_session_token, status, expires_at)
                        VALUES (?, ?, ?, 'PENDING', ?)
                    """, (user["id"], confirmation_token, existing_token, expires_at_ts))
                    conn.commit()

                    session["pending_device_switch_user_id"] = user["id"]
                    session["pending_device_switch_token"] = confirmation_token
                    session["pending_device_switch_expires_at"] = expires_at_ts
                    session["pending_device_switch_next"] = next_url

                    record_security_event(
                        event_type="auth.concurrent_session_attempt",
                        severity="MEDIUM",
                        event_category="session",
                        actor_id=user["id"],
                        actor_role="student",
                        target_resource="exam" if active_exam else "account",
                        target_resource_id=str(active_exam["exam_id"]) if active_exam else str(user["id"]),
                        source_ip=client_ip,
                        user_agent=request.user_agent.string if request.user_agent else None,
                        endpoint="/login",
                        details={
                            "submission_id": active_exam["id"] if active_exam else None,
                            "exam_title": active_exam["exam_title"] if active_exam else None,
                            "has_active_exam": bool(active_exam)
                        }
                    )
                    conn.close()

                    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                        return jsonify({
                            "success": False,
                            "requires_device_switch_confirmation": True,
                            "device_switch_token": confirmation_token,
                            "has_active_exam": bool(active_exam),
                            "active_exam_title": active_exam["exam_title"] if active_exam else "",
                            "message": "Your account is currently active on another device. Continuing will automatically sign out your previous session."
                        })

                    return render_template(
                        "login.html",
                        role=role,
                        prefill=identifier,
                        next_url=next_url,
                        prompt_device_switch=True,
                        student_identifier=identifier,
                        device_switch_token=confirmation_token,
                        has_active_exam=bool(active_exam),
                        active_exam_title=active_exam["exam_title"] if active_exam else ""
                    )

                # Fresh login without prior active session
                had_active_exam = 1 if active_exam else 0
                exam_id_val = active_exam["exam_id"] if active_exam else None
                sub_id_val = active_exam["id"] if active_exam else None

                # Generate new single-device session token and atomically update user row
                new_session_token = secrets.token_hex(20)
                cursor.execute("UPDATE users SET active_session_token = ? WHERE id = ?", (new_session_token, user["id"]))

                if active_exam and row_get(active_exam, "device_switch_approved"):
                    cursor.execute("UPDATE submissions SET device_switch_approved = 0 WHERE id = ?", (active_exam["id"],))

                conn.commit()
                conn.close()
                session["session_token"] = new_session_token
            else:
                new_session_token = secrets.token_hex(20)
                session["session_token"] = new_session_token

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["user_name"] = user["full_name"]
            session["user_role"] = user["role"]
            session["roll_number"] = user.get("roll_number") or ""
            session["class_name"] = user.get("class_name") or ""
            session["profile_photo"] = user.get("profile_photo") or ""

            # Rotate session upon successful authentication
            rotate_session()

            # Ensure student active_session_token in users table matches the rotated session_token
            if user["role"] == "student":
                conn_rot = get_connection()
                cur_rot = conn_rot.cursor()
                cur_rot.execute("UPDATE users SET active_session_token = ? WHERE id = ?", (session["session_token"], user["id"]))
                # Reset student sync cursor to latest event so previously broadcast termination events are never replayed upon new login
                cur_rot.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM student_sync_events")
                max_ev_row = cur_rot.fetchone()
                session["sync_cursor_seed"] = (max_ev_row["max_id"] if max_ev_row else 0) or 0
                conn_rot.commit()
                conn_rot.close()

            flash(f"Signed in successfully as {user['full_name']}!", "success")
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            if user["role"] == "admin":
                return redirect(url_for("tutor_dashboard"))
            else:
                return redirect(url_for("student_dashboard"))
        else:
            record_failed_login(client_ip)
            record_security_event(
                event_type="auth.failed_login",
                severity="LOW",
                event_category="auth",
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint="/login",
                details={"identifier_masked": identifier[:3] + "***" if len(identifier) > 3 else "***"}
            )
            flash("Invalid username/email or password.", "danger")
            return render_template("login.html", role=role, prefill=identifier, next_url=next_url)

    role = request.args.get("role", "student")
    next_url = request.args.get("next", "")
    return render_template("login.html", role=role, next_url=next_url)

@app.route("/register", methods=["GET", "POST"])
def register():
    """Allow students to self-register their accounts."""
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        roll_number = request.form.get("roll_number", "").strip().upper()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "").strip()
        email = request.form.get("email", "").strip().lower()
        class_name = request.form.get("class_name", "").strip()
        photo_file = request.files.get("profile_photo")

        # 1. Mandatory Fields Validation
        if not full_name or not roll_number or not username or not password or not email or not class_name:
            flash("Full Name, Roll Number, Username, Class, Email Address, and Password are all mandatory.", "danger")
            return render_template("register.html")

        # 2. Strict Full Name Validation: Must be a genuine human name (letters only, min 2 letters, not numbers/symbols)
        name_letters = sum(1 for c in full_name if c.isalpha())
        if len(full_name) < 3 or name_letters < 2 or full_name.isdigit() or not re.match(r"^[A-Za-z\s.'-]+$", full_name):
            flash("Please enter a valid human Full Name (alphabets only, e.g. 'Rahul Sharma'). Numbers and random characters are strictly not allowed.", "danger")
            return render_template("register.html")

        # 3. Email Address Validation: Must be valid RFC email format
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Please enter a valid Email Address (e.g. student@school.com) to receive exam results and proctoring notices.", "danger")
            return render_template("register.html")

        password_error = validate_password_strength(password)
        if password_error:
            flash(password_error, "danger")
            return render_template("register.html")

        if not photo_file or not photo_file.filename:
            flash("Biometric Reference Photo is required for student registration to prevent exam impersonation.", "danger")
            return render_template("register.html")

        # Save profile photo
        profile_photo_url = ""
        if photo_file and photo_file.filename:
            _, ext = os.path.splitext(secure_filename(photo_file.filename))
            ext = ext.lower() if ext else ".jpg"
            if ext not in [".jpg", ".jpeg", ".png", ".webp", ".bmp"]:
                ext = ".jpg"
            safe_roll = "".join(c if c.isalnum() else "_" for c in roll_number.lower())
            photo_filename = f"reg_{safe_roll}_{int(datetime.now().timestamp())}{ext}"
            photo_dir = os.path.join(os.path.dirname(__file__), "static", "profile_photos")
            os.makedirs(photo_dir, exist_ok=True)
            photo_bytes = photo_file.read()
            with open(os.path.join(photo_dir, photo_filename), "wb") as f:
                f.write(photo_bytes)
            save_persistent_asset(f"profile_photos/{photo_filename}", photo_file.mimetype or "image/jpeg", photo_bytes)
            profile_photo_url = f"/static/profile_photos/{photo_filename}"

        res = create_user(username, email, password, full_name, role="student",
                          roll_number=roll_number, class_name=class_name,
                          profile_photo=profile_photo_url)
        if res.get("success"):
            new_session_token = secrets.token_hex(20)
            sync_cursor_seed = 0
            conn_reg = None
            try:
                conn_reg = get_connection()
                cur_reg = conn_reg.cursor()
                cur_reg.execute(
                    "UPDATE users SET active_session_token = ? WHERE id = ?",
                    (new_session_token, res["user_id"])
                )
                cur_reg.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM student_sync_events")
                max_ev_row = cur_reg.fetchone()
                sync_cursor_seed = (row_get(max_ev_row, "max_id", 0) or 0)
                conn_reg.commit()
            except Exception:
                if conn_reg is not None:
                    try:
                        conn_reg.rollback()
                    except Exception:
                        pass
                session.clear()
                flash("Your account was created, but sign-in could not be completed. Please log in to continue.", "warning")
                return redirect(url_for("login"))
            finally:
                if conn_reg is not None:
                    try:
                        conn_reg.close()
                    except Exception:
                        pass

            # Sign in the new student only after DB commit succeeds, preserving rotation & single-device token
            session.clear()
            session["user_id"] = res["user_id"]
            session["username"] = res["username"]
            session["user_name"] = res["full_name"]
            session["user_role"] = "student"
            session["roll_number"] = res.get("roll_number") or ""
            session["class_name"] = res.get("class_name") or ""
            session["profile_photo"] = profile_photo_url or ""
            session["sync_cursor_seed"] = sync_cursor_seed

            rotate_session()
            # Keep session token synchronized with the token committed to users.active_session_token
            session["session_token"] = new_session_token

            flash(f"Welcome, {full_name}! Your account has been created successfully.", "success")
            return redirect(url_for("student_dashboard"))
        else:
            flash(res.get("error", "Failed to register account."), "danger")
            return render_template("register.html")

    return render_template("register.html")

# --- ADMIN: STUDENT MANAGEMENT ROUTES ---

@app.route("/api/admin/create-student", methods=["POST"])
@admin_required
def admin_create_student():
    """Admin creates a new student account with preset credentials.
    Accepts multipart/form-data (with optional profile_photo file) or JSON.
    """
    # Support both multipart FormData and JSON
    content_type = request.content_type or ""
    if "multipart" in content_type:
        full_name = request.form.get("full_name", "").strip()
        roll_number = request.form.get("roll_number", "").strip().upper()
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "").strip()
        email = request.form.get("email", "").strip().lower() or None
        class_name = request.form.get("class_name", "").strip()
        photo_file = request.files.get("profile_photo")
    else:
        if "application/json" in content_type:
            data = request.get_json(silent=True) or {}
        else:
            try:
                data = json.loads(request.get_data(as_text=True))
            except Exception:
                data = {}
        full_name = data.get("full_name", "").strip()
        roll_number = data.get("roll_number", "").strip().upper()
        username = data.get("username", "").strip().lower()
        password = data.get("password", "").strip()
        email = data.get("email", "").strip().lower() or None
        class_name = data.get("class_name", "").strip()
        photo_file = None

    if not full_name or not roll_number or not username or not password:
        return jsonify({"success": False, "error": "Full Name, Roll Number, Username, and Password are all required."})
    password_error = validate_password_strength(password)
    if password_error:
        return jsonify({"success": False, "error": password_error}), 400

    # Save profile photo if provided
    profile_photo_url = ""
    if photo_file and photo_file.filename:
        _, ext = os.path.splitext(secure_filename(photo_file.filename))
        ext = ext.lower() if ext else ".jpg"
        if ext not in [".jpg", ".jpeg", ".png", ".webp", ".bmp"]:
            ext = ".jpg"
        safe_roll = "".join(c if c.isalnum() else "_" for c in roll_number.lower())
        photo_filename = f"reg_{safe_roll}_{int(datetime.now().timestamp())}{ext}"
        photo_dir = os.path.join(os.path.dirname(__file__), "static", "profile_photos")
        os.makedirs(photo_dir, exist_ok=True)
        photo_bytes = photo_file.read()
        with open(os.path.join(photo_dir, photo_filename), "wb") as f:
            f.write(photo_bytes)
        save_persistent_asset(f"profile_photos/{photo_filename}", photo_file.mimetype or "image/jpeg", photo_bytes)
        profile_photo_url = f"/static/profile_photos/{photo_filename}"

    res = create_user(username, email, password, full_name, role="student",
                      roll_number=roll_number, class_name=class_name,
                      profile_photo=profile_photo_url)
    if res.get("success"):
        return jsonify({"success": True, "message": f"Student account created for {full_name} ({username}).", "student": {
            "id": res["user_id"], "full_name": full_name, "username": username,
            "roll_number": roll_number, "class_name": class_name,
            "has_photo": bool(profile_photo_url)
        }})
    return jsonify({"success": False, "error": res.get("error", "Failed to create student account.")})

@app.route("/api/admin/delete-student/<int:student_id>", methods=["DELETE"])
@admin_required
def admin_delete_student(student_id):
    """Admin deletes a student account."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, full_name, role FROM users WHERE id = ?", (student_id,))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return jsonify({"success": False, "error": "Student not found."})
    if user["role"] == "admin":
        conn.close()
        return jsonify({"success": False, "error": "Cannot delete admin accounts."})
    cursor.execute("DELETE FROM users WHERE id = ?", (student_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": f"Student account deleted."})

@app.route("/api/admin/delete-exam/<int:exam_id>", methods=["DELETE", "POST"])
@admin_required
def admin_delete_exam(exam_id):
    """Admin permanently deletes an exam and its questions, assignments, and submissions."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, title FROM exams WHERE id = ?", (exam_id,))
    exam = cursor.fetchone()
    if not exam:
        conn.close()
        return jsonify({"success": False, "error": "Exam not found."}), 404

    exam_title = exam["title"]
    # Explicitly cascade delete submissions, questions, assignments, violations, and proctor messages
    cursor.execute("SELECT id FROM submissions WHERE exam_id = ?", (exam_id,))
    sub_ids = [r["id"] for r in cursor.fetchall()]
    if sub_ids:
        for sid in sub_ids:
            cursor.execute("DELETE FROM violations WHERE submission_id = ?", (sid,))
            cursor.execute("DELETE FROM proctor_messages WHERE submission_id = ?", (sid,))
        cursor.execute("DELETE FROM submissions WHERE exam_id = ?", (exam_id,))

    cursor.execute("DELETE FROM questions WHERE exam_id = ?", (exam_id,))
    cursor.execute("DELETE FROM exam_assignments WHERE exam_id = ?", (exam_id,))
    cursor.execute("DELETE FROM exams WHERE id = ?", (exam_id,))

    # Broadcast exam_deleted sync event to all students
    publish_student_sync_event(
        event_type="exam_deleted",
        exam_id=exam_id,
        payload={"exam_id": exam_id, "title": exam_title},
        conn=conn
    )

    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": f"Exam '{exam_title}' has been successfully deleted."})

@app.route("/api/admin/reset-password", methods=["POST"])
@admin_required
def admin_reset_password():
    """Admin resets a student's password."""
    from werkzeug.security import generate_password_hash
    data = request.get_json() or {}
    student_id = data.get("student_id")
    new_password = data.get("new_password", "").strip()
    if not student_id or not new_password:
        return jsonify({"success": False, "error": "Student ID and new password are required."})
    password_error = validate_password_strength(new_password)
    if password_error:
        return jsonify({"success": False, "error": password_error}), 400
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, role FROM users WHERE id = ?", (student_id,))
    user = cursor.fetchone()
    if not user:
        conn.close()
        return jsonify({"success": False, "error": "Student not found."})
    if user["role"] == "admin":
        conn.close()
        return jsonify({"success": False, "error": "Cannot change admin password here."})
    cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_password), student_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Password updated successfully."})


@app.route("/api/student/change-password", methods=["POST"])
@login_required
def student_change_password():
    """Logged in student changes their own password."""
    from werkzeug.security import generate_password_hash, check_password_hash
    data = request.get_json() or {}
    user_id = session.get("user_id")
    current_password = data.get("current_password", "").strip()
    new_password = data.get("new_password", "").strip()
    confirm_password = data.get("confirm_password", "").strip()

    if not current_password or not new_password:
        return jsonify({"success": False, "error": "Current password and new password are required."})

    password_error = validate_password_strength(new_password)
    if password_error:
        return jsonify({"success": False, "error": password_error}), 400

    if new_password != confirm_password:
        return jsonify({"success": False, "error": "New password and confirmation do not match."})

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, password_hash FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()

    if not user:
        conn.close()
        return jsonify({"success": False, "error": "User account not found."})

    if not check_password_hash(user["password_hash"], current_password):
        conn.close()
        return jsonify({"success": False, "error": "Current password is incorrect."})

    cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_password), user_id))
    conn.commit()
    conn.close()

    return jsonify({"success": True, "message": "Your password has been updated successfully!"})


@app.route("/logout")
def logout():
    uid = session.get("user_id")
    urole = session.get("user_role")
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
    if uid:
        record_security_event(
            event_type="auth.logout",
            severity="INFO",
            event_category="session",
            actor_id=uid,
            actor_role=urole,
            source_ip=client_ip,
            user_agent=request.user_agent.string if request.user_agent else None,
            endpoint="/logout",
            details={"action": "User initiated session logout"}
        )
    session.clear()
    flash("You have been signed out successfully.", "info")
    return redirect(url_for("login"))

# --- HOME & GENERAL ROUTES ---

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/portfolio")
def portfolio():
    """Redirects to the independently deployed portfolio website on Vercel."""
    return redirect("https://examguard-portfolio.vercel.app/")

@app.route("/PORTFOLIO_CASE_STUDY.md")
def portfolio_case_study_markdown():
    """Serves the raw markdown case study for technical recruiters and reviewers."""
    from flask import send_file
    case_study_path = os.path.join(os.path.dirname(__file__), "PORTFOLIO_CASE_STUDY.md")
    if os.path.exists(case_study_path):
        return send_file(case_study_path, mimetype="text/markdown")
    return "Case study not found.", 404


# --- TUTOR PORTAL ROUTES (ADMIN ONLY) ---

@app.route("/tutor")
@admin_required
def tutor_dashboard():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT e.*,
               (SELECT COUNT(*) FROM questions WHERE exam_id = e.id) as question_count,
               (SELECT COUNT(*) FROM submissions WHERE exam_id = e.id) as submission_count,
               (SELECT COUNT(*) FROM submissions WHERE exam_id = e.id AND status = 'terminated') as terminated_count,
               (SELECT COUNT(*) FROM exam_assignments WHERE exam_id = e.id) as assigned_student_count
        FROM exams e
        ORDER BY e.created_at DESC
    """)
    exams = [dict(r) for r in cursor.fetchall()]
    conn.close()

    gemini_key = get_setting("gemini_api_key", "") or os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = get_setting("groq_api_key", "") or os.environ.get("GROQ_API_KEY", "").strip()
    openrouter_key = get_setting("openrouter_api_key", "") or os.environ.get("OPENROUTER_API_KEY", "").strip()
    public_url = get_setting("public_url", "")
    has_api_key = bool(
        (gemini_key and len(gemini_key.strip()) > 10) or
        (groq_key and len(groq_key.strip()) > 10) or
        (openrouter_key and len(openrouter_key.strip()) > 10)
    )

    conn2 = get_connection()
    cursor2 = conn2.cursor()
    cursor2.execute("""
        SELECT u.id, u.full_name, u.username, u.roll_number, u.email, u.class_name, u.profile_photo, u.created_at,
               u.active_session_token,
               sub.id as active_sub_id, sub.exam_id as active_exam_id, sub.status as active_sub_status,
               ex.title as active_exam_title
        FROM users u
        LEFT JOIN submissions sub ON (sub.user_id = u.id AND sub.status IN ('in_progress', 'paused', 'pause_requested'))
        LEFT JOIN exams ex ON sub.exam_id = ex.id
        WHERE u.role = 'student'
        ORDER BY u.created_at DESC
    """)
    students = [dict(r) for r in cursor2.fetchall()]
    distinct_classes = sorted(list(set(s['class_name'] for s in students if s.get('class_name'))))

    # Query current admin user MFA status
    cursor2.execute("SELECT mfa_enabled, mfa_enrolled_at FROM users WHERE id = ?", (session.get("user_id"),))
    current_admin_row = cursor2.fetchone()
    admin_mfa_enabled = bool(current_admin_row and current_admin_row["mfa_enabled"])
    admin_mfa_enrolled_at = current_admin_row["mfa_enrolled_at"] if current_admin_row else None

    # Query active/unresolved security incidents from security_incidents
    cursor2.execute("""
        SELECT i.*, u.full_name as actor_name, u.roll_number as actor_roll
        FROM security_incidents i
        LEFT JOIN users u ON i.primary_actor_id = u.id
        ORDER BY i.created_at DESC
        LIMIT 50
    """)
    security_incidents = [dict(r) for r in cursor2.fetchall()]

    # Query recent security events for the Live Telemetry stream
    cursor2.execute("""
        SELECT e.*, u.full_name as actor_name, u.roll_number as actor_roll
        FROM security_events e
        LEFT JOIN users u ON e.actor_id = u.id
        ORDER BY e.timestamp DESC
        LIMIT 50
    """)
    security_events_list = [dict(r) for r in cursor2.fetchall()]
    conn2.close()

    # Calculate SOC stats
    sec_critical_count = sum(1 for inc in security_incidents if (inc.get('severity') or '').upper() == 'CRITICAL')
    sec_high_count = sum(1 for inc in security_incidents if (inc.get('severity') or '').upper() == 'HIGH')
    sec_open_count = sum(1 for inc in security_incidents if (inc.get('status') or '').upper() in ('OPEN', 'INVESTIGATING'))
    sec_resolved_count = sum(1 for inc in security_incidents if (inc.get('status') or '').upper() in ('RESOLVED', 'FALSE_POSITIVE'))

    # Query student requests (device switch, exam assistance, special permission, etc.)
    conn_req = get_connection()
    c_req = conn_req.cursor()
    c_req.execute("""
        SELECT r.*,
               u.full_name as student_name, u.username, u.roll_number,
               e.title as exam_title,
               res_u.full_name as resolved_by_name
        FROM device_switch_requests r
        JOIN users u ON r.student_id = u.id
        LEFT JOIN exams e ON r.exam_id = e.id
        LEFT JOIN users res_u ON r.resolved_by = res_u.id
        ORDER BY r.created_at DESC
        LIMIT 100
    """)
    student_requests = [dict(r) for r in c_req.fetchall()]
    pending_requests_count = sum(1 for req in student_requests if req.get('status') == 'pending')

    # Query currently active / live candidates across all exams for the Live Examinations console
    c_req.execute("""
        SELECT s.id, s.exam_id, s.user_id, s.student_name, s.roll_number, s.status,
               s.started_at, s.time_remaining_seconds, s.warnings_count,
               e.title as exam_title, COALESCE(e.subject, 'General') as subject, e.duration_minutes
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.status IN ('in_progress', 'paused', 'pause_requested')
        ORDER BY s.started_at DESC
    """)
    live_candidates = [dict(r) for r in c_req.fetchall()]
    conn_req.close()

    live_ongoing_count = sum(1 for c in live_candidates if c["status"] == "in_progress")
    live_paused_count = sum(1 for c in live_candidates if c["status"] in ("paused", "pause_requested"))

    return render_template(
        "tutor_dashboard.html",
        exams=exams,
        students=students,
        classes=distinct_classes,
        has_api_key=has_api_key,
        has_gemini_key=bool(gemini_key and len(gemini_key.strip()) > 10),
        has_groq_key=bool(groq_key and len(groq_key.strip()) > 10),
        has_openrouter_key=bool(openrouter_key and len(openrouter_key.strip()) > 10),
        gemini_key_mask=(f"{len([k for k in gemini_key.split(',') if k.strip()])} Keys Active" if "," in gemini_key else ((gemini_key[:4] + "..." + gemini_key[-4:]) if len(gemini_key) > 8 else "")),
        groq_key_mask=(f"{len([k for k in groq_key.split(',') if k.strip()])} Keys Active" if "," in groq_key else ((groq_key[:4] + "..." + groq_key[-4:]) if len(groq_key) > 8 else "")),
        openrouter_key_mask=(f"{len([k for k in openrouter_key.split(',') if k.strip()])} Keys Active" if "," in openrouter_key else ((openrouter_key[:6] + "..." + openrouter_key[-4:]) if len(openrouter_key) > 10 else "")),
        admin_mfa_enabled=admin_mfa_enabled,
        admin_mfa_enrolled_at=admin_mfa_enrolled_at,
        public_url=public_url,
        security_incidents=security_incidents,
        security_events_list=security_events_list,
        sec_critical_count=sec_critical_count,
        sec_high_count=sec_high_count,
        sec_open_count=sec_open_count,
        sec_resolved_count=sec_resolved_count,
        student_requests=student_requests,
        pending_requests_count=pending_requests_count,
        live_candidates=live_candidates,
        live_ongoing_count=live_ongoing_count,
        live_paused_count=live_paused_count
    )


@app.route("/admin/security/soc", methods=["GET"])
@admin_required
def admin_soc_dashboard():
    """
    Dedicated Security Operations Centre (SOC) Frontend View.
    Enforces administrator authentication and renders the specialized
    cybersecurity monitoring, risk intelligence, and incident management console.
    """
    return render_template("soc_dashboard.html")


@app.route("/tutor/settings", methods=["GET", "POST"])
@admin_required
def tutor_save_settings():
    gemini_key = request.form.get("gemini_api_key", "").strip()
    groq_key = request.form.get("groq_api_key", "").strip()
    openrouter_key = request.form.get("openrouter_api_key", "").strip()
    public_url = request.form.get("public_url", "").strip().rstrip("/")

    if gemini_key:
        set_setting("gemini_api_key", gemini_key)
    if groq_key:
        set_setting("groq_api_key", groq_key)
    if openrouter_key:
        set_setting("openrouter_api_key", openrouter_key)
    if public_url is not None:
        set_setting("public_url", public_url)

    # Free-for-dev Cloud Services Configuration
    cloudinary_cloud = request.form.get("cloudinary_cloud_name", "").strip()
    cloudinary_key = request.form.get("cloudinary_api_key", "").strip()
    cloudinary_secret = request.form.get("cloudinary_api_secret", "").strip()
    resend_key = request.form.get("resend_api_key", "").strip()

    if cloudinary_cloud: set_setting("cloudinary_cloud_name", cloudinary_cloud)
    if cloudinary_key: set_setting("cloudinary_api_key", cloudinary_key)
    if cloudinary_secret: set_setting("cloudinary_api_secret", cloudinary_secret)
    if resend_key: set_setting("resend_api_key", resend_key)

    flash("Settings updated successfully!", "success")
    return redirect(url_for("tutor_dashboard"))

@app.route("/api/tutor/set-public-url", methods=["POST"])
@admin_required
def api_set_public_url():
    data = request.get_json() or {}
    url = data.get("public_url", "").strip().rstrip("/")
    set_setting("public_url", url)
    return jsonify({"success": True, "public_url": url})

@app.route("/tutor/exam/new")
@admin_required
def new_exam():
    gemini_key = get_setting("gemini_api_key", "") or os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = get_setting("groq_api_key", "") or os.environ.get("GROQ_API_KEY", "").strip()
    has_api_key = bool(
        (gemini_key and len(gemini_key.strip()) > 10) or
        (groq_key and len(groq_key.strip()) > 10)
    )

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, full_name, username, roll_number, class_name FROM users WHERE role = 'student' ORDER BY full_name ASC")
    students = [dict(r) for r in cursor.fetchall()]
    distinct_classes = sorted(list(set(s['class_name'] for s in students if s.get('class_name'))))
    conn.close()

    return render_template("create_exam.html", has_api_key=has_api_key, students=students, classes=distinct_classes)

@app.route("/api/generate-questions", methods=["POST"])
@admin_required
def api_generate_questions():
    """
    Accepts PDF/image/text, starts AI generation in a background thread,
    and immediately returns a job_id. The client polls /api/job-status/<job_id>.
    This prevents any HTTP/proxy timeout regardless of how large the PDF is.
    """
    _cleanup_old_jobs()

    topic_text = request.form.get("topic_text", "").strip()
    custom_prompt = request.form.get("custom_prompt", "").strip()
    custom_format_instruction = request.form.get("custom_format_instruction", "").strip()
    if custom_format_instruction:
        if custom_prompt:
            custom_prompt = f"{custom_prompt}\n\n{custom_format_instruction}"
        else:
            custom_prompt = custom_format_instruction

    total_marks = request.form.get("total_marks", "").strip()
    num_questions = int(request.form.get("num_questions", 5))
    difficulty = request.form.get("difficulty", "Medium")
    question_type = request.form.get("question_type", "mcq")
    use_mock = request.form.get("use_mock", "false").lower() == "true"

    uploaded_files = request.files.getlist("files")
    saved_images = []
    extracted_pdf_texts = []
    extracted_figures = []

    for f in uploaded_files:
        if f and f.filename:
            filename = secure_filename(f.filename)
            file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
            f.save(file_path)

            ext = os.path.splitext(filename)[1].lower()
            if ext == ".pdf":
                pdf_text = extract_text_from_pdf(file_path)
                if pdf_text:
                    extracted_pdf_texts.append(pdf_text)
                pdf_figs = extract_figures_from_pdf(file_path)
                if pdf_figs:
                    extracted_figures.extend(pdf_figs)
            elif ext in [".jpg", ".jpeg", ".png", ".webp"]:
                saved_images.append(file_path)
            elif ext in [".csv", ".txt", ".json"]:
                try:
                    with open(file_path, "r", encoding="utf-8-sig", errors="replace") as df:
                        raw_data = df.read()
                        if raw_data.strip():
                            extracted_pdf_texts.append(f"--- ATTACHED DATASET/CURRICULUM ({filename}) ---\n" + raw_data[:50000])
                except Exception as read_err:
                    print(f"Dataset read warning ({filename}): {read_err}")

    combined_text = ""
    if topic_text:
        combined_text += f"Tutor Instructions / Topics:\n{topic_text}\n\n"
    if extracted_pdf_texts:
        combined_text += "Extracted from Uploaded PDF Documents:\n" + "\n\n".join(extracted_pdf_texts)

    gemini_key = get_setting("gemini_api_key", "") or os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = get_setting("groq_api_key", "") or os.environ.get("GROQ_API_KEY", "").strip()

    # Mock: return immediately
    if use_mock or (not gemini_key and not groq_key):
        result = generate_mock_questions(combined_text, num_questions=num_questions, question_type=question_type, total_marks=total_marks)
        result["extracted_figures"] = extracted_figures
        return jsonify({"job_id": None, "status": "done", "result": result})

    # Start background job — returns immediately, no timeout risk
    job_id = str(uuid.uuid4())
    with _job_lock:
        _job_store[job_id] = {
            "status": "running",
            "result": None,
            "created_at": time.time(),
            "extracted_figures": extracted_figures
        }
    try:
        save_generation_job(job_id, "running", None)
    except Exception as db_err:
        print(f"Warning: Failed to save job to DB: {db_err}")

    kwargs = dict(
        gemini_key=gemini_key,
        groq_key=groq_key,
        text_content=combined_text,
        image_paths=saved_images,
        num_questions=num_questions,
        question_type=question_type,
        difficulty=difficulty,
        custom_prompt=custom_prompt,
        total_marks=total_marks,
        available_figures=extracted_figures
    )
    t = threading.Thread(target=_run_generation_job, args=(job_id, generate_questions_unified, kwargs, extracted_figures), daemon=True)
    t.start()

    return jsonify({"job_id": job_id, "status": "running"})

@app.route("/api/parse-pasted-questions", methods=["POST"])
@admin_required
def api_parse_pasted_questions():
    """
    Direct Paper Parser: Receives raw pasted questions or uploaded PDF / photos,
    and runs fast Gemini multimodal extraction to return structured question objects verbatim.
    """
    _cleanup_old_jobs()
    raw_text = request.form.get("raw_text", "").strip()
    uploaded_files = request.files.getlist("files") or request.files.getlist("file")

    saved_images = []
    extracted_pdf_texts = []
    extracted_figures = []

    for f in uploaded_files:
        if f and f.filename:
            filename = secure_filename(f.filename)
            file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
            f.save(file_path)

            ext = os.path.splitext(filename)[1].lower()
            if ext == ".pdf":
                pdf_text = extract_text_from_pdf(file_path)
                if pdf_text and len(pdf_text.strip()) > 30:
                    extracted_pdf_texts.append(pdf_text)

                # Always extract embedded figures and diagrams from PDF
                try:
                    figs = extract_figures_from_pdf(file_path)
                    if figs:
                        extracted_figures.extend(figs)
                        # Also feed figure images into vision context so Gemini can see the diagrams
                        for fig in figs:
                            local_fig = os.path.join(os.path.dirname(__file__), fig["url"].lstrip("/"))
                            if os.path.exists(local_fig) and local_fig not in saved_images:
                                saved_images.append(local_fig)
                except Exception as e:
                    print("Error extracting figures from PDF:", e)
            elif ext in [".jpg", ".jpeg", ".png", ".webp", ".bmp"]:
                saved_images.append(file_path)

    if extracted_pdf_texts:
        pdf_combined = "\n\n".join(extracted_pdf_texts)
        raw_text = f"{raw_text}\n\n{pdf_combined}".strip() if raw_text else pdf_combined

    if not raw_text and not saved_images:
        return jsonify({"success": False, "error": "No readable text or images found in the uploaded file. Please paste the question text or upload a clear PDF/photo."}), 400

    gemini_key = get_setting("gemini_api_key", "") or os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = get_setting("groq_api_key", "") or os.environ.get("GROQ_API_KEY", "").strip()

    job_id = str(uuid.uuid4())
    with _job_lock:
        _job_store[job_id] = {
            "status": "running",
            "result": None,
            "created_at": time.time(),
            "extracted_figures": extracted_figures
        }
    try:
        save_generation_job(job_id, "running", None)
    except Exception as db_err:
        print(f"Warning: Failed to save parse job to DB: {db_err}")

    kwargs = dict(
        gemini_key=gemini_key,
        groq_key=groq_key,
        raw_text=raw_text,
        image_paths=saved_images,
        available_figures=extracted_figures
    )
    t = threading.Thread(target=_run_generation_job, args=(job_id, parse_pasted_paper_unified, kwargs, extracted_figures), daemon=True)
    t.start()

    return jsonify({"job_id": job_id, "status": "running"})


@app.route("/api/job-status/<job_id>", methods=["GET"])
@admin_required
def api_job_status(job_id):
    """Poll endpoint: returns job status and result when ready (admin/tutor only)."""
    # 1. Check local worker memory
    with _job_lock:
        job = _job_store.get(job_id)

    if job:
        if job["status"] == "running":
            return jsonify({"status": "running"})
        result = job["result"] or {}
        if "extracted_figures" not in result and job.get("extracted_figures"):
            result["extracted_figures"] = job["extracted_figures"]
        return jsonify({"status": job["status"], "result": result})

    # 2. If not found in this worker process's memory, check database
    try:
        db_job = get_generation_job(job_id)
        if db_job:
            if db_job["status"] == "running":
                return jsonify({"status": "running"})
            return jsonify({"status": db_job["status"], "result": db_job["result"] or {}})
    except Exception as e:
        print(f"Error querying job from DB: {e}")

    return jsonify({"status": "not_found"}), 404

@app.route("/api/upload-figure", methods=["POST"])
@admin_required
def api_upload_figure():
    """Uploads a standalone question diagram or image directly from the user's computer."""
    if "figure_file" not in request.files:
        return jsonify({"success": False, "error": "No file uploaded"}), 400
    file = request.files["figure_file"]
    if not file or not file.filename:
        return jsonify({"success": False, "error": "No file selected"}), 400

    filename = secure_filename(file.filename)
    stem, ext = os.path.splitext(filename)
    if ext.lower() not in [".jpg", ".jpeg", ".png", ".webp", ".svg", ".gif"]:
        return jsonify({"success": False, "error": "Only image files (JPG, PNG, WEBP, SVG) are supported"}), 400

    unique_name = f"custom_{int(datetime.now().timestamp())}_{filename}"
    figures_dir = os.path.join(os.path.dirname(__file__), "static", "question_figures")
    os.makedirs(figures_dir, exist_ok=True)

    file_bytes = file.read()
    save_path = os.path.join(figures_dir, unique_name)
    with open(save_path, "wb") as f:
        f.write(file_bytes)

    mime_type = file.mimetype or "image/png"
    save_persistent_asset(f"question_figures/{unique_name}", mime_type, file_bytes)

    return jsonify({"success": True, "figure_url": f"/static/question_figures/{unique_name}"})

@app.route("/api/submission/<int:submission_id>/upload-answer-image", methods=["POST"])
@login_required
def api_upload_answer_image(submission_id):
    """Allows student to upload handwritten answer photo/diagram for subjective questions."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM submissions WHERE id = ?", (submission_id,))
    submission = cursor.fetchone()
    conn.close()

    if not submission:
        return jsonify({"success": False, "error": "Submission not found."}), 404

    # Authorization check before revealing submission status
    if not user_can_access_submission(submission):
        _record_unauthorized_submission_access(submission_id, "Unauthorized answer image upload attempt")
        return jsonify({"success": False, "error": "Access denied."}), 403

    if submission["status"] != "in_progress":
        return jsonify({"success": False, "error": "Exam session is not currently active."}), 400

    uploaded_file = request.files.get("answer_image") or request.files.get("file")
    if not uploaded_file or not uploaded_file.filename:
        return jsonify({"success": False, "error": "No image file provided."}), 400

    raw_name = uploaded_file.filename or "photo.jpg"
    filename = secure_filename(raw_name) or f"photo_{int(datetime.now().timestamp())}.jpg"
    _, ext = os.path.splitext(filename)
    if not ext:
        if uploaded_file.mimetype and uploaded_file.mimetype.startswith("image/"):
            ext = "." + uploaded_file.mimetype.split("/")[-1].replace("jpeg", "jpg")
        else:
            ext = ".jpg"
        filename += ext
    if ext.lower() not in [".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic"]:
        if uploaded_file.mimetype and uploaded_file.mimetype.startswith("image/"):
            filename = os.path.splitext(filename)[0] + ".jpg"
        else:
            return jsonify({"success": False, "error": "Only image formats (JPG, PNG, WEBP) are supported."}), 400

    q_id = request.form.get("question_id", "0")
    unique_name = f"ans_{submission_id}_q{q_id}_{int(datetime.now().timestamp())}_{filename}"
    upload_dir = os.path.join(os.path.dirname(__file__), "static", "student_answers")
    os.makedirs(upload_dir, exist_ok=True)

    file_bytes = uploaded_file.read()

    # Optimize and compress image: Auto-orient EXIF, resize if >1600px, and compress to JPEG quality 82
    # This prevents the database and disk storage from filling up while maintaining clear handwriting readability
    try:
        from PIL import Image, ImageOps
        import io
        with Image.open(io.BytesIO(file_bytes)) as pil_img:
            pil_img = ImageOps.exif_transpose(pil_img)
            if pil_img.mode not in ("RGB", "L"):
                pil_img = pil_img.convert("RGB")

            # Scale down if camera shot exceeds 1600px width/height
            max_dim = 1600
            if max(pil_img.size) > max_dim:
                pil_img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)

            out_buf = io.BytesIO()
            pil_img.save(out_buf, format="JPEG", quality=82, optimize=True)
            file_bytes = out_buf.getvalue()
            mime_type = "image/jpeg"
    except Exception as comp_err:
        print(f"Image upload optimization skipped: {comp_err}")
        mime_type = uploaded_file.mimetype or "image/jpeg"

    save_path = os.path.join(upload_dir, unique_name)
    with open(save_path, "wb") as f:
        f.write(file_bytes)

    # Also save permanently to database so it never vanishes on Render restarts
    save_persistent_asset(f"student_answers/{unique_name}", mime_type, file_bytes)

    # Cloudinary Persistent Cloud Upload (Free-for-dev)
    is_cloud, cloud_url = upload_image_to_cloud(file_bytes, folder="examguard/student_answers", public_id=unique_name.rsplit('.', 1)[0])
    img_url_to_return = cloud_url if is_cloud else f"/static/student_answers/{unique_name}"

    return jsonify({
        "success": True,
        "image_url": img_url_to_return
    })

def _send_static_file_with_persistence(filename):
    """
    Overrides Flask's default static file handler so that if an uploaded file
    (profile photo, answer image, figure) was wiped from disk by Render's ephemeral filesystem,
    it automatically restores and serves it from the database persistent_assets table.
    """
    from flask import send_from_directory, abort, Response
    clean_filename = str(filename).replace("\\", "/").lstrip("/")
    static_root = app.static_folder or os.path.join(os.path.dirname(__file__), "static")
    file_path = os.path.join(static_root, clean_filename)

    if os.path.exists(file_path):
        return send_from_directory(static_root, clean_filename)

    # Check database persistent assets (PostgreSQL Neon / Render)
    res = get_persistent_asset(clean_filename)
    if res:
        mime_type, raw_bytes = res
        # Re-materialize to local disk for fast subsequent reads
        try:
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            with open(file_path, "wb") as f:
                f.write(raw_bytes)
        except Exception:
            pass
        resp = Response(raw_bytes, mimetype=mime_type)
        resp.headers["Cache-Control"] = "public, max-age=86400"
        return resp

    abort(404)

# Hook into Flask's static handler
app.send_static_file = _send_static_file_with_persistence

@app.route("/static/<path:filename>")
def custom_static_serve(filename):
    return app.send_static_file(filename)

@app.route("/asset/<path:asset_key>")
def serve_persistent_asset(asset_key):
    """Fallback endpoint that serves images directly from database if local ephemeral file was erased."""
    res = get_persistent_asset(asset_key)
    if not res:
        return "Asset not found", 404
    mime_type, raw_bytes = res
    from flask import Response
    resp = Response(raw_bytes, mimetype=mime_type)
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp

@app.route("/api/student/upload-profile-photo", methods=["POST"])
@login_required
def api_upload_profile_photo():
    """Allows student or admin to upload their reference profile photo for biometric verification."""
    uploaded_file = request.files.get("profile_photo") or request.files.get("file")
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Not logged in."}), 401

    if not uploaded_file or not uploaded_file.filename:
        return jsonify({"success": False, "error": "No image file provided."}), 400

    filename = secure_filename(uploaded_file.filename) or "profile.jpg"
    _, ext = os.path.splitext(filename)
    if not ext:
        ext = ".jpg"
    if ext.lower() not in [".jpg", ".jpeg", ".png", ".webp", ".bmp", ".heic"]:
        ext = ".jpg"

    unique_name = f"user_{user_id}_{int(datetime.now().timestamp())}{ext}"
    upload_dir = os.path.join(os.path.dirname(__file__), "static", "profile_photos")
    os.makedirs(upload_dir, exist_ok=True)

    file_bytes = uploaded_file.read()
    save_path = os.path.join(upload_dir, unique_name)
    with open(save_path, "wb") as f:
        f.write(file_bytes)

    # Save permanently to database persistent_assets
    mime_type = uploaded_file.mimetype or "image/jpeg"
    save_persistent_asset(f"profile_photos/{unique_name}", mime_type, file_bytes)
    rel_url = f"/static/profile_photos/{unique_name}"

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET profile_photo = ? WHERE id = ?", (rel_url, user_id))
    conn.commit()
    conn.close()

    session["profile_photo"] = rel_url
    return jsonify({"success": True, "profile_photo_url": rel_url})

@app.route("/api/submission/<int:submission_id>/verify-face-ai", methods=["POST"])
@login_required
def api_verify_face_ai(submission_id):
    """
    Biometric Face Verification endpoint using Gemini Vision AI.
    Compares live webcam snapshot with student's registered reference photo.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.*, u.profile_photo, u.full_name AS registered_full_name
        FROM submissions s
        LEFT JOIN users u ON s.user_id = u.id
        WHERE s.id = ?
    """, (submission_id,))
    sub_row = cursor.fetchone()
    if not sub_row:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    # Fail-closed authorization check for both modern (user_id) and legacy (roll_number) submissions
    if not user_can_access_submission(sub_row):
        conn.close()
        _record_unauthorized_submission_access(submission_id, "Unauthorized face verification attempt")
        return jsonify({"success": False, "error": "Access denied."}), 403

    # Extract webcam snapshot
    live_file = request.files.get("snapshot")
    live_b64 = (request.form.get("snapshot_base64") or (request.get_json(silent=True) or {}).get("snapshot_base64") or "").strip()

    upload_dir = os.path.join(os.path.dirname(__file__), "static", "verified_faces")
    os.makedirs(upload_dir, exist_ok=True)
    snapshot_filename = f"verify_sub{submission_id}_{int(datetime.now().timestamp())}.jpg"
    snapshot_path = os.path.join(upload_dir, snapshot_filename)
    snapshot_rel_url = f"/static/verified_faces/{snapshot_filename}"

    snap_bytes = None
    if live_file and live_file.filename:
        snap_bytes = live_file.read()
        with open(snapshot_path, "wb") as f:
            f.write(snap_bytes)
    elif live_b64:
        if "," in live_b64:
            live_b64 = live_b64.split(",", 1)[1]
        try:
            snap_bytes = base64.b64decode(live_b64)
            with open(snapshot_path, "wb") as f:
                f.write(snap_bytes)
        except Exception as b64_err:
            conn.close()
            return jsonify({"success": False, "error": f"Invalid snapshot image: {b64_err}"}), 400
    else:
        conn.close()
        return jsonify({"success": False, "error": "No webcam snapshot provided."}), 400

    if snap_bytes:
        save_persistent_asset(f"verified_faces/{snapshot_filename}", "image/jpeg", snap_bytes)

    # Check for registered reference photo (strictly from the linked user, or unambiguous validated legacy owner)
    ref_photo_url = (row_get(sub_row, "profile_photo") or "").strip()
    sub_uid = row_get(sub_row, "user_id")
    sub_roll = (row_get(sub_row, "roll_number") or "").strip()
    is_legacy_sub = (sub_uid is None or str(sub_uid).strip() == "")
    if is_legacy_sub:
        if not sub_roll:
            conn.close()
            return jsonify({
                "success": False,
                "error": "Legacy submission cannot be verified without a valid roll number. Please contact an administrator."
            }), 409
        cursor.execute("SELECT id, profile_photo FROM users WHERE LOWER(roll_number) = LOWER(?) LIMIT 2", (sub_roll,))
        roll_matches = cursor.fetchall()
        if len(roll_matches) > 1:
            conn.close()
            return jsonify({
                "success": False,
                "error": "Ambiguous legacy submission: multiple accounts share this roll number. Please contact an administrator."
            }), 409
        if not ref_photo_url:
            live_user = _get_live_user_account_state(session.get("user_id"))
            live_role = (live_user.get("role") or "").strip().lower() if isinstance(live_user, dict) else ""
            if live_role == "student":
                cursor.execute("SELECT profile_photo FROM users WHERE id = ? AND profile_photo != ''", (session.get("user_id"),))
                u_p = cursor.fetchone()
                if u_p and row_get(u_p, "profile_photo"):
                    ref_photo_url = row_get(u_p, "profile_photo").strip()
            elif live_role == "admin" and len(roll_matches) == 1 and row_get(roll_matches[0], "profile_photo"):
                ref_photo_url = row_get(roll_matches[0], "profile_photo").strip()
    if not ref_photo_url and session.get("profile_photo"):
        live_user = _get_live_user_account_state(session.get("user_id"))
        live_role = (live_user.get("role") or "").strip().lower() if isinstance(live_user, dict) else ""
        if live_role == "student":
            ref_photo_url = session.get("profile_photo", "").strip()

    # Zero-Trust Security: Candidates CANNOT upload or swap photos during exam verification.
    # An official reference photo must already be registered with their account.
    if not ref_photo_url:
        conn.close()
        return jsonify({
            "success": False,
            "error": "No registered reference photo found on your account. Please log in to your profile and upload an official photo, or contact your tutor before taking this exam."
        }), 403

    # Resolve local reference image path
    clean_ref = ref_photo_url.lstrip("/").replace("/", os.sep)
    abs_ref_path = os.path.join(os.path.dirname(__file__), clean_ref)

    # If Render ephemeral disk cleared the file, automatically restore it from persistent_assets
    if not os.path.exists(abs_ref_path):
        asset_key = ref_photo_url.replace("/static/", "").lstrip("/")
        db_asset = get_persistent_asset(asset_key)
        if db_asset:
            try:
                os.makedirs(os.path.dirname(abs_ref_path), exist_ok=True)
                with open(abs_ref_path, "wb") as rf:
                    rf.write(db_asset[1])
            except Exception as w_err:
                print(f"Failed to restore reference photo from persistent assets: {w_err}")

    if not os.path.exists(abs_ref_path):
        conn.close()
        return jsonify({
            "success": False,
            "error": "Reference photo file not found on server. Please click 'Upload/Change Photo' to register your photo."
        }), 400

    gemini_key = get_setting("gemini_api_key", "").strip() or os.environ.get("GEMINI_API_KEY", "").strip()
    student_name = sub_row["registered_full_name"] or sub_row["student_name"] or ""

    verif_res = verify_faces_with_gemini(
        gemini_key=gemini_key,
        reference_image_path=abs_ref_path,
        live_snapshot_path=snapshot_path,
        student_name=student_name
    )

    if not verif_res.get("success"):
        conn.close()
        return jsonify({"success": False, "error": verif_res.get("error", "AI verification failed.")})

    is_match = bool(verif_res.get("is_match", False))
    confidence = float(verif_res.get("confidence", 0.0))
    reason = verif_res.get("reason", "")

    # Require strict biometric match with at least 80% AI confidence to authorize exam entry
    if is_match and confidence >= 80.0:
        cursor.execute("""
            UPDATE submissions
            SET verified_face_url = ?, is_face_verified = 1, face_match_confidence = ?
            WHERE id = ?
        """, (snapshot_rel_url, confidence, submission_id))
        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "is_match": True,
            "confidence": confidence,
            "verified_face_url": snapshot_rel_url,
            "reference_photo_url": ref_photo_url,
            "reason": reason
        })
    else:
        # Log impersonation attempt and increment strikes
        cursor.execute("""
            INSERT INTO violations (submission_id, violation_type, details)
            VALUES (?, 'impersonation_mismatch', ?)
        """, (submission_id, f"Live face does not match registered profile: {reason} (Confidence: {confidence}%)"))

        cursor.execute("UPDATE submissions SET warnings_count = warnings_count + 1 WHERE id = ?", (submission_id,))
        cursor.execute("""
            SELECT s.warnings_count, e.max_warnings
            FROM submissions s
            JOIN exams e ON s.exam_id = e.id
            WHERE s.id = ?
        """, (submission_id,))
        warn_info = cursor.fetchone()
        cur_warn = warn_info["warnings_count"] if warn_info else 1
        max_warn = warn_info["max_warnings"] if warn_info else 10
        is_terminated = False
        if cur_warn >= max_warn:
            is_terminated = True
            term_reason = f"Exceeded maximum allowed anti-cheating warnings ({cur_warn}/{max_warn} strikes). Violation: Biometric Impersonation Mismatch."
            cursor.execute("""
                UPDATE submissions
                SET status = 'terminated', termination_reason = ?, submitted_at = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (term_reason, submission_id))

        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "is_match": False,
            "confidence": confidence,
            "warnings_count": cur_warn,
            "max_warnings": max_warn,
            "is_terminated": is_terminated,
            "verified_face_url": snapshot_rel_url,
            "reference_photo_url": ref_photo_url,
            "reason": reason or "Facial landmarks and structure do not match the registered candidate."
        })

# --- SECONDARY DEVICE (PHONE) QR PAIRING & DUAL-CAMERA PROCTORING ---
_mobile_camera_sessions = {}
_mobile_cam_lock = threading.Lock()

@app.route("/api/submission/<int:submission_id>/mobile-pair-token", methods=["GET", "POST"])
@login_required
def api_get_mobile_pair_token(submission_id):
    """
    Generates a secure, cryptographically random pairing token for the student's mobile smartphone.
    Allows dual-camera proctoring (webcam front face + smartphone desk/hands angle).
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, user_id, roll_number, status FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()
    conn.close()
    if not sub:
        return jsonify({"success": False, "error": "Submission not found"}), 404
    if not user_can_access_submission(sub):
        _record_unauthorized_submission_access(submission_id, "Unauthorized mobile pairing token request")
        return jsonify({"success": False, "error": "Access denied"}), 403

    token = secrets.token_urlsafe(16)
    with _mobile_cam_lock:
        _mobile_camera_sessions[submission_id] = {
            "token": token,
            "paired": False,
            "last_frame_ts": 0,
            "last_frame_url": "",
            "desk_objects_detected": [],
            "created_at": time.time()
        }

    # Generate companion mobile URL
    mobile_url = url_for("mobile_camera_companion_view", submission_id=submission_id, token=token, _external=True)
    return jsonify({
        "success": True,
        "token": token,
        "pair_url": mobile_url,
        "submission_id": submission_id
    })

@app.route("/exam/mobile-camera/<int:submission_id>/<token>")
def mobile_camera_companion_view(submission_id, token):
    """
    Mobile Smartphone Companion View.
    Opens on the student's phone after scanning the QR code on the desktop exam screen.
    Streams back snapshots of hands, keyboard, and desk perimeter.
    """
    with _mobile_cam_lock:
        sess = _mobile_camera_sessions.get(submission_id)
        if not sess or sess.get("token") != token:
            return render_template_string("""
                <!DOCTYPE html>
                <html><head><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Pairing Expired</title>
                <script src="https://cdn.tailwindcss.com"></script></head>
                <body class="bg-slate-900 text-white min-h-screen flex items-center justify-center p-6 text-center">
                    <div class="max-w-sm bg-slate-800 p-6 rounded-2xl border border-slate-700">
                        <h2 class="text-xl font-bold text-rose-400 mb-2">QR Session Expired</h2>
                        <p class="text-xs text-slate-300">Please refresh the QR code on your desktop exam screen to re-pair your secondary camera.</p>
                    </div>
                </body></html>
            """), 403

    return render_template("mobile_camera_proctor.html", submission_id=submission_id, token=token)

@app.route("/api/submission/<int:submission_id>/mobile-heartbeat", methods=["POST"])
def api_mobile_heartbeat(submission_id):
    """
    Endpoint for mobile camera companion to send video frame snapshots (desk and hands angle).
    """
    token = request.headers.get("X-Pair-Token") or request.form.get("token") or (request.get_json(silent=True) or {}).get("token")
    with _mobile_cam_lock:
        sess = _mobile_camera_sessions.get(submission_id)
        if not sess or sess.get("token") != token:
            return jsonify({"success": False, "error": "Invalid or expired pairing token"}), 403

    data = request.get_json(silent=True) or {}
    frame_b64 = data.get("frame_base64") or request.form.get("frame_base64") or ""
    detected_items = data.get("detected_items") or []

    saved_url = ""
    if frame_b64 and "base64," in frame_b64:
        try:
            b64_part = frame_b64.split("base64,")[1]
            frame_bytes = base64.b64decode(b64_part)
            fname = f"mobile_sub{submission_id}_{int(time.time())}.jpg"
            fdir = os.path.join(os.path.dirname(__file__), "static", "mobile_frames")
            os.makedirs(fdir, exist_ok=True)
            fpath = os.path.join(fdir, fname)
            with open(fpath, "wb") as f:
                f.write(frame_bytes)
            save_persistent_asset(f"mobile_frames/{fname}", "image/jpeg", frame_bytes)
            saved_url = f"/static/mobile_frames/{fname}"
        except Exception as e:
            print(f"Mobile frame save error: {e}")

    with _mobile_cam_lock:
        sess["paired"] = True
        sess["last_frame_ts"] = time.time()
        if saved_url:
            sess["last_frame_url"] = saved_url
        if detected_items:
            sess["desk_objects_detected"] = detected_items

    return jsonify({"success": True, "status": "active", "timestamp": time.time()})

@app.route("/api/submission/<int:submission_id>/mobile-status", methods=["GET"])
@login_required
def api_mobile_status(submission_id):
    """
    Polled by the desktop exam window to verify smartphone pairing and secondary camera feed health.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, user_id, roll_number FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()
    conn.close()
    if not sub:
        return jsonify({"success": False, "error": "Submission not found."}), 404
    if not user_can_access_submission(sub):
        _record_unauthorized_submission_access(submission_id, "Unauthorized mobile camera status access")
        return jsonify({"success": False, "error": "Access denied."}), 403

    now = time.time()
    with _mobile_cam_lock:
        sess = _mobile_camera_sessions.get(submission_id)
        if not sess:
            return jsonify({"paired": False, "active": False})

        is_active = sess.get("paired", False) and (now - sess.get("last_frame_ts", 0) < 15.0)
        return jsonify({
            "paired": sess.get("paired", False),
            "active": is_active,
            "last_frame_url": sess.get("last_frame_url", ""),
            "last_frame_ts": sess.get("last_frame_ts", 0),
            "desk_objects_detected": sess.get("desk_objects_detected", [])
        })

@app.route("/api/tutor/submission/<int:submission_id>/update-score", methods=["POST"])
@admin_required
def tutor_update_submission_score(submission_id):
    """Allows tutors to award points or adjust final score for subjective/handwritten answers."""
    data = request.get_json() or {}
    try:
        new_score = float(data.get("score", 0.0))
    except (ValueError, TypeError):
        return jsonify({"success": False, "error": "Invalid score value"}), 400

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM submissions WHERE id = ?", (submission_id,))
    submission = cursor.fetchone()
    if not submission:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found"}), 404

    total_points = float(submission["total_points"]) if submission["total_points"] else 1.0
    new_score = round(new_score, 1)
    percentage = (new_score / total_points * 100) if total_points > 0 else 0.0
    integrity_hash = generate_submission_integrity_hash(
        submission_id, submission["roll_number"], new_score, total_points,
        row_get(submission, "warnings_count", 0) or 0, row_get(submission, "status", "") or "",
        row_get(submission, "answers_json")
    )

    cursor.execute("""
        UPDATE submissions
        SET score = ?, percentage = ?, integrity_hash = ?
        WHERE id = ?
    """, (new_score, round(percentage, 1), integrity_hash, submission_id))

    conn.commit()
    conn.close()
    return jsonify({"success": True, "score": round(new_score, 1), "percentage": round(percentage, 1)})


def extract_option_parts(option_str):
    """
    Given an option string like 'B. Carbon dioxide loses oxygen' or '(B) Some text' or 'B' or 'Some text',
    returns (letter_key, clean_text).
    letter_key is lowercase single letter 'a'-'e' or None.
    clean_text is normalized lowercase text.
    """
    if not option_str:
        return None, ""
    s = str(option_str).strip()
    s = s.replace("’", "'").replace("“", '"').replace("”", '"')

    # Check for prefix: e.g. '(B)', 'B.', 'B)', '[B]', 'Option B:', 'Option B.'
    m = re.match(r'^(?:option\s+)?[\(\[]?([A-Ea-e0-9])[\)\]\.\:\-\s]+(.*)$', s, re.IGNORECASE)
    if m:
        letter = m.group(1).lower()
        rest = m.group(2).strip().lower().rstrip('. ')
        return letter, rest

    # Standalone letter e.g. 'A', 'b', '(C)'
    m2 = re.match(r'^[\(\[]?([A-Ea-e])[\)\]]?$', s, re.IGNORECASE)
    if m2:
        return m2.group(1).lower(), ""

    return None, s.lower().rstrip('. ')


def is_mcq_answer_correct(student_ans, correct_ans, options=None):
    """
    Robust comparison for MCQ answers handling option letters (A, B, C, D),
    full option strings ('B. Carbon dioxide...'), clean option text, and trailing punctuation.
    CRITICAL: Never marks an answer correct solely because option letters match
    if their associated text conflicts!
    """
    if student_ans is None or correct_ans is None:
        return False

    s_raw = str(student_ans).strip()
    c_raw = str(correct_ans).strip()
    if not s_raw or not c_raw:
        return False

    # 1. Exact string match (case-insensitive, ignoring trailing punctuation)
    if s_raw.lower().rstrip('. ') == c_raw.lower().rstrip('. '):
        return True

    s_letter, s_text = extract_option_parts(s_raw)
    c_letter, c_text = extract_option_parts(c_raw)

    letter_to_text = {}
    text_to_letter = {}
    if options and isinstance(options, list):
        for idx, opt in enumerate(options):
            l_code = chr(ord('a') + idx) # 0 -> 'a', 1 -> 'b', ...
            opt_letter, opt_text = extract_option_parts(opt)
            assigned_letter = opt_letter or l_code
            clean_t = opt_text if opt_text else str(opt).strip().lower().rstrip('. ')
            letter_to_text[assigned_letter] = clean_t
            text_to_letter[clean_t] = assigned_letter

    # Resolve expected correct text and correct letter
    expected_text = c_text
    expected_letter = c_letter
    if not expected_text and expected_letter and expected_letter in letter_to_text:
        expected_text = letter_to_text[expected_letter]
    if not expected_letter and expected_text and expected_text in text_to_letter:
        expected_letter = text_to_letter[expected_text]

    # Resolve student submitted text and student letter
    submitted_text = s_text
    submitted_letter = s_letter
    if not submitted_text and submitted_letter and submitted_letter in letter_to_text:
        submitted_text = letter_to_text[submitted_letter]
    if not submitted_letter and submitted_text and submitted_text in text_to_letter:
        submitted_letter = text_to_letter[submitted_text]

    # CRITICAL CHECK FOR CONFLICTING LETTER/TEXT:
    # 1. If student submitted both letter and text:
    #    Both letter (if expected letter is known) and text (if expected text is known) must match.
    #    If student paired an incorrect letter with correct text (e.g. "A. Option B's text"),
    #    or correct letter with incorrect text (e.g. "B. London"), it conflicts and is FALSE.
    if s_letter and s_text:
        letter_match = (s_letter.lower() == expected_letter.lower()) if expected_letter else True
        text_match = (s_text.lower().rstrip('. ') == expected_text.lower().rstrip('. ')) if expected_text else True
        return letter_match and text_match

    # 2. If student submitted only text (no letter):
    if s_text and not s_letter:
        if expected_text:
            return s_text.lower().rstrip('. ') == expected_text.lower().rstrip('. ')
        if expected_letter and s_text in text_to_letter:
            return text_to_letter[s_text].lower() == expected_letter.lower()

    # 3. If student submitted only letter (no text):
    if s_letter and not s_text:
        if expected_letter:
            return s_letter.lower() == expected_letter.lower()
        if expected_text and s_letter in letter_to_text:
            return letter_to_text[s_letter].lower().rstrip('. ') == expected_text.lower().rstrip('. ')

    # Fallback: if only letters are available
    if s_letter and expected_letter:
        return s_letter.lower() == expected_letter.lower()

    return False


def extract_student_response_text(ans_raw):
    """
    Safely extracts the student's text or selected choice from ans_raw.
    Returns (cleaned_text, is_attempted).
    """
    if ans_raw is None:
        return "", False

    if isinstance(ans_raw, str):
        s = ans_raw.strip()
        if not s or s.lower() in ("not attempted", "null", "undefined"):
            return "", False
        return s, True

    if isinstance(ans_raw, dict):
        # 1. Direct answer/option keys
        for key in ("selected_option", "option", "choice", "selected", "answer"):
            val = ans_raw.get(key)
            if val is not None and str(val).strip() and str(val).strip().lower() not in ("not attempted", "null", "undefined"):
                return str(val).strip(), True

        # 2. Text key
        text_val = ans_raw.get("text")
        notes_val = (ans_raw.get("notes") or "").strip()
        if text_val is not None and str(text_val).strip() and str(text_val).strip().lower() not in ("not attempted", "null", "undefined"):
            combined = str(text_val).strip()
            if notes_val:
                combined += f" | Notes: {notes_val}"
            return combined, True

        # 3. Matching or Hotspot dictionaries
        matching_dict = ans_raw.get("matching")
        if isinstance(matching_dict, dict) and matching_dict:
            pairs = [f"{k} -> {v}" for k, v in matching_dict.items() if v]
            if pairs:
                return ", ".join(pairs), True

        hotspots_dict = ans_raw.get("hotspots")
        if isinstance(hotspots_dict, dict) and hotspots_dict:
            pairs = [f"{k}: {v}" for k, v in hotspots_dict.items() if v]
            if pairs:
                return ", ".join(pairs), True

        # 4. Key-value pairs excluding media keys
        excluded = {"image_url", "image_urls", "notes", "text"}
        custom_parts = [f"{k}: {v}" for k, v in ans_raw.items() if k not in excluded and v]
        if custom_parts:
            combined = ", ".join(custom_parts)
            if notes_val:
                combined += f" | Notes: {notes_val}"
            return combined, True

        # 5. Check if images are attached even if text is empty
        img_url = ans_raw.get("image_url") or ""
        img_urls = ans_raw.get("image_urls") or []
        if img_url or img_urls:
            count = len(img_urls) if img_urls else 1
            suffix = f" ({count} Pages Attached)" if count > 1 else " (1 Page Attached)"
            return f"Handwritten Solution{suffix}", True

        return "", False

    return str(ans_raw).strip(), bool(str(ans_raw).strip())


def compute_submission_score_with_or(questions, answers, manual_eval=None):
    """
    Computes total points and earned score for an exam, handling OR / alternative choices (e.g., 17.a and 17.b).
    - If Question 17 has an OR option (indicated by [OR Alternative] in question_text or is_or_choice),
      the question's maximum points are counted ONLY ONCE in total_points.
    - If the student attempts both 17.a and 17.b, they only get the maximum mark earned between the two,
      ensuring they NEVER get double marks.
    """
    if manual_eval is None:
        manual_eval = {}

    # Step 1: Assign display labels and group ID to each question
    grouped_questions = []
    main_num = 0
    group_id = 0

    for idx, q in enumerate(questions):
        q_dict = dict(q)
        q_text = (q_dict.get("question_text") or "").strip()
        is_or = q_text.startswith("[OR Alternative]")

        if not is_or:
            main_num += 1
            group_id = main_num
            # Check if immediately followed by an OR question
            next_is_or = (idx + 1 < len(questions)) and (
                (dict(questions[idx + 1]).get("question_text") or "").strip().startswith("[OR Alternative]")
            )
            sub_label = f"{main_num}.a" if next_is_or else f"{main_num}"
            q_dict["display_label"] = sub_label
            q_dict["main_number"] = main_num
            q_dict["is_or"] = False
            q_dict["group_id"] = group_id
        else:
            # Subsequent OR option for current main_num
            # Count previous items in same group
            prev_group_count = sum(1 for item in grouped_questions if item["group_id"] == group_id)
            sub_letter = chr(ord('a') + prev_group_count)
            q_dict["display_label"] = f"{main_num}.{sub_letter}"
            q_dict["main_number"] = main_num
            q_dict["is_or"] = True
            q_dict["group_id"] = group_id

        grouped_questions.append(q_dict)

    # Step 2: Compute score by grouping
    # For each group:
    # max points = points of the first question (or max points in group)
    # earned score = max(earned score among all options in group)
    from collections import defaultdict
    groups = defaultdict(list)
    for q_item in grouped_questions:
        groups[q_item["group_id"]].append(q_item)

    total_points = 0.0
    total_score = 0.0

    for gid, q_list in groups.items():
        # Points for this question group is only added ONCE
        group_max_pts = max(float(q.get("points") or 1.0) for q in q_list)
        total_points += group_max_pts

        group_earned_scores = []
        for q in q_list:
            qid_str = str(q.get("id"))
            q_pts = float(q.get("points") or 1.0)
            earned = 0.0
            q_type = (q.get("question_type") or "mcq").strip().lower()
            corr_raw = (q.get("correct_answer") or "").strip()
            options_list = json.loads(q["options_json"]) if q.get("options_json") else []

            # Retrieve student answer, checking string or int key
            ans_raw = answers.get(qid_str) if qid_str in answers else answers.get(q.get("id"), "")
            student_ans, is_att = extract_student_response_text(ans_raw)

            if q_type in ("mcq", "tf", "true_false"):
                # Under CBSE rules:
                # An MCQ is an objective question.
                # If objectively correct, it receives full points (q_pts).
                # If objectively incorrect or unattempted, it MUST receive 0.0 marks.
                # Manual evaluation cannot award partial or full marks to an objectively incorrect or unattempted MCQ.
                is_corr = is_att and is_mcq_answer_correct(student_ans, corr_raw, options_list)
                earned = q_pts if is_corr else 0.0
            elif qid_str in manual_eval:
                earned = float(manual_eval[qid_str].get("awarded_marks", 0.0))
            else:
                if q_type in ("matching", "map_hotspot") or (corr_raw.startswith("{") and corr_raw.endswith("}")):
                    # Partial grading for Map Hotspots and Match the Following
                    try:
                        corr_dict = json.loads(corr_raw) if corr_raw.startswith("{") else {}
                        student_dict = {}
                        if isinstance(ans_raw, dict):
                            if "matching" in ans_raw or "hotspots" in ans_raw:
                                student_dict = ans_raw.get("matching") or ans_raw.get("hotspots") or {}
                            elif "text" in ans_raw:
                                try:
                                    student_dict = json.loads(ans_raw["text"])
                                except Exception:
                                    student_dict = {}
                            else:
                                student_dict = ans_raw
                        elif isinstance(ans_raw, str) and ans_raw.strip().startswith("{"):
                            try:
                                student_dict = json.loads(ans_raw.strip())
                            except Exception:
                                student_dict = {}

                        if isinstance(corr_dict, dict) and len(corr_dict) > 0 and isinstance(student_dict, dict):
                            correct_count = 0
                            total_items = len(corr_dict)
                            for k, expected_v in corr_dict.items():
                                actual_v = student_dict.get(str(k)) or student_dict.get(k)
                                if actual_v is not None and str(actual_v).strip().lower() == str(expected_v).strip().lower():
                                    correct_count += 1
                            earned = round((correct_count / total_items) * q_pts, 2)
                        elif corr_raw and is_att and student_ans.lower() == corr_raw.lower():
                            earned = q_pts
                    except Exception:
                        if corr_raw and is_att and student_ans.lower() == corr_raw.lower():
                            earned = q_pts
                elif q_type in ("mcq", "tf", "true_false"):
                    # CBSE rule: correct = full marks, incorrect = 0, unattempted = 0
                    if is_att and is_mcq_answer_correct(student_ans, corr_raw, options_list):
                        earned = q_pts
                    else:
                        earned = 0.0
                else:
                    if is_att and corr_raw and student_ans.lower() == corr_raw.lower():
                        earned = q_pts
                    else:
                        earned = 0.0

            group_earned_scores.append(earned)

        # Student only gets the single best score from the choices
        total_score += max(group_earned_scores) if group_earned_scores else 0.0

    percentage = (total_score / total_points * 100) if total_points > 0 else 0.0
    return round(total_score, 1), round(total_points, 1), round(percentage, 1)


def attach_question_display_labels(question_dicts):
    """
    Given a list of question dicts, assigns 'display_label' (e.g. '17.a', '17.b') and cleans [OR Alternative] prefix.
    """
    main_num = 0
    total = len(question_dicts)
    for idx, q_dict in enumerate(question_dicts):
        q_text = (q_dict.get("question_text") or "").strip()
        is_or = q_text.startswith("[OR Alternative]")

        if not is_or:
            main_num += 1
            next_is_or = (idx + 1 < total) and (
                (question_dicts[idx + 1].get("question_text") or "").strip().startswith("[OR Alternative]")
            )
            q_dict["display_label"] = f"{main_num}.a" if next_is_or else f"{main_num}"
            q_dict["main_num"] = main_num
            q_dict["is_or_choice"] = False
        else:
            prev_group_count = sum(1 for item in question_dicts[:idx] if item.get("main_num") == main_num)
            sub_letter = chr(ord('a') + prev_group_count)
            q_dict["display_label"] = f"{main_num}.{sub_letter}"
            q_dict["main_num"] = main_num
            q_dict["is_or_choice"] = True
            # Clean up prefix for display in results
            clean_text = q_text.replace("[OR Alternative]", "").strip()
            q_dict["clean_question_text"] = clean_text
        if "clean_question_text" not in q_dict:
            q_dict["clean_question_text"] = q_dict.get("question_text") or ""
    return question_dicts


def prepare_questions_review(raw_questions, student_answers, manual_eval):
    """
    Unified helper to prepare question review dicts for both tutor submission details
    and student result views. Ensures 100% agreement on:
    - Attempted vs Not Attempted
    - Student response text / choice
    - Correctness (is_correct)
    - Awarded marks under CBSE objective MCQ rules (full marks or 0.0)
    - Rendered options with exact is_correct and is_selected flags
    """
    if student_answers is None:
        student_answers = {}
    if manual_eval is None:
        manual_eval = {}

    questions_review = []
    for q in raw_questions:
        q_dict = dict(q)
        opts_raw = q_dict.get("options_json")
        options_list = json.loads(opts_raw) if opts_raw else []
        q_dict["options"] = options_list
        q_id_str = str(q_dict.get("id"))

        # Check string or int key in student_answers
        ans_raw = student_answers.get(q_id_str)
        if ans_raw is None:
            ans_raw = student_answers.get(q_dict.get("id"))

        student_text, is_attempted = extract_student_response_text(ans_raw)

        student_img = ""
        student_imgs = []
        if isinstance(ans_raw, dict):
            student_img = (ans_raw.get("image_url") or "").strip()
            raw_list = ans_raw.get("image_urls") or []
            if isinstance(raw_list, list):
                student_imgs = [u.strip() for u in raw_list if isinstance(u, str) and u.strip()]
            if student_img and student_img not in student_imgs:
                student_imgs.insert(0, student_img)
            elif not student_img and student_imgs:
                student_img = student_imgs[0]

        page_suffix = f" ({len(student_imgs)} Pages Attached)" if len(student_imgs) > 1 else (" (1 Page Attached)" if student_imgs else "")
        q_dict["student_answer"] = student_text if is_attempted else "Not Attempted"
        q_dict["is_attempted"] = is_attempted
        q_dict["student_image_url"] = student_img
        q_dict["student_image_urls"] = student_imgs

        correct_ans = (q_dict.get("correct_answer") or "").strip()
        q_type = (q_dict.get("question_type") or "mcq").strip().lower()
        earned_score = 0.0
        try:
            q_pts = float(q_dict.get("points") or 1.0)
        except (ValueError, TypeError):
            q_pts = 1.0

        if q_type in ("matching", "map_hotspot") or (correct_ans.startswith("{") and correct_ans.endswith("}")):
            try:
                corr_dict = json.loads(correct_ans) if correct_ans.startswith("{") else {}
                student_dict = {}
                if isinstance(ans_raw, dict):
                    if "matching" in ans_raw or "hotspots" in ans_raw:
                        student_dict = ans_raw.get("matching") or ans_raw.get("hotspots") or {}
                    elif "text" in ans_raw:
                        try:
                            student_dict = json.loads(ans_raw["text"])
                        except Exception:
                            student_dict = {}
                    else:
                        student_dict = ans_raw
                elif isinstance(ans_raw, str) and ans_raw.strip().startswith("{"):
                    try:
                        student_dict = json.loads(ans_raw.strip())
                    except Exception:
                        student_dict = {}

                if isinstance(corr_dict, dict) and len(corr_dict) > 0 and isinstance(student_dict, dict):
                    c_count = 0
                    for k, expected_v in corr_dict.items():
                        actual_v = student_dict.get(str(k)) or student_dict.get(k)
                        if actual_v is not None and str(actual_v).strip().lower() == str(expected_v).strip().lower():
                            c_count += 1
                    earned_score = round((c_count / len(corr_dict)) * q_pts, 2)
                    q_dict["is_correct"] = (c_count == len(corr_dict))
                elif correct_ans and is_attempted and student_text.lower() == correct_ans.lower():
                    earned_score = q_pts
                    q_dict["is_correct"] = True
                else:
                    q_dict["is_correct"] = False
            except Exception:
                q_dict["is_correct"] = (student_text.lower() == correct_ans.lower()) if (correct_ans and is_attempted) else False
                if q_dict["is_correct"]:
                    earned_score = q_pts
        elif q_type in ("mcq", "tf", "true_false"):
            if not is_attempted:
                q_dict["is_correct"] = False
                earned_score = 0.0
            else:
                q_dict["is_correct"] = is_mcq_answer_correct(student_text, correct_ans, options_list)
                earned_score = q_pts if q_dict["is_correct"] else 0.0
        else:
            if not is_attempted:
                q_dict["is_correct"] = False
                earned_score = 0.0
            elif correct_ans and student_text.lower() == correct_ans.lower():
                q_dict["is_correct"] = True
                earned_score = q_pts
            else:
                q_dict["is_correct"] = False
                earned_score = 0.0

        # Attach manual / AI evaluation data if present
        eval_item = manual_eval.get(q_id_str)
        if q_type in ("mcq", "tf", "true_false"):
            # Enforce CBSE MCQ rule: strictly full marks if correct, strictly 0.0 if incorrect or unattempted.
            # Manual evaluation must not award partial or full marks to an objectively incorrect MCQ.
            awarded = q_pts if q_dict.get("is_correct") else 0.0
            q_dict["awarded_marks"] = awarded
        elif eval_item:
            try:
                awarded = float(eval_item.get("awarded_marks", 0.0) or 0.0)
            except (ValueError, TypeError):
                awarded = 0.0
            q_dict["awarded_marks"] = awarded
            q_dict["eval_feedback"] = eval_item.get("feedback", "")
            q_dict["eval_what_did"] = eval_item.get("what_student_did", "")
            q_dict["eval_where_wrong"] = eval_item.get("where_student_went_wrong", "")
            q_dict["eval_how_written"] = eval_item.get("how_it_should_be_written", "")
            q_dict["eval_steps"] = eval_item.get("step_breakdown", [])
            q_dict["eval_remark"] = eval_item.get("examiner_remark", "")
            q_dict["eval_by"] = eval_item.get("evaluated_by", "ai")
            q_dict["eval_model"] = eval_item.get("model_used", "")
            q_dict["eval_at"] = eval_item.get("evaluated_at", "")
            q_dict["is_evaluated"] = True
        else:
            # Fallback to objective calculation
            q_dict["awarded_marks"] = earned_score
            q_dict["eval_feedback"] = ""
            q_dict["eval_what_did"] = ""
            q_dict["eval_where_wrong"] = ""
            q_dict["eval_how_written"] = ""
            q_dict["eval_steps"] = []
            q_dict["eval_remark"] = ""
            q_dict["eval_by"] = "auto"
            q_dict["eval_model"] = ""
            q_dict["eval_at"] = ""
            q_dict["is_evaluated"] = False

        # Rendered options for MCQ display in templates
        rendered_opts = []
        if options_list and isinstance(options_list, list):
            for opt in options_list:
                opt_str = str(opt).strip()
                opt_corr = is_mcq_answer_correct(opt_str, correct_ans, options_list) or (correct_ans and opt_str.lower() == str(correct_ans).strip().lower())
                opt_sel = is_attempted and (is_mcq_answer_correct(opt_str, student_text, options_list) or opt_str.lower() == str(student_text).strip().lower())
                rendered_opts.append({
                    "text": opt,
                    "is_correct": opt_corr,
                    "is_selected": opt_sel
                })
        q_dict["rendered_options"] = rendered_opts

        # Distractor analysis
        distractor_raw = row_get(q, "distractor_analysis_json")
        if distractor_raw:
            try:
                q_dict["distractor_analysis"] = json.loads(distractor_raw) if isinstance(distractor_raw, str) else distractor_raw
            except Exception:
                q_dict["distractor_analysis"] = {}
        else:
            q_dict["distractor_analysis"] = {}

        questions_review.append(q_dict)

    return attach_question_display_labels(questions_review)

@app.route("/api/tutor/submission/<int:submission_id>/evaluate-question", methods=["POST"])
@admin_required
def api_tutor_evaluate_question(submission_id):
    """Uses Google Gemini / Groq AI to check an uploaded photo or handwritten/written answer and assign marks."""
    data = request.get_json() or {}
    question_id = str(data.get("question_id", ""))
    if not question_id:
        return jsonify({"success": False, "error": "Question ID is required."}), 400

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM submissions WHERE id = ?", (submission_id,))
    submission = cursor.fetchone()
    if not submission:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    cursor.execute("SELECT * FROM questions WHERE id = ? AND exam_id = ?", (int(question_id), submission["exam_id"]))
    question = cursor.fetchone()
    if not question:
        conn.close()
        return jsonify({"success": False, "error": "Question not found."}), 404

    # Extract student's response (text + single or multi-page images)
    student_answers = json.loads(submission["answers_json"]) if submission["answers_json"] else {}
    if not student_answers and row_get(submission, "progress_answers_json"):
        try:
            student_answers = json.loads(submission["progress_answers_json"])
        except Exception:
            student_answers = {}
    ans_raw = student_answers.get(question_id)
    if ans_raw is None:
        ans_raw = student_answers.get(int(question_id))

    student_text, is_att = extract_student_response_text(ans_raw)
    student_img_url = ""
    student_img_urls = []
    if isinstance(ans_raw, dict):
        student_img_url = (ans_raw.get("image_url") or "").strip()
        raw_list = ans_raw.get("image_urls") or []
        if isinstance(raw_list, list):
            student_img_urls = [u.strip() for u in raw_list if isinstance(u, str) and u.strip()]
        if student_img_url and student_img_url not in student_img_urls:
            student_img_urls.insert(0, student_img_url)
        elif not student_img_url and student_img_urls:
            student_img_url = student_img_urls[0]

    if not is_att and not student_img_urls:
        conn.close()
        return jsonify({"success": False, "error": "Student did not submit text or photo for this question."}), 400

    q_type = (question.get("question_type") or "mcq").strip().lower()
    options_list = json.loads(question["options_json"]) if question.get("options_json") else []

    # If objective MCQ or True/False, evaluate deterministically under CBSE rules (full or 0.0) without calling LLM
    if q_type in ("mcq", "tf", "true_false"):
        is_corr = is_att and is_mcq_answer_correct(student_text, question["correct_answer"], options_list)
        q_max = float(question["points"])
        awarded = q_max if is_corr else 0.0
        feedback = "Correct choice selected." if is_corr else f"Incorrect. Correct answer is: {question['correct_answer']}"
        existing_eval = json.loads(submission["manual_evaluation_json"]) if submission["manual_evaluation_json"] else {}
        existing_eval[question_id] = {
            "awarded_marks": awarded,
            "max_points": q_max,
            "feedback": feedback,
            "what_student_did": f"Selected: {student_text}" if is_att else "Not Attempted",
            "where_student_went_wrong": "" if is_corr else f"Expected: {question['correct_answer']}",
            "how_it_should_be_written": f"Correct Option: {question['correct_answer']}",
            "step_breakdown": [],
            "examiner_remark": "CBSE Objective MCQ Evaluation",
            "model_used": "Objective Evaluator",
            "evaluated_by": "auto",
            "evaluated_at": datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
        }
        cursor.execute("SELECT * FROM questions WHERE exam_id = ? ORDER BY id ASC", (submission["exam_id"],))
        all_questions = cursor.fetchall()
        new_total_score, total_exam_points, percentage = compute_submission_score_with_or(
            all_questions, student_answers, existing_eval
        )
        integrity_hash = generate_submission_integrity_hash(
            submission_id, submission["roll_number"], new_total_score, total_exam_points,
            row_get(submission, "warnings_count") or 0, row_get(submission, "status") or "",
            row_get(submission, "answers_json")
        )
        cursor.execute("""
            UPDATE submissions
            SET manual_evaluation_json = ?, score = ?, total_points = ?, percentage = ?,
                integrity_hash = ?
            WHERE id = ?
        """, (json.dumps(existing_eval), new_total_score, total_exam_points, percentage,
              integrity_hash, submission_id))
        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "awarded_marks": awarded,
            "feedback": feedback,
            "what_student_did": f"Selected: {student_text}" if is_att else "Not Attempted",
            "where_student_went_wrong": "" if is_corr else f"Expected: {question['correct_answer']}",
            "how_it_should_be_written": f"Correct Option: {question['correct_answer']}",
            "step_breakdown": [],
            "examiner_remark": "CBSE Objective MCQ Evaluation",
            "model_used": "Objective Evaluator",
            "new_score": round(new_total_score, 1),
            "total_points": total_exam_points,
            "percentage": round(percentage, 1)
        })

    # Resolve image paths/URLs for all uploaded pages (handles Cloudinary and local storage)
    abs_img_paths = []
    for u in student_img_urls:
        if u.startswith("http://") or u.startswith("https://"):
            abs_img_paths.append(u)
        else:
            clean_rel = u.lstrip("/").replace("/", os.sep)
            local_cand = os.path.join(os.path.dirname(__file__), clean_rel)
            if os.path.exists(local_cand):
                abs_img_paths.append(local_cand)

    gemini_key = get_setting("gemini_api_key", "").strip() or os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = get_setting("groq_api_key", "").strip() or os.environ.get("GROQ_API_KEY", "").strip()

    eval_result = evaluate_answer_with_ai(
        gemini_key=gemini_key,
        groq_key=groq_key,
        question_text=question["question_text"],
        max_points=question["points"],
        correct_answer=question["correct_answer"] or "",
        student_text=student_text,
        image_path=abs_img_paths[0] if abs_img_paths else None,
        image_paths=abs_img_paths,
        explanation=question["explanation"] or ""
    )

    if not eval_result.get("success"):
        conn.close()
        return jsonify({"success": False, "error": eval_result.get("error", "AI evaluation failed.")})

    awarded = float(eval_result["awarded_marks"])
    feedback = eval_result.get("feedback", "")
    model_used = eval_result.get("model_used", "AI")
    what_student_did = eval_result.get("what_student_did", "")
    where_student_went_wrong = eval_result.get("where_student_went_wrong", "")
    how_it_should_be_written = eval_result.get("how_it_should_be_written", "")
    step_breakdown = eval_result.get("step_breakdown", [])
    examiner_remark = eval_result.get("examiner_remark", "")

    # Save to manual_evaluation_json in submissions
    existing_eval = json.loads(submission["manual_evaluation_json"]) if submission["manual_evaluation_json"] else {}
    existing_eval[question_id] = {
        "awarded_marks": awarded,
        "max_points": float(question["points"]),
        "feedback": feedback,
        "what_student_did": what_student_did,
        "where_student_went_wrong": where_student_went_wrong,
        "how_it_should_be_written": how_it_should_be_written,
        "step_breakdown": step_breakdown,
        "examiner_remark": examiner_remark,
        "model_used": model_used,
        "evaluated_by": "ai",
        "evaluated_at": datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
    }

    # Recalculate total score taking OR alternatives into account
    cursor.execute("SELECT * FROM questions WHERE exam_id = ? ORDER BY id ASC", (submission["exam_id"],))
    all_questions = cursor.fetchall()

    new_total_score, total_exam_points, percentage = compute_submission_score_with_or(
        all_questions, student_answers, existing_eval
    )

    integrity_hash = generate_submission_integrity_hash(
        submission_id, submission["roll_number"], new_total_score, total_exam_points,
        row_get(submission, "warnings_count", 0) or 0, row_get(submission, "status", "") or "",
        row_get(submission, "answers_json")
    )
    cursor.execute("""
        UPDATE submissions
        SET manual_evaluation_json = ?, score = ?, total_points = ?, percentage = ?,
            integrity_hash = ?
        WHERE id = ?
    """, (json.dumps(existing_eval), new_total_score, total_exam_points, percentage,
          integrity_hash, submission_id))

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "awarded_marks": awarded,
        "feedback": feedback,
        "what_student_did": what_student_did,
        "where_student_went_wrong": where_student_went_wrong,
        "how_it_should_be_written": how_it_should_be_written,
        "step_breakdown": step_breakdown,
        "examiner_remark": examiner_remark,
        "model_used": model_used,
        "new_score": round(new_total_score, 1),
        "total_points": total_exam_points,
        "percentage": round(percentage, 1)
    })

def evaluate_submission_internal(submission_id):
    """
    Evaluates ALL questions in a submission with AI (Gemini/Groq vision & text).
    Can be run automatically upon student submission or on-demand by tutor.
    Leaves is_published = 0 so student only sees provisional score until tutor approves.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM submissions WHERE id = ?", (submission_id,))
    submission = cursor.fetchone()
    if not submission:
        conn.close()
        return False, "Submission not found"

    cursor.execute("SELECT * FROM questions WHERE exam_id = ? ORDER BY id ASC", (submission["exam_id"],))
    all_questions = cursor.fetchall()
    total_questions = len(all_questions)
    cursor.execute("""
        UPDATE submissions
        SET evaluation_status = 'evaluating', evaluation_progress = 0,
            evaluation_total_questions = ?, evaluation_error = ''
        WHERE id = ?
    """, (total_questions, submission_id))
    conn.commit()

    student_answers = json.loads(submission["answers_json"]) if submission["answers_json"] else {}
    existing_eval = json.loads(submission["manual_evaluation_json"]) if submission["manual_evaluation_json"] else {}

    gemini_key = get_setting("gemini_api_key", "").strip() or os.environ.get("GEMINI_API_KEY", "").strip()
    groq_key = get_setting("groq_api_key", "").strip() or os.environ.get("GROQ_API_KEY", "").strip()

    results = []
    total_exam_points = 0.0
    has_evaluation_errors = False

    for question_index, q in enumerate(all_questions, start=1):
        cursor.execute("UPDATE submissions SET evaluation_progress = ? WHERE id = ?", (question_index, submission_id))
        conn.commit()
        qid_s = str(q["id"])
        q_pts = float(q["points"])
        total_exam_points += q_pts

        ans_raw = student_answers.get(qid_s)
        if ans_raw is None:
            ans_raw = student_answers.get(q["id"])
        student_text, is_att = extract_student_response_text(ans_raw)

        student_img_url = ""
        student_img_urls = []
        if isinstance(ans_raw, dict):
            student_img_url = (ans_raw.get("image_url") or "").strip()
            raw_list = ans_raw.get("image_urls") or []
            if isinstance(raw_list, list):
                student_img_urls = [u.strip() for u in raw_list if isinstance(u, str) and u.strip()]
            if student_img_url and student_img_url not in student_img_urls:
                student_img_urls.insert(0, student_img_url)
            elif not student_img_url and student_img_urls:
                student_img_url = student_img_urls[0]

        # Skip if nothing answered
        if not is_att and not student_img_urls:
            existing_eval[qid_s] = {
                "awarded_marks": 0.0,
                "max_points": q_pts,
                "feedback": "Not attempted.",
                "model_used": "System",
                "evaluated_by": "auto",
                "evaluated_at": datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
            }
            results.append({"question_id": qid_s, "question_text": q["question_text"][:60], "success": False, "awarded_marks": 0.0, "max_points": q_pts, "reason": "Not attempted"})
            continue

        q_type = (row_get(q, "question_type", "mcq") or "mcq").strip().lower()
        options_list = json.loads(q["options_json"]) if row_get(q, "options_json") else []

        # If objective MCQ or True/False, grade deterministically under CBSE rules without LLM (full or 0.0)
        if q_type in ("mcq", "tf", "true_false"):
            is_corr = is_att and is_mcq_answer_correct(student_text, q["correct_answer"], options_list)
            awarded = q_pts if is_corr else 0.0
            feedback = "Correct choice selected." if is_corr else f"Incorrect. Correct answer is: {q['correct_answer']}"
            existing_eval[qid_s] = {
                "awarded_marks": awarded,
                "max_points": q_pts,
                "feedback": feedback,
                "what_student_did": f"Selected: {student_text}",
                "where_student_went_wrong": "" if is_corr else f"Expected: {q['correct_answer']}",
                "how_it_should_be_written": f"Correct Option: {q['correct_answer']}",
                "step_breakdown": [],
                "examiner_remark": "CBSE Objective MCQ Evaluation",
                "model_used": "Objective Evaluator",
                "evaluated_by": "auto",
                "evaluated_at": datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
            }
            results.append({"question_id": qid_s, "question_text": q["question_text"][:60], "success": True, "awarded_marks": awarded, "max_points": q_pts})
            continue

        # Resolve image paths/URLs for all pages (handles Cloudinary and local storage)
        abs_img_paths = []
        for u in student_img_urls:
            if u.startswith("http://") or u.startswith("https://"):
                abs_img_paths.append(u)
            else:
                clean_rel = u.lstrip("/").replace("/", os.sep)
                local_cand = os.path.join(os.path.dirname(__file__), clean_rel)
                if os.path.exists(local_cand):
                    abs_img_paths.append(local_cand)

        eval_result = evaluate_answer_with_ai(
            gemini_key=gemini_key,
            groq_key=groq_key,
            question_text=q["question_text"],
            max_points=q["points"],
            correct_answer=q["correct_answer"] or "",
            student_text=student_text,
            image_path=abs_img_paths[0] if abs_img_paths else None,
            image_paths=abs_img_paths,
            explanation=q["explanation"] or ""
        )

        if eval_result.get("success"):
            try:
                awarded = round(float(eval_result["awarded_marks"]), 1)
            except (TypeError, ValueError):
                awarded = 0.0
            awarded = max(0.0, min(q_pts, awarded))
            feedback = eval_result.get("feedback", "")
            model_used = eval_result.get("model_used", "AI")
            existing_eval[qid_s] = {
                "awarded_marks": awarded,
                "max_points": q_pts,
                "feedback": feedback,
                "what_student_did": eval_result.get("what_student_did", ""),
                "where_student_went_wrong": eval_result.get("where_student_went_wrong", ""),
                "how_it_should_be_written": eval_result.get("how_it_should_be_written", ""),
                "step_breakdown": eval_result.get("step_breakdown", []),
                "examiner_remark": eval_result.get("examiner_remark", ""),
                "model_used": model_used,
                "evaluated_by": "ai",
                "evaluated_at": datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
            }
            results.append({"question_id": qid_s, "question_text": q["question_text"][:60], "success": True, "awarded_marks": awarded, "max_points": q_pts})
        else:
            # Never silently convert an AI failure into a guessed score.
            # The teacher must review this answer before publishing the result.
            has_evaluation_errors = True
            existing_eval[qid_s] = {
                "awarded_marks": 0.0,
                "max_points": q_pts,
                "feedback": "AI evaluation could not be completed. Teacher review is required.",
                "model_used": "Evaluation unavailable",
                "evaluated_by": "system",
                "evaluation_failed": True,
                "evaluation_error": str(eval_result.get("error", "AI evaluation failed."))[:500],
                "evaluated_at": datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
            }
            results.append({"question_id": qid_s, "question_text": q["question_text"][:60], "success": False, "awarded_marks": 0.0, "max_points": q_pts, "reason": eval_result.get("error", "AI failed")})

    # Recalculate total score taking OR alternatives into account
    new_total_score, total_exam_points, percentage = compute_submission_score_with_or(
        all_questions, student_answers, existing_eval
    )

    integrity_hash = generate_submission_integrity_hash(
        submission_id, submission["roll_number"], new_total_score, total_exam_points,
        row_get(submission, "warnings_count", 0) or 0, row_get(submission, "status", "") or "",
        row_get(submission, "answers_json")
    )
    final_eval_status = "needs_review" if has_evaluation_errors else "awaiting_teacher"
    failure_count = sum(1 for item in results if not item.get("success") and item.get("reason") != "Not attempted")
    status_message = f"{failure_count} answer(s) need manual review." if failure_count else ""
    cursor.execute("""
        UPDATE submissions
        SET manual_evaluation_json = ?, score = ?, total_points = ?, percentage = ?,
            integrity_hash = ?, evaluation_status = ?, evaluation_progress = ?,
            evaluation_total_questions = ?, evaluation_error = ?
        WHERE id = ?
    """, (json.dumps(existing_eval), new_total_score, total_exam_points, percentage,
          integrity_hash, final_eval_status, total_questions, total_questions,
          status_message, submission_id))
    conn.commit()
    conn.close()
    return True, {"results": results, "new_score": new_total_score, "total_points": total_exam_points, "percentage": percentage, "evaluation_status": final_eval_status}

def _run_submission_evaluation(submission_id):
    """Claim a queued submission once, run grading, and persist worker failures."""
    claim_conn = get_connection()
    try:
        claim_cursor = claim_conn.cursor()
        claim_cursor.execute("""
            UPDATE submissions
            SET evaluation_status = 'evaluating'
            WHERE id = ? AND evaluation_status = 'queued' AND is_published = 0
        """, (submission_id,))
        claimed = claim_cursor.rowcount == 1
        claim_conn.commit()
    finally:
        claim_conn.close()

    if not claimed:
        return False, "Evaluation job was already claimed or is no longer pending."

    try:
        return evaluate_submission_internal(submission_id)
    except Exception as exc:
        app.logger.exception("Automatic evaluation failed for submission %s", submission_id)
        conn = None
        try:
            conn = get_connection()
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE submissions
                SET evaluation_status = 'failed', evaluation_error = ?
                WHERE id = ? AND is_published = 0
            """, (str(exc)[:1000], submission_id))
            conn.commit()
        except Exception:
            app.logger.exception("Could not persist evaluation failure for submission %s", submission_id)
        finally:
            if conn:
                conn.close()
        return False, "Automatic evaluation failed. Teacher review is required."


@app.route("/api/tutor/submission/<int:submission_id>/evaluate-all", methods=["POST"])
@admin_required
def api_tutor_evaluate_all(submission_id):
    """Evaluates ALL questions in a submission with AI — text, MCQ, images, short/long answers."""
    success, res_data = evaluate_submission_internal(submission_id)
    if not success:
        return jsonify({"success": False, "error": res_data}), 404
    return jsonify({
        "success": True,
        "results": res_data.get("results", []),
        "new_score": res_data.get("new_score", 0.0),
        "total_points": res_data.get("total_points", 0.0),
        "percentage": res_data.get("percentage", 0.0)
    })


@app.route("/api/tutor/submission/<int:submission_id>/update-question-score", methods=["POST"])
@admin_required
def api_tutor_update_question_score(submission_id):
    """Allows tutor to manually edit or override marks for an individual question (2, 3, 4, 5, etc.)."""
    data = request.get_json() or {}
    question_id = str(data.get("question_id", ""))
    if not question_id:
        return jsonify({"success": False, "error": "Question ID is required."}), 400

    try:
        new_marks = float(data.get("awarded_marks", 0.0))
    except (ValueError, TypeError):
        return jsonify({"success": False, "error": "Invalid mark value."}), 400

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM submissions WHERE id = ?", (submission_id,))
    submission = cursor.fetchone()
    if not submission:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    cursor.execute("SELECT * FROM questions WHERE id = ? AND exam_id = ?", (int(question_id), submission["exam_id"]))
    question = cursor.fetchone()
    if not question:
        conn.close()
        return jsonify({"success": False, "error": "Question not found."}), 404

    max_pts = float(question["points"])
    q_type = (question.get("question_type") or "mcq").strip().lower()
    if q_type in ("mcq", "tf", "true_false"):
        # Enforce CBSE rules: Manual evaluation must not award partial or full marks to an objectively incorrect MCQ
        student_answers_cur = json.loads(submission["answers_json"]) if submission["answers_json"] else {}
        if not student_answers_cur and row_get(submission, "progress_answers_json"):
            try:
                student_answers_cur = json.loads(submission["progress_answers_json"])
            except Exception:
                student_answers_cur = {}
        ans_raw_cur = student_answers_cur.get(question_id)
        if ans_raw_cur is None:
            ans_raw_cur = student_answers_cur.get(int(question_id))
        s_text_cur, is_att_cur = extract_student_response_text(ans_raw_cur)
        opts_cur = json.loads(question["options_json"]) if question.get("options_json") else []
        is_corr_cur = is_att_cur and is_mcq_answer_correct(s_text_cur, question["correct_answer"], opts_cur)

        # If objectively incorrect or unattempted, marks MUST be 0.0
        new_marks = max_pts if is_corr_cur else 0.0
    else:
        new_marks = max(0.0, min(max_pts, round(new_marks, 1)))

    student_answers = json.loads(submission["answers_json"]) if submission["answers_json"] else {}
    existing_eval = json.loads(submission["manual_evaluation_json"]) if submission["manual_evaluation_json"] else {}

    existing_eval[question_id] = {
        "awarded_marks": new_marks,
        "max_points": max_pts,
        "feedback": data.get("feedback", "Teacher graded/edited mark."),
        "model_used": "Teacher",
        "evaluated_by": "teacher",
        "evaluated_at": datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S")
    }

    # Recalculate total score taking OR alternatives into account
    cursor.execute("SELECT * FROM questions WHERE exam_id = ? ORDER BY id ASC", (submission["exam_id"],))
    all_questions = cursor.fetchall()

    new_total_score, total_exam_points, percentage = compute_submission_score_with_or(
        all_questions, student_answers, existing_eval
    )

    integrity_hash = generate_submission_integrity_hash(
        submission_id, submission["roll_number"], new_total_score, total_exam_points,
        row_get(submission, "warnings_count", 0) or 0, row_get(submission, "status", "") or "",
        row_get(submission, "answers_json")
    )
    cursor.execute("""
        UPDATE submissions
        SET manual_evaluation_json = ?, score = ?, total_points = ?, percentage = ?,
            integrity_hash = ?
        WHERE id = ?
    """, (json.dumps(existing_eval), new_total_score, total_exam_points, percentage,
          integrity_hash, submission_id))

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "awarded_marks": new_marks,
        "new_score": new_total_score,
        "total_points": total_exam_points,
        "percentage": percentage
    })

@app.route("/api/save-exam", methods=["POST"])
@admin_required
def api_save_exam():
    """Saves the tutor's configured exam and questions."""
    data = request.get_json()
    if not data:
        return jsonify({"success": False, "error": "No data provided"}), 400

    title = data.get("title", "Untitled Exam").strip()
    description = data.get("description", "").strip()
    duration = int(data.get("duration_minutes", 30))
    max_warnings = int(data.get("max_warnings", 3))
    passing_percentage = float(data.get("passing_percentage", 40.0))
    questions_list = data.get("questions", [])

    if not questions_list:
        return jsonify({"success": False, "error": "Exam must contain at least 1 question"}), 400

    enable_audio = 1 if data.get("enable_audio_detection", 1) in [1, True, "1"] else 0
    enable_video = 1 if data.get("enable_video_detection", 1) in [1, True, "1"] else 0
    exam_code = generate_exam_code()

    # Access and schedule options
    access_type = data.get("access_type", "all")  # "all", "class", "selected"
    assigned_class = data.get("assigned_class", "").strip()
    assigned_students = data.get("assigned_students", [])  # list of student user_ids
    schedule_type = data.get("schedule_type", "anytime")  # "anytime", "scheduled"
    start_time = data.get("start_time", "").strip() or None
    end_time = data.get("end_time", "").strip() or None
    subject = (data.get("subject") or "").strip() or "General"

    try:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO exams (exam_code, title, description, duration_minutes, max_warnings, passing_percentage, enable_audio_detection, enable_video_detection, access_type, assigned_class, schedule_type, start_time, end_time, subject)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (exam_code, title, description, duration, max_warnings, passing_percentage, enable_audio, enable_video, access_type, assigned_class, schedule_type, start_time, end_time, subject))
        exam_id = cursor.lastrowid

        for q in questions_list:
            distractors = q.get("distractor_analysis") or q.get("distractor_analysis_json") or {}
            if isinstance(distractors, dict):
                distractors_str = json.dumps(distractors)
            else:
                distractors_str = str(distractors)

            # Handle options_json for dict (matching / map_hotspot) or list (mcq)
            raw_opts = q.get("options")
            if raw_opts is None:
                raw_opts = q.get("options_json")
            if isinstance(raw_opts, (list, dict)):
                opts_json_str = json.dumps(raw_opts)
            elif isinstance(raw_opts, str) and raw_opts.strip().startswith(("{", "[")):
                opts_json_str = raw_opts.strip()
            else:
                opts_json_str = json.dumps(raw_opts or [])

            # Handle correct_answer serialization if dict
            raw_corr = q.get("correct_answer", "")
            if isinstance(raw_corr, dict):
                corr_str = json.dumps(raw_corr)
            else:
                corr_str = str(raw_corr or "")

            cursor.execute("""
                INSERT INTO questions (exam_id, question_text, question_type, options_json, correct_answer, explanation, points, figure_svg, figure_url, is_honeypot, honeypot_signature, honeypot_perturbation_type, topic_category, difficulty_tier, blooms_taxonomy, distractor_analysis_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                exam_id,
                q.get("question_text", ""),
                q.get("question_type", "mcq"),
                opts_json_str,
                corr_str,
                q.get("explanation", ""),
                float(q.get("points", 1.0)),
                q.get("figure_svg"),
                q.get("figure_url"),
                1 if q.get("is_honeypot") in [1, True, "1"] else 0,
                (q.get("honeypot_signature") or "").strip(),
                (q.get("honeypot_perturbation_type") or "none").strip(),
                (q.get("topic_category") or "General").strip(),
                (q.get("difficulty_tier") or "Medium").strip(),
                (q.get("blooms_taxonomy") or "Understand").strip(),
                distractors_str
            ))

        # Save student assignments
        if access_type == "selected" and assigned_students:
            for sid in assigned_students:
                try:
                    cursor.execute("INSERT OR IGNORE INTO exam_assignments (exam_id, user_id) VALUES (?, ?)", (exam_id, int(sid)))
                except Exception:
                    pass
        elif access_type == "class" and assigned_class:
            cursor.execute("SELECT id FROM users WHERE role = 'student' AND LOWER(class_name) = LOWER(?)", (assigned_class,))
            for row in cursor.fetchall():
                cursor.execute("INSERT OR IGNORE INTO exam_assignments (exam_id, user_id) VALUES (?, ?)", (exam_id, row["id"]))

        # Publish exam_published sync event
        publish_student_sync_event(
            event_type="exam_published",
            target_class=assigned_class if access_type == "class" else "",
            exam_id=exam_id,
            payload={
                "exam_id": exam_id,
                "title": title,
                "exam_code": exam_code,
                "duration_minutes": duration,
                "access_type": access_type,
                "assigned_class": assigned_class,
                "schedule_type": schedule_type
            },
            conn=conn
        )

        conn.commit()
        conn.close()

        return jsonify({"success": True, "exam_id": exam_id, "exam_code": exam_code})
    except Exception as e:
        import traceback
        traceback.print_exc()
        try:
            conn.rollback()
            conn.close()
        except Exception:
            pass
        return jsonify({"success": False, "error": f"Failed to save exam: {str(e)}"}), 500

# --- TUTOR QUESTION BANK & REUSABLE CATEGORIES ---

@app.route("/api/tutor/question-bank", methods=["GET", "POST"])
@admin_required
def api_tutor_question_bank():
    """
    GET: Retrieves saved reusable questions from tutor's question bank with optional category filtering.
    POST: Saves a question (or batch of questions) into the question bank.
    """
    tutor_id = session.get("user_id")
    conn = get_connection()
    cursor = conn.cursor()

    if request.method == "GET":
        category = (request.args.get("category") or "").strip()
        search = (request.args.get("q") or "").strip()
        query = "SELECT * FROM question_bank WHERE tutor_id = ? OR tutor_id IS NULL"
        params = [tutor_id]

        if category:
            query += " AND LOWER(category) = LOWER(?)"
            params.append(category)
        if search:
            query += " AND (LOWER(question_text) LIKE LOWER(?) OR LOWER(chapter) LIKE LOWER(?))"
            params.extend([f"%{search}%", f"%{search}%"])

        query += " ORDER BY id DESC"
        cursor.execute(query, tuple(params))
        rows = cursor.fetchall()
        conn.close()

        results = []
        for r in rows:
            q_dict = dict(r)
            if q_dict.get("options_json"):
                try:
                    q_dict["options"] = json.loads(q_dict["options_json"])
                except Exception:
                    q_dict["options"] = []
            else:
                q_dict["options"] = []
            if q_dict.get("distractor_analysis_json"):
                try:
                    q_dict["distractor_analysis"] = json.loads(q_dict["distractor_analysis_json"])
                except Exception:
                    q_dict["distractor_analysis"] = {}
            results.append(q_dict)

        return jsonify({"success": True, "questions": results, "total": len(results)})

    elif request.method == "POST":
        data = request.get_json() or {}
        items = data.get("questions")
        if not items:
            # Single question payload
            items = [data]

        saved_count = 0
        for item in items:
            q_text = (item.get("question_text") or "").strip()
            if not q_text:
                continue
            cat = (item.get("category") or item.get("topic_category") or "General").strip()
            chp = (item.get("chapter") or "").strip()
            q_type = (item.get("question_type") or "mcq").strip()
            opts = item.get("options")
            if opts is None:
                opts = item.get("options_json") or []
            if isinstance(opts, (dict, list)):
                opts_json = json.dumps(opts)
            else:
                opts_json = str(opts or "[]")

            raw_ans = item.get("correct_answer")
            if isinstance(raw_ans, dict):
                ans = json.dumps(raw_ans)
            else:
                ans = str(raw_ans or "").strip()
            exp = (item.get("explanation") or "").strip()
            pts = float(item.get("points") or 1.0)
            diff = (item.get("difficulty_tier") or "Medium").strip()
            bloom = (item.get("blooms_taxonomy") or "Understand").strip()
            distractors = item.get("distractor_analysis") or item.get("distractor_analysis_json") or {}
            distractors_str = json.dumps(distractors) if isinstance(distractors, dict) else str(distractors)
            fig_svg = item.get("figure_svg")
            fig_url = item.get("figure_url")

            cursor.execute("""
                INSERT INTO question_bank (tutor_id, category, chapter, question_text, question_type, options_json, correct_answer, explanation, points, difficulty_tier, blooms_taxonomy, distractor_analysis_json, figure_svg, figure_url)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (tutor_id, cat, chp, q_text, q_type, opts_json, ans, exp, pts, diff, bloom, distractors_str, fig_svg, fig_url))
            saved_count += 1

        conn.commit()
        conn.close()
        return jsonify({"success": True, "saved_count": saved_count})

@app.route("/api/tutor/question-bank/<int:qb_id>", methods=["DELETE"])
@admin_required
def api_delete_question_bank_item(qb_id):
    """Deletes a question from the question bank."""
    tutor_id = session.get("user_id")
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM question_bank WHERE id = ? AND (tutor_id = ? OR tutor_id IS NULL)", (qb_id, tutor_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True})

@app.route("/api/tutor/question-bank/categories", methods=["GET"])
@admin_required
def api_get_question_bank_categories():
    """Returns distinct categories and chapters currently in the tutor's question bank."""
    tutor_id = session.get("user_id")
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT DISTINCT category FROM question_bank WHERE tutor_id = ? OR tutor_id IS NULL ORDER BY category ASC
    """, (tutor_id,))
    cats = [row["category"] for row in cursor.fetchall() if row["category"]]
    conn.close()
    if "General" not in cats:
        cats.insert(0, "General")
    return jsonify({"success": True, "categories": cats})

@app.route("/api/tutor/exam/<int:exam_id>/access-schedule", methods=["GET", "POST"])
@admin_required
def api_exam_access_schedule(exam_id):
    conn = get_connection()
    cursor = conn.cursor()
    if request.method == "GET":
        cursor.execute("""
            SELECT id, title, access_type, assigned_class, schedule_type, start_time, end_time,
                   duration_minutes, enable_audio_detection, enable_video_detection,
                   enable_fullscreen_enforcement, enable_tab_monitoring,
                   allow_student_copy, allow_student_cut, allow_student_paste,
                   enable_dom_integrity_shield
            FROM exams WHERE id = ?
        """, (exam_id,))
        exam = cursor.fetchone()
        if not exam:
            conn.close()
            return jsonify({"success": False, "error": "Exam not found"}), 404

        cursor.execute("SELECT user_id FROM exam_assignments WHERE exam_id = ?", (exam_id,))
        assigned_ids = [r["user_id"] for r in cursor.fetchall()]
        ex_dict = dict(exam)
        def _ser_dt(v):
            if not v:
                return ""
            if isinstance(v, datetime):
                return v.strftime("%Y-%m-%dT%H:%M")
            return str(v)
        st_val = _ser_dt(ex_dict.get("start_time"))
        et_val = _ser_dt(ex_dict.get("end_time"))
        dur_val = int(ex_dict.get("duration_minutes") or 30)
        enable_audio_val = 1 if ex_dict.get("enable_audio_detection") in [1, True, "1"] else 0
        enable_video_val = 1 if ex_dict.get("enable_video_detection") in [1, True, "1"] else 0
        enable_fs_val = 1 if ex_dict.get("enable_fullscreen_enforcement") in [1, True, "1"] else 0
        enable_tab_val = 1 if ex_dict.get("enable_tab_monitoring") in [1, True, "1"] else 0
        allow_copy_val = 1 if ex_dict.get("allow_student_copy") in [1, True, "1"] else 0
        allow_cut_val = 1 if ex_dict.get("allow_student_cut") in [1, True, "1"] else 0
        allow_paste_val = 1 if ex_dict.get("allow_student_paste") in [1, True, "1"] else 0
        enable_dom_val = 1 if ex_dict.get("enable_dom_integrity_shield") in [1, True, "1"] else 0
        return jsonify({
            "success": True,
            "exam": {
                "id": ex_dict.get("id"),
                "title": ex_dict.get("title"),
                "access_type": ex_dict.get("access_type") or "all",
                "assigned_class": ex_dict.get("assigned_class") or "",
                "schedule_type": ex_dict.get("schedule_type") or "anytime",
                "start_time": st_val,
                "end_time": et_val,
                "duration_minutes": dur_val,
                "enable_audio_detection": enable_audio_val,
                "enable_video_detection": enable_video_val,
                "enable_fullscreen_enforcement": enable_fs_val,
                "enable_tab_monitoring": enable_tab_val,
                "allow_student_copy": allow_copy_val,
                "allow_student_cut": allow_cut_val,
                "allow_student_paste": allow_paste_val,
                "enable_dom_integrity_shield": enable_dom_val
            },
            "access_type": ex_dict.get("access_type") or "all",
            "assigned_class": ex_dict.get("assigned_class") or "",
            "schedule_type": ex_dict.get("schedule_type") or "anytime",
            "start_time": st_val,
            "end_time": et_val,
            "duration_minutes": dur_val,
            "enable_audio_detection": enable_audio_val,
            "enable_video_detection": enable_video_val,
            "enable_fullscreen_enforcement": enable_fs_val,
            "enable_tab_monitoring": enable_tab_val,
            "allow_student_copy": allow_copy_val,
            "allow_student_cut": allow_cut_val,
            "allow_student_paste": allow_paste_val,
            "enable_dom_integrity_shield": enable_dom_val,
            "assigned_student_ids": assigned_ids
        })

    data = request.get_json() or {}
    access_type = data.get("access_type", "all")
    assigned_class = data.get("assigned_class", "").strip()
    assigned_students = data.get("assigned_students", [])
    schedule_type = data.get("schedule_type", "anytime")
    start_time = data.get("start_time", "").strip() or None
    end_time = data.get("end_time", "").strip() or None
    duration_minutes = data.get("duration_minutes")

    if duration_minutes is not None:
        try:
            dur_int = max(1, int(duration_minutes))
            cursor.execute("""
                UPDATE exams
                SET access_type = ?, assigned_class = ?, schedule_type = ?, start_time = ?, end_time = ?, duration_minutes = ?
                WHERE id = ?
            """, (access_type, assigned_class, schedule_type, start_time, end_time, dur_int, exam_id))
        except (ValueError, TypeError):
            cursor.execute("""
                UPDATE exams
                SET access_type = ?, assigned_class = ?, schedule_type = ?, start_time = ?, end_time = ?
                WHERE id = ?
            """, (access_type, assigned_class, schedule_type, start_time, end_time, exam_id))
    else:
        cursor.execute("""
            UPDATE exams
            SET access_type = ?, assigned_class = ?, schedule_type = ?, start_time = ?, end_time = ?
            WHERE id = ?
        """, (access_type, assigned_class, schedule_type, start_time, end_time, exam_id))

    enable_audio = data.get("enable_audio_detection")
    enable_video = data.get("enable_video_detection")
    enable_fs = data.get("enable_fullscreen_enforcement")
    enable_tab = data.get("enable_tab_monitoring")
    allow_copy = data.get("allow_student_copy")
    allow_cut = data.get("allow_student_cut")
    allow_paste = data.get("allow_student_paste")
    enable_dom = data.get("enable_dom_integrity_shield")

    update_fields = []
    update_vals = []

    if enable_audio is not None:
        update_fields.append("enable_audio_detection = ?")
        update_vals.append(1 if enable_audio in [1, True, "1"] else 0)
    if enable_video is not None:
        update_fields.append("enable_video_detection = ?")
        update_vals.append(1 if enable_video in [1, True, "1"] else 0)
    if enable_fs is not None:
        update_fields.append("enable_fullscreen_enforcement = ?")
        update_vals.append(1 if enable_fs in [1, True, "1"] else 0)
    if enable_tab is not None:
        update_fields.append("enable_tab_monitoring = ?")
        update_vals.append(1 if enable_tab in [1, True, "1"] else 0)
    if allow_copy is not None:
        update_fields.append("allow_student_copy = ?")
        update_vals.append(1 if allow_copy in [1, True, "1"] else 0)
    if allow_cut is not None:
        update_fields.append("allow_student_cut = ?")
        update_vals.append(1 if allow_cut in [1, True, "1"] else 0)
    if allow_paste is not None:
        update_fields.append("allow_student_paste = ?")
        update_vals.append(1 if allow_paste in [1, True, "1"] else 0)
    if enable_dom is not None:
        update_fields.append("enable_dom_integrity_shield = ?")
        update_vals.append(1 if enable_dom in [1, True, "1"] else 0)

    if update_fields:
        update_vals.append(exam_id)
        cursor.execute(f"UPDATE exams SET {', '.join(update_fields)} WHERE id = ?", tuple(update_vals))

    cursor.execute("DELETE FROM exam_assignments WHERE exam_id = ?", (exam_id,))
    if access_type == "selected" and assigned_students:
        for sid in assigned_students:
            try:
                cursor.execute("INSERT OR IGNORE INTO exam_assignments (exam_id, user_id) VALUES (?, ?)", (exam_id, int(sid)))
            except Exception:
                pass
    elif access_type == "class" and assigned_class:
        cursor.execute("SELECT id FROM users WHERE role = 'student' AND LOWER(class_name) = LOWER(?)", (assigned_class,))
        for row in cursor.fetchall():
            cursor.execute("INSERT OR IGNORE INTO exam_assignments (exam_id, user_id) VALUES (?, ?)", (exam_id, row["id"]))

    # Publish schedule_updated / access_updated event
    publish_student_sync_event(
        event_type="schedule_updated",
        target_class=assigned_class if access_type == "class" else "",
        exam_id=exam_id,
        payload={
            "exam_id": exam_id,
            "access_type": access_type,
            "assigned_class": assigned_class,
            "schedule_type": schedule_type,
            "start_time": start_time,
            "end_time": end_time
        },
        conn=conn
    )

    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Access & Schedule settings updated successfully."})

@app.route("/tutor/exam/<int:exam_id>")
@admin_required
def tutor_exam_details(exam_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM exams WHERE id = ?", (exam_id,))
    exam = cursor.fetchone()
    if not exam:
        conn.close()
        return "Exam not found", 404

    cursor.execute("SELECT * FROM questions WHERE exam_id = ? ORDER BY id ASC", (exam_id,))
    questions = cursor.fetchall()

    # Parse options_json
    formatted_questions = []
    for q in questions:
        q_dict = dict(q)
        q_dict["options"] = json.loads(q["options_json"]) if q["options_json"] else []
        formatted_questions.append(q_dict)

    cursor.execute("""
        SELECT s.*,
               (SELECT COUNT(*) FROM violations WHERE submission_id = s.id) as total_violations
        FROM submissions s
        WHERE s.exam_id = ?
        ORDER BY s.started_at DESC
    """, (exam_id,))
    raw_submissions = cursor.fetchall()
    submissions = []
    for s in raw_submissions:
        s_dict = dict(s)
        geo = {}
        if s_dict.get('geo_location_json'):
            try:
                geo = json.loads(s_dict['geo_location_json'])
            except Exception:
                geo = {}
        s_dict['geo_info'] = geo
        submissions.append(s_dict)
    cursor.execute("SELECT id, full_name, roll_number, class_name FROM users WHERE role = 'student' ORDER BY full_name ASC")
    students = cursor.fetchall()

    # Psychometric & Class Performance Analytics
    sub_list = [dict(s) for s in submissions]
    completed_subs = [s for s in sub_list if s.get("status") in ("submitted", "terminated")]
    scores = [float(s.get("score") or 0.0) for s in completed_subs]
    percentages = [float(s.get("percentage") or 0.0) for s in completed_subs]
    pass_mark = float(exam.get("passing_percentage") or 40.0)
    passed_count = sum(1 for p in percentages if p >= pass_mark)

    analytics = {
        "total_evaluated": len(scores),
        "class_avg": round(sum(scores) / len(scores), 1) if scores else 0.0,
        "highest_score": round(max(scores), 1) if scores else 0.0,
        "lowest_score": round(min(scores), 1) if scores else 0.0,
        "pass_rate": round((passed_count / len(percentages) * 100), 1) if percentages else 0.0,
        "avg_percentage": round(sum(percentages) / len(percentages), 1) if percentages else 0.0,
    }

    # Item Response Theory: Question Difficulty (P-value) & Discrimination Index (D-value)
    # Sort completed submissions by total percentage to form upper and lower cohort groups
    if len(completed_subs) >= 2:
        sorted_subs = sorted(completed_subs, key=lambda x: float(x.get("percentage") or 0.0), reverse=True)
        cohort_size = max(1, int(len(sorted_subs) * 0.35))
        upper_cohort = sorted_subs[:cohort_size]
        lower_cohort = sorted_subs[-cohort_size:]

        for q in formatted_questions:
            qid_str = str(q["id"])
            correct_ans = (q.get("correct_answer") or "").strip().lower()

            # Helper to check if student got this question right
            def _is_correct(sub):
                ans_map = json.loads(sub.get("answers_json") or "{}") if isinstance(sub.get("answers_json"), str) else (sub.get("answers_json") or {})
                raw = ans_map.get(qid_str, "")
                if isinstance(raw, dict):
                    raw = raw.get("text", "")
                return str(raw).strip().lower() == correct_ans

            total_correct = sum(1 for s in completed_subs if _is_correct(s))
            upper_correct = sum(1 for s in upper_cohort if _is_correct(s))
            lower_correct = sum(1 for s in lower_cohort if _is_correct(s))

            # P-value: Difficulty Index (0.0 = very hard, 1.0 = very easy)
            p_val = round(total_correct / len(completed_subs), 2)
            # D-value: Discrimination Index (proportion of upper cohort correct - lower cohort correct)
            d_val = round((upper_correct - lower_correct) / cohort_size, 2)

            q["difficulty_p"] = p_val
            q["discrimination_d"] = d_val
            q["upper_correct"] = upper_correct
            q["lower_correct"] = lower_correct
            q["cohort_size"] = cohort_size
            q["upper_pct"] = round((upper_correct / cohort_size) * 100, 1) if cohort_size else 0
            q["lower_pct"] = round((lower_correct / cohort_size) * 100, 1) if cohort_size else 0
            q["is_confusing_flaw"] = bool(d_val < 0)

            if p_val < 0.30:
                q["irt_difficulty_label"] = "Hard"
                q["irt_difficulty_badge"] = "bg-rose-100 text-rose-800"
            elif p_val > 0.75:
                q["irt_difficulty_label"] = "Easy"
                q["irt_difficulty_badge"] = "bg-emerald-100 text-emerald-800"
            else:
                q["irt_difficulty_label"] = "Moderate"
                q["irt_difficulty_badge"] = "bg-amber-100 text-amber-800"

            if d_val >= 0.40:
                q["irt_quality"] = "Excellent Item"
                q["irt_quality_badge"] = "bg-emerald-100 text-emerald-800"
                q["irt_recommendation"] = "High pedagogical validity. Distinctly separates top students from struggling students."
            elif d_val >= 0.20:
                q["irt_quality"] = "Good Item"
                q["irt_quality_badge"] = "bg-sky-100 text-sky-800"
                q["irt_recommendation"] = "Standard discrimination. Suitable for routine exams."
            elif d_val < 0:
                q["irt_quality"] = "⚠️ Poorly Phrased / Confusing Question"
                q["irt_quality_badge"] = "bg-rose-100 text-rose-800 animate-pulse border border-rose-300"
                q["irt_recommendation"] = "Negative discrimination alert: Struggling students answered this correctly more often than top-performing students. Inspect for ambiguous wording, misleading distractors, or inverted key."
            else:
                q["irt_quality"] = "Marginal Item"
                q["irt_quality_badge"] = "bg-slate-100 text-slate-700"
                q["irt_recommendation"] = "Low discrimination. Little correlation with overall candidate standing."
    else:
        for q in formatted_questions:
            q["difficulty_p"] = None
            q["discrimination_d"] = None
            q["upper_correct"] = None
            q["lower_correct"] = None
            q["cohort_size"] = None
            q["upper_pct"] = None
            q["lower_pct"] = None
            q["is_confusing_flaw"] = False
            q["irt_difficulty_label"] = "Pending Cohort Data"
            q["irt_difficulty_badge"] = "bg-slate-100 text-slate-500"
            q["irt_quality"] = "Awaiting Submissions"
            q["irt_quality_badge"] = "bg-slate-100 text-slate-500"
            q["irt_recommendation"] = "Needs at least 2 completed student submissions to compute IRT discrimination indexes."

    conn.close()

    public_url = get_setting("public_url", "")
    return render_template("exam_details.html", exam=exam, questions=formatted_questions, submissions=submissions, students=students, public_url=public_url, analytics=analytics)


@app.route("/api/tutor/exam/<int:exam_id>/export-csv")
@admin_required
def api_export_exam_csv(exam_id):
    """Generates an institutional CSV gradebook and proctoring audit spreadsheet."""
    import csv
    import io
    from flask import Response

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM exams WHERE id = ?", (exam_id,))
    exam = cursor.fetchone()
    if not exam:
        conn.close()
        return "Exam not found", 404

    cursor.execute("""
        SELECT s.id, s.student_name, s.roll_number, s.score, s.total_points, s.percentage,
               s.status, s.warnings_count, s.is_face_verified, s.face_match_confidence,
               s.honeypot_snared, s.integrity_hash, s.client_ip, s.started_at, s.submitted_at
        FROM submissions s
        WHERE s.exam_id = ?
        ORDER BY s.roll_number ASC, s.started_at ASC
    """, (exam_id,))
    rows = cursor.fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)

    # Institutional Header
    writer.writerow(["EXAMGUARD AI - OFFICIAL INSTITUTIONAL GRADEBOOK & AUDIT REPORT"])
    writer.writerow(["Exam Title", exam["title"]])
    writer.writerow(["Exam Code", exam["exam_code"]])
    writer.writerow(["Generated At", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
    writer.writerow([])

    # Table Header
    writer.writerow([
        "Submission ID", "Student Name", "Roll Number", "Score", "Total Points",
        "Percentage (%)", "Status", "Strikes", "Face Verified", "Biometric Match (%)",
        "Honeypot Triggered", "Client Origin IP", "Started At", "Submitted At", "HMAC Integrity Token"
    ])

    for r in rows:
        face_status = "VERIFIED" if r["is_face_verified"] in (1, True, "1") else "FAILED/UNVERIFIED"
        honeypot_status = "HONEYPOT_SNARED" if r["honeypot_snared"] in (1, True, "1") else "CLEAN"
        writer.writerow([
            r["id"],
            r["student_name"],
            r["roll_number"],
            r["score"] or 0,
            r["total_points"] or 0,
            f"{r['percentage'] or 0}%",
            (r["status"] or "").upper(),
            f"{r['warnings_count'] or 0} / {exam['max_warnings']}",
            face_status,
            f"{r['face_match_confidence'] or 0}%",
            honeypot_status,
            r["client_ip"] or "",
            r["started_at"] or "",
            r["submitted_at"] or "",
            r["integrity_hash"] or ""
        ])

    csv_data = output.getvalue()
    filename = f"Gradebook_{exam['exam_code']}_{datetime.now().strftime('%Y%m%d')}.csv"
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@app.route("/api/submission/<int:submission_id>/download-certificate")
@login_required
def api_download_submission_certificate(submission_id):
    """
    Generates a cryptographic PDF performance certificate with verifiable QR code,
    student roll number, scores, and HMAC-SHA256 integrity hash using ReportLab.
    """
    import io
    from reportlab.lib.pagesizes import letter, landscape
    from reportlab.pdfgen import canvas
    from reportlab.graphics.shapes import Drawing
    from reportlab.graphics.barcode import qr
    from reportlab.lib import colors
    from flask import send_file

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.*, e.title as exam_title, e.passing_percentage
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    sub = cursor.fetchone()
    conn.close()

    if not sub:
        return "Submission not found", 404

    # Access check: student can only download their own certificate unless admin
    if session.get("user_role") == "student":
        curr_uid = session.get("user_id")
        curr_roll = session.get("roll_number")
        if (sub["user_id"] and sub["user_id"] != curr_uid) or (not sub["user_id"] and sub["roll_number"] != curr_roll):
            return "Unauthorized access to certificate", 403

    score = float(sub["score"] or 0.0)
    total_points = float(sub["total_points"] or 0.0)
    percentage = float(sub["percentage"] or 0.0)
    passing_pct = float(sub["passing_percentage"] or 40.0)
    status = (sub["status"] or "").lower()

    if status == "terminated" or percentage < passing_pct:
        flash("Certificate is only available for successfully passed submissions.", "warning")
        return redirect(url_for("exam_result", submission_id=submission_id))

    integrity_hash = sub["integrity_hash"]
    if not integrity_hash:
        integrity_hash = generate_submission_integrity_hash(
            sub["id"],
            sub["roll_number"],
            score,
            total_points,
            sub["warnings_count"] or 0,
            sub["status"] or "submitted",
            sub["answers_json"]
        )
        try:
            conn_u = get_connection()
            conn_u.cursor().execute("UPDATE submissions SET integrity_hash = ? WHERE id = ?", (integrity_hash, sub["id"]))
            conn_u.commit()
            conn_u.close()
        except Exception:
            pass

    # Build PDF in memory
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=landscape(letter))
    width, height = landscape(letter)

    # Outer Decorative Border
    c.setStrokeColor(colors.HexColor("#0f172a")) # Slate-900
    c.setLineWidth(3.5)
    c.rect(24, 24, width - 48, height - 48)

    # Inner Gold Border
    c.setStrokeColor(colors.HexColor("#d97706")) # Amber-600
    c.setLineWidth(1.5)
    c.rect(30, 30, width - 60, height - 60)

    # Top Emblem / Branding Banner
    c.setFillColor(colors.HexColor("#0f172a"))
    c.rect(34, height - 90, width - 68, 56, fill=True, stroke=False)

    c.setFillColor(colors.HexColor("#ffffff"))
    c.setFont("Helvetica-Bold", 18)
    c.drawCentredString(width / 2, height - 62, "EXAMGUARD AI VERIFIED CERTIFICATION")

    c.setFont("Helvetica", 9)
    c.setFillColor(colors.HexColor("#94a3b8"))
    c.drawCentredString(width / 2, height - 78, "OFFICIAL CRYPTOGRAPHIC PROCTORING & ACADEMIC PROFICIENCY CREDENTIAL")

    # Body Content
    c.setFillColor(colors.HexColor("#64748b"))
    c.setFont("Helvetica-Oblique", 11)
    c.drawCentredString(width / 2, height - 130, "This is formally presented to acknowledge that")

    # Student Name
    c.setFillColor(colors.HexColor("#0f172a"))
    c.setFont("Helvetica-Bold", 26)
    student_name = (sub["student_name"] or "Candidate").upper()
    c.drawCentredString(width / 2, height - 165, student_name)

    # Roll Number & Details
    c.setFillColor(colors.HexColor("#334155"))
    c.setFont("Helvetica", 11)
    c.drawCentredString(width / 2, height - 190, f"Roll Number: {sub['roll_number'] or 'N/A'}")

    c.setFillColor(colors.HexColor("#64748b"))
    c.setFont("Helvetica", 11)
    c.drawCentredString(width / 2, height - 220, "has successfully passed and met all institutional integrity standards in the proctored assessment")

    # Exam Title
    c.setFillColor(colors.HexColor("#d97706"))
    c.setFont("Helvetica-Bold", 16)
    c.drawCentredString(width / 2, height - 248, f"\"{sub['exam_title']}\"")

    # Score Pill Box
    pill_w = 260
    pill_h = 32
    pill_x = (width - pill_w) / 2
    pill_y = height - 296
    c.setFillColor(colors.HexColor("#fef3c7"))
    c.setStrokeColor(colors.HexColor("#f59e0b"))
    c.setLineWidth(1)
    c.roundRect(pill_x, pill_y, pill_w, pill_h, 8, fill=True, stroke=True)

    c.setFillColor(colors.HexColor("#92400e"))
    c.setFont("Helvetica-Bold", 12)
    c.drawCentredString(width / 2, pill_y + 10, f"Score: {score:g} / {total_points:g}  ({percentage:.1f}%)   •   VERIFIED PASS")

    # Verifiable QR Code
    public_url = get_setting("public_url", "").rstrip("/")
    if not public_url:
        public_url = request.host_url.rstrip("/")
    verify_url = f"{public_url}/verify-certificate/{integrity_hash}"

    qr_widget = qr.QrCodeWidget(verify_url)
    qr_size = 90
    qr_widget.barWidth = qr_size
    qr_widget.barHeight = qr_size
    qr_widget.barBorder = 0
    d = Drawing(qr_size, qr_size)
    d.add(qr_widget)
    # Position QR in bottom right corner
    d.drawOn(c, width - 145, 52)

    c.setFillColor(colors.HexColor("#64748b"))
    c.setFont("Helvetica-Bold", 7.5)
    c.drawCentredString(width - 100, 42, "SCAN TO VERIFY")

    # Bottom Left: Signatures and Metadata
    c.setFillColor(colors.HexColor("#0f172a"))
    c.setFont("Helvetica-Bold", 10)
    c.drawString(55, 115, "ExamGuard AI Academic Board")
    c.setStrokeColor(colors.HexColor("#94a3b8"))
    c.setLineWidth(1)
    c.line(55, 130, 240, 130)

    c.setFillColor(colors.HexColor("#64748b"))
    c.setFont("Helvetica", 8)
    issued_date = sub["submitted_at"] or sub["started_at"] or datetime.now().strftime("%Y-%m-%d")
    c.drawString(55, 100, f"Issued Date: {issued_date}")
    c.drawString(55, 88, f"Document ID: CERT-EX{sub['exam_id']}-SUB{sub['id']}")

    # Cryptographic Hash String at Footer
    c.setFont("Helvetica-Bold", 7.5)
    c.setFillColor(colors.HexColor("#0284c7"))
    c.drawString(55, 62, "HMAC-SHA256 INTEGRITY TOKEN:")
    c.setFont("Courier", 7)
    c.setFillColor(colors.HexColor("#475569"))
    c.drawString(55, 52, integrity_hash)

    c.showPage()
    c.save()

    buf.seek(0)
    filename = f"Certificate_{sub['roll_number']}_{sub['id']}.pdf"
    return send_file(
        buf,
        as_attachment=True,
        download_name=filename,
        mimetype="application/pdf"
    )


@app.route("/verify-certificate/<token>")
def verify_certificate_public(token):
    """
    Public QR verification portal: verifies that a cryptographic integrity hash
    matches an authentic submission record in the institutional database.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.*, e.title as exam_title, e.passing_percentage
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.integrity_hash = ?
    """, (token,))
    sub = cursor.fetchone()
    if sub:
        expected_v2 = generate_submission_integrity_hash(
            sub["id"], sub["roll_number"], sub["score"] or 0.0,
            sub["total_points"] or 0.0, sub["warnings_count"] or 0,
            sub["status"] or "submitted", sub["answers_json"]
        )
        expected_v1 = generate_legacy_submission_integrity_hash(
            sub["id"], sub["roll_number"], sub["score"] or 0.0,
            sub["total_points"] or 0.0, sub["warnings_count"] or 0,
            sub["status"] or "submitted"
        )
        if not (
            hmac.compare_digest(token, expected_v2)
            or hmac.compare_digest(token, expected_v1)
        ):
            sub = None
    conn.close()

    if not sub:
        return render_template_string("""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Certificate Verification - ExamGuard AI</title>
            <script src="https://cdn.tailwindcss.com"></script>
        </head>
        <body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-4">
            <div class="max-w-md w-full bg-slate-900 border border-rose-500/30 rounded-2xl p-8 text-center shadow-2xl">
                <div class="w-16 h-16 rounded-2xl bg-rose-500/20 text-rose-400 flex items-center justify-center mx-auto mb-4">
                    <svg class="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/></svg>
                </div>
                <h2 class="text-xl font-bold text-white mb-2">Unrecognized Certificate Token</h2>
                <p class="text-xs text-slate-400 mb-6">The cryptographic hash scanned is not present in our database or has been invalidated.</p>
                <div class="p-3 bg-slate-950 rounded-xl font-mono text-[11px] text-slate-500 break-all select-all border border-slate-800 mb-6">
                    {{ token }}
                </div>
                <a href="/" class="inline-block px-5 py-2.5 bg-slate-800 hover:bg-slate-700 text-white rounded-xl text-xs font-bold transition">Return to Home</a>
            </div>
        </body>
        </html>
        """, token=token), 404

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Verified Credential - ExamGuard AI</title>
        <script src="https://cdn.tailwindcss.com"></script>
    </head>
    <body class="bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center p-4">
        <div class="max-w-lg w-full bg-slate-900 border border-emerald-500/30 rounded-3xl p-8 shadow-2xl text-left relative overflow-hidden">
            <div class="absolute -right-12 -top-12 w-40 h-40 bg-emerald-500/10 rounded-full blur-2xl pointer-events-none"></div>
            <div class="flex items-center justify-between border-b border-slate-800 pb-4 mb-6">
                <div class="flex items-center space-x-3">
                    <div class="w-10 h-10 rounded-xl bg-emerald-500/20 text-emerald-400 flex items-center justify-center font-bold">
                        EG
                    </div>
                    <div>
                        <h1 class="text-base font-extrabold text-white">EXAMGUARD AI</h1>
                        <p class="text-[10px] text-emerald-400 font-bold uppercase tracking-wider">Official Verifiable Credential</p>
                    </div>
                </div>
                <span class="px-2.5 py-1 rounded-full text-[10px] font-extrabold bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 flex items-center gap-1">
                    <svg class="w-3 h-3 text-emerald-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg>
                    AUTHENTIC PASS
                </span>
            </div>

            <div class="space-y-4 text-xs">
                <div>
                    <span class="text-[10px] font-bold uppercase tracking-wider text-slate-500 block">Candidate Name</span>
                    <span class="text-lg font-bold text-white">{{ sub.student_name }}</span>
                    <span class="text-[11px] text-slate-400 font-mono block">Roll: {{ sub.roll_number }}</span>
                </div>
                <div class="p-3 bg-slate-950 rounded-xl border border-slate-800 grid grid-cols-2 gap-2">
                    <div>
                        <span class="text-[10px] font-bold text-slate-500 block">Assessment</span>
                        <span class="font-semibold text-slate-200">{{ sub.exam_title }}</span>
                    </div>
                    <div>
                        <span class="text-[10px] font-bold text-slate-500 block">Result</span>
                        <span class="font-bold text-emerald-400">{{ sub.score }} / {{ sub.total_points }} ({{ sub.percentage }}%)</span>
                    </div>
                </div>
                <div>
                    <span class="text-[10px] font-bold uppercase tracking-wider text-slate-500 block mb-1">Cryptographic Fingerprint</span>
                    <div class="p-2.5 bg-slate-950 rounded-xl font-mono text-[10px] text-slate-400 break-all border border-slate-800 select-all">
                        {{ sub.integrity_hash }}
                    </div>
                </div>
            </div>

            <div class="mt-6 pt-4 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-500">
                <span>Verified by Institutional Ledger</span>
                <span>Date: {{ sub.submitted_at or sub.started_at }}</span>
            </div>
        </div>
    </body>
    </html>
    """, sub=sub)




@app.route("/tutor/submission/<int:submission_id>")
@admin_required
def tutor_submission_details(submission_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT s.*, e.title as exam_title, e.max_warnings, e.passing_percentage,
               u.profile_photo AS student_profile_photo
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        LEFT JOIN users u ON s.user_id = u.id
        WHERE s.id = ?
    """, (submission_id,))
    submission = cursor.fetchone()
    if not submission:
        conn.close()
        return "Submission not found", 404

    cursor.execute("SELECT * FROM violations WHERE submission_id = ? ORDER BY timestamp ASC", (submission_id,))
    violations = cursor.fetchall()

    cursor.execute("SELECT * FROM questions WHERE exam_id = ?", (submission["exam_id"],))
    raw_questions = cursor.fetchall()

    student_answers = json.loads(submission["answers_json"]) if submission["answers_json"] else {}
    if not student_answers and row_get(submission, "progress_answers_json"):
        try:
            student_answers = json.loads(submission["progress_answers_json"])
        except Exception:
            student_answers = {}
    manual_eval = json.loads(submission["manual_evaluation_json"]) if submission["manual_evaluation_json"] else {}

    questions_review = prepare_questions_review(raw_questions, student_answers, manual_eval)

    # Serialize violations safely for interactive timeline player    # Serialize violations safely for interactive timeline player
    violations_clean = []
    for idx, v in enumerate(violations):
        raw_ts = v["timestamp"]
        ts_str = raw_ts.isoformat() if hasattr(raw_ts, "isoformat") else str(raw_ts or "")
        violations_clean.append({
            "index": idx,
            "id": v["id"],
            "type": v["violation_type"] or "",
            "event_code": v["event_code"] or "SEC-001",
            "severity": v["severity"] or "HIGH",
            "details": v["details"] or "",
            "timestamp": ts_str,
            "formatted_time": format_datetime_12h_filter(raw_ts),
            "snapshot_url": v["snapshot_url"] or ""
        })

    questions_review = attach_question_display_labels(questions_review)
    geo_info = {}
    if row_get(submission, "geo_location_json"):
        try:
            geo_info = json.loads(submission["geo_location_json"])
        except Exception:
            geo_info = {}

    conn.close()
    return render_template("submission_details.html",
                           submission=submission,
                           violations=violations,
                           violations_json=json.dumps(violations_clean, default=str),
                           questions=questions_review,
                           geo_info=geo_info)


@app.route("/api/tutor/submission/<int:submission_id>/generate-viva", methods=["POST"])
@admin_required
def api_generate_viva_defense(submission_id):
    """
    Generates targeted oral defense viva questions for a candidate's submission.
    Allows tutors to verify academic authenticity when anomaly strikes or high scores occur.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.*, e.title as exam_title
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    sub = cursor.fetchone()
    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found"}), 404

    cursor.execute("SELECT * FROM questions WHERE exam_id = ?", (sub["exam_id"],))
    questions = cursor.fetchall()
    conn.close()

    answers = json.loads(sub["answers_json"]) if sub["answers_json"] else {}
    qa_list = []
    for q in questions:
        q_id = str(q["id"])
        ans_raw = answers.get(q_id)
        ans_text = ""
        if isinstance(ans_raw, dict):
            ans_text = ans_raw.get("text", "")
        elif isinstance(ans_raw, str):
            ans_text = ans_raw
        qa_list.append({
            "question_text": q["question_text"],
            "student_answer": ans_text or "Not Attempted",
            "points": q["points"]
        })

    viva_result = generate_viva_defense_questions(
        student_name=sub["student_name"],
        exam_title=sub["exam_title"],
        questions_and_answers=qa_list,
        strike_count=sub["warnings_count"]
    )
    return jsonify(viva_result)

@app.route("/api/tutor/submission/<int:submission_id>/grant-reattempt", methods=["POST"])
@admin_required
def api_grant_reattempt(submission_id):
    """
    Admin grants a re-attempt with two modes:
      reattempt_type='fresh'  → Deletes the existing submission entirely (student starts from scratch).
      reattempt_type='resume' → Restores the submission to 'in_progress' using the saved partial answers
                               from the point of termination, so the student continues from where they stopped.
    """
    data = request.get_json() or {}
    reattempt_type = data.get("reattempt_type", "fresh")

    conn = get_connection()
    cursor = conn.cursor()

    # Verify submission exists and fetch info for response
    cursor.execute("""
        SELECT s.id, s.student_name, s.roll_number, s.exam_id, s.status,
               s.answers_json, s.time_remaining_seconds, s.current_question_index,
               e.title as exam_title
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    submission = cursor.fetchone()

    if not submission:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    if reattempt_type == "resume":
        # Restore to in_progress from the saved partial answers (don't delete — keep audit trail)
        # Use answers_json (which was saved at termination) as the restored progress
        saved_answers = submission["answers_json"] or "{}"
        saved_time = submission["time_remaining_seconds"]
        saved_q_idx = submission["current_question_index"] or 0

        cursor.execute("""
            UPDATE submissions
            SET status = 'in_progress',
                termination_reason = NULL,
                submitted_at = NULL,
                warnings_count = 0,
                progress_answers_json = ?,
                time_remaining_seconds = ?,
                current_question_index = ?,
                answers_json = NULL,
                score = NULL,
                total_points = NULL,
                percentage = NULL
            WHERE id = ?
        """, (saved_answers, saved_time, saved_q_idx, submission_id))

        # Clear violations log for a clean slate but keep history in audit
        cursor.execute("DELETE FROM violations WHERE submission_id = ?", (submission_id,))

        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "message": f"Re-attempt (Resume) granted for {submission['student_name']}. They will continue from where they left off.",
            "student_name": submission["student_name"],
            "exam_title": submission["exam_title"],
            "exam_id": submission["exam_id"],
            "reattempt_type": "resume"
        })
    else:
        # Fresh start — delete violations and proctor messages first, then the submission
        cursor.execute("DELETE FROM violations WHERE submission_id = ?", (submission_id,))
        cursor.execute("DELETE FROM proctor_messages WHERE submission_id = ?", (submission_id,))
        cursor.execute("DELETE FROM submissions WHERE id = ?", (submission_id,))

        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "message": f"Fresh re-attempt granted for {submission['student_name']}. Their previous submission has been cleared.",
            "student_name": submission["student_name"],
            "exam_title": submission["exam_title"],
            "exam_id": submission["exam_id"],
            "reattempt_type": "fresh"
        })


@app.route("/student/dashboard")
@login_required
def student_dashboard():
    # If logged in user is admin and hasn't explicitly requested student preview, redirect to tutor portal
    if session.get("user_role") == "admin" and request.args.get("view") != "student":
        return redirect(url_for("tutor_dashboard"))

    user_id = session.get("user_id")
    roll_number = session.get("roll_number")
    conn = get_connection()
    cursor = conn.cursor()

    # Get student profile
    cursor.execute("SELECT class_name, profile_photo FROM users WHERE id = ?", (user_id,))
    u_row = cursor.fetchone()
    user_class = (u_row["class_name"] or "").strip().lower() if u_row else ""
    if u_row and u_row["profile_photo"]:
        session["profile_photo"] = u_row["profile_photo"]

    # Fetch all active exams, including any in-progress session for this student
    # Note: Query MUST match strictly by user_id for logged-in accounts, or roll_number only if user_id is null,
    # to prevent a new student sharing a numeric roll number (e.g. Roll 23) from inheriting another student's submission!
    cursor.execute("""
        SELECT e.*,
               (SELECT COUNT(*) FROM questions WHERE exam_id = e.id) as question_count,
               (SELECT id FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status NOT IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as completed_sub_id,
               (SELECT score FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status NOT IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as completed_score,
               (SELECT percentage FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status NOT IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as completed_pct,
               (SELECT id FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as active_sub_id,
               (SELECT status FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as active_sub_status
        FROM exams e
        WHERE e.is_active = 1
        ORDER BY e.created_at DESC
    """, (user_id, roll_number, user_id, roll_number, user_id, roll_number, user_id, roll_number, user_id, roll_number))
    all_exams = cursor.fetchall()

    cursor.execute("SELECT exam_id FROM exam_assignments WHERE user_id = ?", (user_id,))
    assigned_ids = set(r["exam_id"] for r in cursor.fetchall())
    conn.close()

    accessible_exams = []
    now = get_current_time()
    for ex in all_exams:
        ex_dict = dict(ex)
        acc_type = ex_dict.get("access_type") or "all"
        has_access = False
        if acc_type == "all":
            has_access = True
        elif acc_type == "class" and user_class and (ex_dict.get("assigned_class", "").strip().lower() == user_class or ex_dict["id"] in assigned_ids):
            has_access = True
        elif ex_dict["id"] in assigned_ids:
            has_access = True

        if has_access:
            sched = ex_dict.get("schedule_type") or "anytime"
            if sched == "scheduled":
                start_dt = None
                end_dt = None
                try:
                    if ex_dict.get("start_time"):
                        start_dt = datetime.fromisoformat(ex_dict["start_time"])
                    if ex_dict.get("end_time"):
                        end_dt = datetime.fromisoformat(ex_dict["end_time"])
                except Exception:
                    pass

                if start_dt and now < start_dt:
                    ex_dict["time_status"] = "upcoming"
                    ex_dict["time_status_label"] = f"Starts {start_dt.strftime('%b %d, %I:%M %p')}"
                elif end_dt and now > end_dt:
                    ex_dict["time_status"] = "expired"
                    ex_dict["time_status_label"] = f"Closed {end_dt.strftime('%b %d, %I:%M %p')}"
                else:
                    ex_dict["time_status"] = "live"
                    ex_dict["time_status_label"] = "Live Now" + (f" (Until {end_dt.strftime('%I:%M %p')})" if end_dt else "")
            else:
                ex_dict["time_status"] = "anytime"
                ex_dict["time_status_label"] = "Available Anytime"

            accessible_exams.append(ex_dict)

    submissions = get_student_submissions(user_id, roll_number)
    return render_template("student_dashboard.html", student=session, submissions=submissions, available_exams=accessible_exams)

@app.route("/api/student/active-exams")
@login_required
def api_student_active_exams():
    user_id = session.get("user_id")
    roll_number = session.get("roll_number")
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT class_name FROM users WHERE id = ?", (user_id,))
    u_row = cursor.fetchone()
    user_class = (u_row["class_name"] or "").strip().lower() if u_row else ""

    cursor.execute("""
        SELECT e.id, e.title, e.exam_code, e.duration_minutes, e.schedule_type, e.start_time, e.end_time, e.access_type, e.assigned_class, e.results_published,
               (SELECT COUNT(*) FROM questions WHERE exam_id = e.id) as question_count,
               (SELECT id FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as active_sub_id,
               (SELECT status FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as active_sub_status,
               (SELECT id FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status NOT IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as completed_sub_id,
               (SELECT percentage FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status NOT IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as completed_pct,
               (SELECT is_published FROM submissions WHERE exam_id = e.id AND (user_id = ? OR (user_id IS NULL AND roll_number = ?)) AND status NOT IN ('in_progress','pause_requested','paused') ORDER BY started_at DESC LIMIT 1) as completed_is_published
        FROM exams e
        WHERE e.is_active = 1
        ORDER BY e.created_at DESC
    """, (user_id, roll_number, user_id, roll_number, user_id, roll_number, user_id, roll_number, user_id, roll_number))
    all_exams = cursor.fetchall()

    cursor.execute("SELECT exam_id FROM exam_assignments WHERE user_id = ?", (user_id,))
    assigned_ids = set(r["exam_id"] for r in cursor.fetchall())
    conn.close()

    result = []
    now = get_current_time()
    for ex in all_exams:
        ex_dict = dict(ex)
        acc_type = ex_dict.get("access_type") or "all"
        has_access = False
        if acc_type == "all":
            has_access = True
        elif acc_type == "class" and user_class and (ex_dict.get("assigned_class", "").strip().lower() == user_class or ex_dict["id"] in assigned_ids):
            has_access = True
        elif ex_dict["id"] in assigned_ids:
            has_access = True

        if has_access:
            sched = ex_dict.get("schedule_type") or "anytime"
            if sched == "scheduled":
                start_dt = None
                end_dt = None
                try:
                    if ex_dict.get("start_time"):
                        start_dt = datetime.fromisoformat(ex_dict["start_time"])
                    if ex_dict.get("end_time"):
                        end_dt = datetime.fromisoformat(ex_dict["end_time"])
                except Exception:
                    pass

                if start_dt and now < start_dt:
                    ex_dict["time_status"] = "upcoming"
                    ex_dict["time_status_label"] = f"Starts {start_dt.strftime('%b %d, %I:%M %p')}"
                elif end_dt and now > end_dt:
                    ex_dict["time_status"] = "expired"
                    ex_dict["time_status_label"] = f"Closed {end_dt.strftime('%b %d, %I:%M %p')}"
                else:
                    ex_dict["time_status"] = "live"
                    ex_dict["time_status_label"] = "Live Now"
            else:
                ex_dict["time_status"] = "anytime"
                ex_dict["time_status_label"] = "Available Anytime"

            result.append(ex_dict)

    return jsonify({"success": True, "exams": result})


@app.route("/student")
def student_join():
    code = request.args.get("code", "")
    if not session.get("user_id"):
        return redirect(url_for("login", role="student", next=f"/student?code={code}" if code else "/student"))
    if session.get("user_role") == "admin":
        return redirect(url_for("tutor_dashboard"))
    return render_template("student_join.html", prefill_code=code, student=session)

@app.route("/student/start", methods=["POST"])
@login_required
def student_start():
    live_user = _get_live_user_account_state(session.get("user_id"))
    if not isinstance(live_user, dict) or not _is_account_active(live_user):
        session.clear()
        flash("Your account is no longer active. Please sign in again.", "danger")
        return redirect(url_for("login"))

    live_role = (live_user.get("role") or "").strip().lower()
    session_role = (session.get("user_role") or "").strip().lower()
    if live_role == "admin":
        if session_role != "admin":
            session.clear()
            flash("Your account role has changed. Please sign in again.", "warning")
            return redirect(url_for("login", role="admin"))
        return redirect(url_for("tutor_dashboard"))
    if live_role != "student":
        session.clear()
        flash("Only student accounts can start an examination.", "danger")
        return redirect(url_for("login"))
    if session_role != "student":
        session.clear()
        flash("Your account role has changed. Please sign in again.", "warning")
        return redirect(url_for("login"))

    exam_code = request.form.get("exam_code", "").strip().upper()
    student_name = (session.get("user_name") or "").strip() or request.form.get("student_name", "").strip()
    session_roll = (session.get("roll_number") or "").strip()
    roll_number = session_roll or request.form.get("roll_number", "").strip()

    if not exam_code or not student_name or not roll_number:
        flash("Please provide Exam Code, Full Name, and Roll Number.", "danger")
        return redirect(url_for("student_join", code=exam_code))

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM exams WHERE exam_code = ? AND is_active = 1", (exam_code,))
    exam = cursor.fetchone()

    if not exam:
        conn.close()
        flash("Invalid Exam Code or Exam is no longer active.", "danger")
        return redirect(url_for("student_join"))

    user_id = session.get("user_id")

    # 1. Access Permission Check
    access_type = exam["access_type"] or "all"
    if access_type != "all":
        cursor.execute("SELECT class_name FROM users WHERE id = ?", (user_id,))
        u_info = cursor.fetchone()
        u_class = (u_info["class_name"] or "").strip().lower() if u_info else ""

        cursor.execute("SELECT id FROM exam_assignments WHERE exam_id = ? AND user_id = ?", (exam["id"], user_id))
        is_assigned = cursor.fetchone() is not None

        has_access = False
        if is_assigned:
            has_access = True
        elif access_type == "class" and exam["assigned_class"] and u_class == exam["assigned_class"].strip().lower():
            has_access = True

        if not has_access:
            conn.close()
            flash("Access Restricted: This exam is only accessible to specific students or classes. Your account has not been granted access.", "danger")
            return redirect(url_for("student_dashboard"))

    # 2. Schedule Timing Check
    schedule_type = exam["schedule_type"] or "anytime"
    if schedule_type == "scheduled":
        now = get_current_time()
        start_time_str = exam["start_time"]
        end_time_str = exam["end_time"]

        if start_time_str:
            try:
                start_dt = datetime.fromisoformat(start_time_str)
                if now < start_dt:
                    conn.close()
                    flash(f"Exam Not Started Yet: This exam is scheduled to open on {start_dt.strftime('%b %d, %Y at %I:%M %p')}. Please return when it begins.", "warning")
                    return redirect(url_for("student_dashboard"))
            except Exception:
                pass

        if end_time_str:
            try:
                end_dt = datetime.fromisoformat(end_time_str)
                if now > end_dt:
                    conn.close()
                    flash(f"Exam Window Closed: This exam expired on {end_dt.strftime('%b %d, %Y at %I:%M %p')}.", "danger")
                    return redirect(url_for("student_dashboard"))
            except Exception:
                pass

    # Check if student already has an in_progress submission for this exam
    # (e.g. they refreshed the page or came back after closing the tab)
    # -> redirect straight to it instead of creating a duplicate.
    # Only match legacy (user_id IS NULL) submissions using the authenticated session roll_number.
    if session_roll:
        cursor.execute("""
            SELECT id FROM submissions
            WHERE exam_id = ? AND (user_id = ? OR (user_id IS NULL AND LOWER(roll_number) = LOWER(?)))
              AND status IN ('in_progress', 'pause_requested', 'paused')
            ORDER BY started_at DESC LIMIT 1
        """, (exam["id"], user_id, session_roll))
    else:
        cursor.execute("""
            SELECT id FROM submissions
            WHERE exam_id = ? AND user_id = ?
              AND status IN ('in_progress', 'pause_requested', 'paused')
            ORDER BY started_at DESC LIMIT 1
        """, (exam["id"], user_id))
    existing = cursor.fetchone()
    if existing:
        conn.close()
        return redirect(url_for("student_exam_room", submission_id=existing["id"]))

    # No active session found — create a new in_progress submission
    # Detect real client IP & Geolocation / VPN risk flags (free-for-dev)
    client_ip = (request.remote_addr or '127.0.0.1').strip()
    if request.headers.get('X-Forwarded-For'):
        client_ip = request.headers.get('X-Forwarded-For').split(',')[0].strip()
    from cloud_services import get_ip_intelligence
    geo_data = get_ip_intelligence(client_ip)
    geo_json = json.dumps(geo_data)
    cursor.execute("""
        INSERT INTO submissions (exam_id, student_name, roll_number, status, started_at, user_id, client_ip, geo_location_json)
        VALUES (?, ?, ?, 'in_progress', CURRENT_TIMESTAMP, ?, ?, ?)
    """, (exam['id'], student_name, roll_number, user_id, client_ip, geo_json))
    submission_id = cursor.lastrowid
    conn.commit()
    conn.close()

    return redirect(url_for("student_exam_room", submission_id=submission_id))

@app.route("/student/exam/<int:submission_id>")
@login_required
def student_exam_room(submission_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT s.*, e.title, e.duration_minutes, e.max_warnings, e.exam_code,
               e.enable_audio_detection, e.enable_video_detection,
               e.enable_fullscreen_enforcement, e.enable_tab_monitoring,
               e.allow_student_copy, e.allow_student_cut, e.allow_student_paste,
               e.enable_dom_integrity_shield,
               e.schedule_type, e.start_time, e.end_time,
               u.profile_photo AS student_profile_photo
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        LEFT JOIN users u ON s.user_id = u.id
        WHERE s.id = ?
    """, (submission_id,))
    submission = cursor.fetchone()

    if not submission:
        conn.close()
        return "Exam session not found", 404

    # Ownership check for students
    if session.get("user_role") == "student":
        sub_uid = submission["user_id"]
        sub_roll = submission["roll_number"]
        curr_uid = session.get("user_id")
        curr_roll = session.get("roll_number")
        if (sub_uid and sub_uid != curr_uid) or (not sub_uid and sub_roll != curr_roll):
            conn.close()
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
            record_security_event(
                event_type="authorization.idor_attempt",
                severity="HIGH",
                event_category="authorization",
                actor_id=curr_uid,
                actor_role="student",
                target_resource="submission",
                target_resource_id=str(submission_id),
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint=request.path,
                details={"target_owner_uid": sub_uid, "reason": "Student attempted to access another candidate's exam session"}
            )
            flash("Access Restricted: You can only access your own exam session.", "danger")
            return redirect(url_for("student_dashboard"))

    if submission["status"] in ["submitted", "terminated"]:
        conn.close()
        return redirect(url_for("exam_result", submission_id=submission_id))

    # Check if the scheduled exam window has already ended
    if submission["schedule_type"] == "scheduled" and submission["end_time"]:
        try:
            end_dt = datetime.fromisoformat(str(submission["end_time"]))
            if get_current_time() > end_dt:
                # Window expired — auto-finalize submission if still in_progress
                if submission["status"] == "in_progress":
                    cursor.execute("""
                        UPDATE submissions
                        SET status = 'submitted', submitted_at = CURRENT_TIMESTAMP
                        WHERE id = ?
                    """, (submission_id,))
                    conn.commit()
                conn.close()
                flash("The scheduled time window for this exam has ended. The exam is now closed.", "warning")
                return redirect(url_for("student_dashboard"))
        except Exception:
            pass

    # If paused or awaiting tutor approval, show a waiting screen instead of the exam
    if submission["status"] in ["paused", "pause_requested"]:
        conn.close()
        return render_template(
            "exam_paused.html",
            submission=submission,
        )

    cursor.execute("SELECT id, question_text, question_type, options_json, points, figure_svg, figure_url, is_honeypot, honeypot_signature, honeypot_perturbation_type FROM questions WHERE exam_id = ? ORDER BY id ASC", (submission["exam_id"],))
    raw_questions = cursor.fetchall()
    conn.close()

    # Forensic canary payload unique to this student and submission
    student_uid = submission["user_id"] if submission["user_id"] is not None else 0
    canary_token = f"CANARY-U{student_uid}-S{submission['id']}"

    # Deterministic personalized question order per student (Pseudo-Random Seed derived from submission & student ID)
    # Ensures consistent order on page refresh, but different order across different examinees!
    import hashlib
    seed_val = int(hashlib.sha256(f"{submission['exam_id']}-{submission['id']}-{student_uid}".encode()).hexdigest(), 16) % 10000000
    rng = random.Random(seed_val)

    questions = []
    for q in raw_questions:
        q_dict = dict(q)
        q_dict["options"] = json.loads(q["options_json"]) if q["options_json"] else []
        # Silently embed invisible zero-width watermark into question text
        original_text = q_dict["question_text"]
        q_dict["clean_question_text"] = original_text
        q_dict["question_text"] = encode_canary_watermark(original_text, canary_token)
        questions.append(q_dict)

    # Preserve strictly defined tutor question order (Chronological order)
    # Do not randomize question order so Section A, Section B, OR questions and numbering remain identical for all students.

    # Restore saved progress (answers, timer, current question index) for page-refresh recovery
    saved_progress = None
    saved_time_remaining = None
    saved_question_index = 0
    if submission["status"] == "in_progress":
        if submission["progress_answers_json"]:
            saved_progress = submission["progress_answers_json"]
        if submission["time_remaining_seconds"] is not None:
            saved_time_remaining = int(submission["time_remaining_seconds"])
        if submission["current_question_index"] is not None:
            saved_question_index = int(submission["current_question_index"])

    return render_template(
        "student_exam.html",
        submission=submission,
        questions=questions,
        saved_progress=saved_progress,
        saved_time_remaining=saved_time_remaining,
        saved_question_index=saved_question_index,
    )

@app.route("/api/submission/<int:submission_id>/violation", methods=["POST"])
@login_required
def api_log_violation(submission_id):
    """
    Called by anti-cheating JS engine when a violation occurs:
    e.g. tab_switch, blur, fullscreen_exit, devtools, copy_paste.
    Increments warning counter. If warnings >= max_warnings, terminates exam immediately.
    """
    data = request.get_json() or {}
    violation_type = (data.get("type") or "").strip()
    if not violation_type or violation_type not in SECURITY_EVENT_CLASSIFICATION:
        return jsonify({"success": False, "error": f"Invalid or unrecognized security event type: {violation_type}"}), 400

    raw_details = data.get("details", "")
    details = str(raw_details)[:500] if raw_details else ""
    client_ip = (request.remote_addr or "127.0.0.1").strip()
    if request.headers.get("X-Forwarded-For"):
        forwarded = request.headers.get("X-Forwarded-For").split(",")[0].strip()
        if forwarded:
            client_ip = forwarded

    # DoS Anti-Flood Protection: Throttle identical burst events from rapid script loops
    rate_key = f"{client_ip}:violation:{submission_id}"
    now_ts = time.time()
    with _rate_limit_lock:
        last_call = _api_last_request.get(rate_key, 0)
        # Block if under 350ms from last strike
        if now_ts - last_call < 0.35:
            return jsonify({"status": "throttled", "ignored": True}), 429
        _api_last_request[rate_key] = now_ts

    sec_meta = classify_security_event(violation_type)
    event_code = sec_meta.get("code", "SEC-ALERT")
    severity = sec_meta.get("severity", "WARNING")

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT s.*, e.max_warnings, e.id as exam_id,
               e.enable_fullscreen_enforcement, e.enable_tab_monitoring,
               e.allow_student_copy, e.allow_student_cut, e.allow_student_paste,
               e.enable_dom_integrity_shield
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    submission = cursor.fetchone()

    if not submission or submission["status"] != "in_progress":
        conn.close()
        return jsonify({"terminated": True, "reason": "Exam is already closed or invalid"})

    # Student ownership check: prevents tampering with other candidates' exams
    if session.get("user_role") == "student" and submission["user_id"] != session.get("user_id"):
        conn.close()
        return jsonify({"success": False, "terminated": False, "error": "Access denied."}), 403

    # Check whether the tutor's policy allows this action without issuing a warning strike
    is_warning_strike = True
    if violation_type == "clipboard_copy" and row_get(submission, "allow_student_copy") == 1:
        is_warning_strike = False
        severity = "INFO"
    elif violation_type == "clipboard_cut" and row_get(submission, "allow_student_cut") == 1:
        is_warning_strike = False
        severity = "INFO"
    elif violation_type == "clipboard_paste" and row_get(submission, "allow_student_paste") == 1:
        is_warning_strike = False
        severity = "INFO"
    elif violation_type == "fullscreen_exit" and row_get(submission, "enable_fullscreen_enforcement") == 0:
        is_warning_strike = False
        severity = "INFO"
    elif violation_type in ("tab_switch", "window_blur") and row_get(submission, "enable_tab_monitoring") == 0:
        is_warning_strike = False
        severity = "INFO"
    elif violation_type in ("extension_tamper", "dom_mutation_detected") and row_get(submission, "enable_dom_integrity_shield") == 0:
        is_warning_strike = False
        severity = "INFO"
    elif severity == "INFO":
        is_warning_strike = False

    # Process and save Forensic Incident Webcam Snapshot if provided
    raw_snapshot = data.get("snapshot") or ""
    snapshot_url = ""
    if raw_snapshot and "base64," in raw_snapshot:
        try:
            b64_content = raw_snapshot.split("base64,")[1]
            snap_bytes = base64.b64decode(b64_content)
            snap_filename = f"snap_sub{submission_id}_{int(time.time())}_{secrets.token_hex(4)}.jpg"
            snap_dir = os.path.join(os.path.dirname(__file__), "static", "forensic_snapshots")
            os.makedirs(snap_dir, exist_ok=True)
            with open(os.path.join(snap_dir, snap_filename), "wb") as sf:
                sf.write(snap_bytes)
            save_persistent_asset(f"forensic_snapshots/{snap_filename}", "image/jpeg", snap_bytes)
            is_cloud_snap, cloud_snap_url = upload_image_to_cloud(snap_bytes, folder="examguard/forensic_snapshots", public_id=snap_filename.rsplit('.', 1)[0])
            snapshot_url = cloud_snap_url if is_cloud_snap else f"/static/forensic_snapshots/{snap_filename}"
        except Exception as snap_err:
            print(f"Forensic snapshot save error: {snap_err}")

    # Insert violation log with SIEM classification and forensic snapshot
    cursor.execute("""
        INSERT INTO violations (submission_id, violation_type, details, severity, event_code, snapshot_url)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (submission_id, violation_type, details, severity, event_code, snapshot_url))

    current_warnings = int(row_get(submission, "warnings_count", 0) or 0)
    new_warnings = current_warnings + (1 if is_warning_strike else 0)
    max_allowed = int(row_get(submission, "max_warnings", 3) or 3)

    is_terminated = False
    termination_reason = None

    if is_warning_strike and new_warnings >= max_allowed:
        is_terminated = True
        termination_reason = f"Exceeded maximum allowed anti-cheating warnings ({new_warnings}/{max_allowed} strikes). Violation: {violation_type.replace('_', ' ').title()}"

        # Calculate cryptographic integrity token for the terminated record
        terminated_answers = row_get(submission, "answers_json")
        if not terminated_answers or terminated_answers == "{}":
            terminated_answers = row_get(submission, "progress_answers_json") or "{}"
        term_hash = generate_submission_integrity_hash(
            submission_id, submission["roll_number"],
            row_get(submission, "score", 0.0) or 0.0, row_get(submission, "total_points", 0.0) or 0.0,
            new_warnings, "terminated", terminated_answers
        )

        # Save any partially-answered questions (from progress_answers_json) into answers_json
        cursor.execute("""
            UPDATE submissions
            SET warnings_count = ?, status = 'terminated', termination_reason = ?, submitted_at = CURRENT_TIMESTAMP,
                client_ip = ?, integrity_hash = ?,
                answers_json = COALESCE(
                    CASE WHEN (answers_json IS NULL OR answers_json = '' OR answers_json = '{}')
                         THEN progress_answers_json
                         ELSE answers_json
                    END,
                    '{}'
                )
            WHERE id = ?
        """, (new_warnings, termination_reason, client_ip, term_hash, submission_id))
    else:
        cursor.execute("UPDATE submissions SET warnings_count = ?, client_ip = ? WHERE id = ?", (new_warnings, client_ip, submission_id))

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "warnings_count": new_warnings,
        "max_warnings": max_allowed,
        "is_terminated": is_terminated,
        "reason": termination_reason
    })

@app.route("/api/submission/<int:submission_id>/submit", methods=["POST"])
@login_required
def api_submit_exam(submission_id):
    """Calculates final score, records completion, and computes cryptographic integrity hash."""
    data = request.get_json() or {}
    answers = data.get("answers", {})  # {str(question_id): selected_answer}
    client_ip = (request.remote_addr or "127.0.0.1").strip()
    if request.headers.get("X-Forwarded-For"):
        forwarded = request.headers.get("X-Forwarded-For").split(",")[0].strip()
        if forwarded:
            client_ip = forwarded

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT s.*, e.duration_minutes
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    submission = cursor.fetchone()

    if not submission or submission["status"] not in ["in_progress"]:
        conn.close()
        return jsonify({"success": False, "error": "Submission is already finalized."})

    # Student ownership check: prevents unauthorized submission of other candidates' exams
    if session.get("user_role") == "student" and submission["user_id"] != session.get("user_id"):
        conn.close()
        return jsonify({"success": False, "error": "Access denied."}), 403

    cursor.execute("SELECT * FROM questions WHERE exam_id = ? ORDER BY id ASC", (submission["exam_id"],))
    questions = cursor.fetchall()

    manual_eval = json.loads(submission["manual_evaluation_json"]) if submission["manual_evaluation_json"] else {}
    total_score, total_points, percentage = compute_submission_score_with_or(
        questions, answers, manual_eval
    )

    # Evaluate Honeypot Traps & Canary Signatures across submitted answers
    honeypot_triggers = []
    for q in questions:
        q_id_str = str(q["id"])
        ans_raw = answers.get(q_id_str)
        submitted_text = ""
        if isinstance(ans_raw, dict):
            submitted_text = (ans_raw.get("text") or "").strip()
        elif isinstance(ans_raw, str):
            submitted_text = ans_raw.strip()

        # 1. Check if Honeypot decoy signature was produced by student (from ChatGPT or leaked solution)
        is_hp = row_get(q, "is_honeypot")
        if is_hp in [1, True, "1"]:
            sig = (row_get(q, "honeypot_signature") or "").strip().lower()
            if sig and sig in submitted_text.lower():
                honeypot_triggers.append(f"Q{q['id']} signature match: '{sig}'")

        # 2. Check if student answer text still contains an invisible steganographic canary
        leaked_canary = decode_canary_watermark(submitted_text)
        if leaked_canary:
            honeypot_triggers.append(f"Q{q['id']} canary watermark loopback: {leaked_canary}")

    honeypot_snared = 1 if honeypot_triggers else 0
    honeypot_details = " | ".join(honeypot_triggers)

    # If honeypot trap triggered, log a CRITICAL forensic incident
    if honeypot_snared:
        cursor.execute("""
            INSERT INTO violations (submission_id, violation_type, details, severity, event_code)
            VALUES (?, 'HONEYPOT_LEAK_CONFIRMED', ?, 'CRITICAL', 'SEC-007')
        """, (submission_id, f"Forensic honeypot signature match: {honeypot_details}"))

    # Generate cryptographic SHA-256 HMAC for submission integrity & tamper detection
    integrity_token = generate_submission_integrity_hash(
        submission_id,
        submission["roll_number"],
        total_score,
        total_points,
        row_get(submission, "warnings_count", 0) or 0,
        'submitted',
        json.dumps(answers)
    )

    cursor.execute("""
        UPDATE submissions
        SET answers_json = ?, score = ?, total_points = ?, percentage = ?, status = 'submitted',
            submitted_at = CURRENT_TIMESTAMP, client_ip = ?, integrity_hash = ?,
            honeypot_snared = ?, honeypot_details = ?, is_published = 0
        WHERE id = ?
    """, (json.dumps(answers), total_score, total_points, round(percentage, 1), client_ip, integrity_token, honeypot_snared, honeypot_details, submission_id))

    conn.commit()
    conn.close()

    # Persist the queued state before starting background evaluation.
    queue_conn = get_connection()
    queue_cursor = queue_conn.cursor()
    queue_cursor.execute("""
        UPDATE submissions
        SET evaluation_status = 'queued', evaluation_progress = 0,
            evaluation_total_questions = ?, evaluation_error = ''
        WHERE id = ?
    """, (len(questions), submission_id))
    queue_conn.commit()
    queue_conn.close()

    # Existing execution remains asynchronous; status and failures are now persisted.
    threading.Thread(target=_run_submission_evaluation, args=(submission_id,), daemon=True).start()

    return jsonify({"success": True, "submission_id": submission_id, "integrity_hash": integrity_token})


# ---------------------------------------------------------------------------
# Exam Progress Auto-Save (called every 30 s by the exam front-end)
# ---------------------------------------------------------------------------
@app.route("/api/submission/<int:submission_id>/save-progress", methods=["POST"])
@login_required
def api_save_progress(submission_id):
    """Auto-saves the student's current answers + timer so the page can recover after a refresh.
    Accepts both JSON (fetch) and raw Blob (navigator.sendBeacon) payloads.
    """
    # navigator.sendBeacon sends Content-Type: application/octet-stream or text/plain
    content_type = request.content_type or ""
    if "application/json" in content_type:
        data = request.get_json(silent=True) or {}
    else:
        # sendBeacon sends raw bytes — decode and parse manually
        try:
            data = json.loads(request.get_data(as_text=True))
        except Exception:
            data = {}

    answers_json = json.dumps(data.get("answers", {}))
    time_remaining = data.get("time_remaining_seconds")
    current_q_index = data.get("current_question_index", 0)

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, status, user_id FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()

    if not sub or sub["status"] not in ("in_progress",):
        conn.close()
        return jsonify({"success": False, "error": "Submission not active."})

    # Basic ownership guard
    if session.get("user_role") == "student" and sub["user_id"] != session.get("user_id"):
        conn.close()
        return jsonify({"success": False, "error": "Access denied."})

    cursor.execute("""
        UPDATE submissions
        SET progress_answers_json = ?,
            time_remaining_seconds = ?,
            current_question_index = ?
        WHERE id = ?
    """, (answers_json, time_remaining, current_q_index, submission_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True})


# ---------------------------------------------------------------------------
# Student Pause Request
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Verify Paper / Desk Workspace Setup
# ---------------------------------------------------------------------------
@app.route("/api/submission/<int:submission_id>/verify-desk-setup", methods=["POST"])
@login_required
def api_verify_desk_setup(submission_id):
    """Persists that the student has completed Paper / Desk Workspace Setup for this exam attempt."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, status, user_id FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()

    if not sub or sub["status"] not in ("in_progress",):
        conn.close()
        return jsonify({"success": False, "error": "Submission not active."}), 400

    if session.get("user_role") == "student" and sub["user_id"] != session.get("user_id"):
        conn.close()
        return jsonify({"success": False, "error": "Access denied."}), 403

    cursor.execute("""
        UPDATE submissions
        SET is_desk_setup_verified = 1
        WHERE id = ?
    """, (submission_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "is_desk_setup_verified": 1})

@app.route("/api/submission/<int:submission_id>/request-pause", methods=["POST"])
@login_required
def api_request_pause(submission_id):
    """
    Student asks to pause their exam. Saves current progress and marks
    status='pause_requested'. The tutor must approve to fully pause or allow resume.
    Scheduled exams will NOT allow the student to self-resume — tutor approval is required.
    """
    data = request.get_json() or {}
    reason = (data.get("reason") or "Student requested a pause.").strip()[:500]
    answers_json = json.dumps(data.get("answers", {}))
    time_remaining = data.get("time_remaining_seconds")
    current_q_index = data.get("current_question_index", 0)

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.*, e.schedule_type
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    sub = cursor.fetchone()

    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."})

    if sub["status"] not in ("in_progress", "paused"):
        conn.close()
        return jsonify({"success": False, "error": f"Cannot pause or request resume for exam with status '{sub['status']}'."})

    if session.get("user_role") == "student" and sub["user_id"] != session.get("user_id"):
        conn.close()
        return jsonify({"success": False, "error": "Access denied."})

    # If already paused and requesting to resume:
    if sub["status"] == "paused":
        cursor.execute("""
            UPDATE submissions
            SET status = 'pause_requested',
                pause_requested_at = CURRENT_TIMESTAMP,
                pause_reason = ?
            WHERE id = ?
        """, (reason, submission_id))
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": "Resume request sent to the tutor. Please wait for approval."})

    cursor.execute("""
        UPDATE submissions
        SET status = 'pause_requested',
            progress_answers_json = ?,
            time_remaining_seconds = ?,
            current_question_index = ?,
            pause_requested_at = CURRENT_TIMESTAMP,
            pause_reason = ?
        WHERE id = ?
    """, (answers_json, time_remaining, current_q_index, reason, submission_id))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Pause request sent to the tutor. Please wait for approval."})


# ---------------------------------------------------------------------------
# Student polls pause/resume status
# ---------------------------------------------------------------------------
@app.route("/api/submission/<int:submission_id>/pause-status", methods=["GET"])
@login_required
def api_pause_status(submission_id):
    """
    Front-end polls this every 10 s while waiting for tutor to approve/reject the pause.
    Returns current status and, on approval, the saved time & answers so the student can resume.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, status, time_remaining_seconds, progress_answers_json, current_question_index, user_id
        FROM submissions WHERE id = ?
    """, (submission_id,))
    sub = cursor.fetchone()
    conn.close()

    if not sub:
        return jsonify({"success": False, "error": "Not found."})

    if session.get("user_role") == "student" and sub["user_id"] != session.get("user_id"):
        return jsonify({"success": False, "error": "Access denied."})

    return jsonify({
        "success": True,
        "status": sub["status"],
        "time_remaining_seconds": sub["time_remaining_seconds"],
        "current_question_index": sub["current_question_index"] or 0,
        "progress_answers_json": sub["progress_answers_json"] or "{}",
    })


# ---------------------------------------------------------------------------
# Tutor approves or rejects a pause/resume request
# ---------------------------------------------------------------------------
@app.route("/api/tutor/submission/<int:submission_id>/manage-pause", methods=["POST"])
@admin_required
def api_manage_pause(submission_id):
    """
    Tutor can:
      action='approve_pause'  → status becomes 'paused'  (timer frozen, student locked out)
      action='approve_resume' → status returns to 'in_progress' (student can re-enter)
      action='reject_pause'   → status returns to 'in_progress' (deny the student's request)
    """
    data = request.get_json() or {}
    action = data.get("action", "")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, exam_id, user_id, status FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()

    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."})

    current_status = sub["status"]

    if action == "approve_pause":
        if current_status != "pause_requested":
            conn.close()
            return jsonify({"success": False, "error": "No pending pause request."})
        cursor.execute("UPDATE submissions SET status = 'paused' WHERE id = ?", (submission_id,))
        publish_student_sync_event(
            event_type="pause_approved",
            target_student_id=sub["user_id"],
            exam_id=sub["exam_id"],
            submission_id=submission_id,
            payload={"action": "approve_pause", "status": "paused"},
            conn=conn
        )
        msg = "Exam paused. The student cannot continue until you approve their resume request."

    elif action == "approve_resume":
        if current_status not in ("paused", "pause_requested"):
            conn.close()
            return jsonify({"success": False, "error": "Submission is not in a paused state."})
        cursor.execute("""
            UPDATE submissions
            SET status = 'in_progress', pause_requested_at = NULL, pause_reason = NULL
            WHERE id = ?
        """, (submission_id,))
        publish_student_sync_event(
            event_type="pause_approved",
            target_student_id=sub["user_id"],
            exam_id=sub["exam_id"],
            submission_id=submission_id,
            payload={"action": "approve_resume", "status": "in_progress"},
            conn=conn
        )
        msg = "Resume approved. The student can now re-enter and continue the exam."

    elif action == "reject_pause":
        if current_status != "pause_requested":
            conn.close()
            return jsonify({"success": False, "error": "No pending pause request to reject."})
        cursor.execute("""
            UPDATE submissions
            SET status = 'in_progress', pause_requested_at = NULL, pause_reason = NULL
            WHERE id = ?
        """, (submission_id,))
        publish_student_sync_event(
            event_type="pause_rejected",
            target_student_id=sub["user_id"],
            exam_id=sub["exam_id"],
            submission_id=submission_id,
            payload={"action": "reject_pause", "status": "in_progress"},
            conn=conn
        )
        msg = "Pause request rejected. The student's exam timer continues."

    else:
        conn.close()
        return jsonify({"success": False, "error": f"Unknown action '{action}'."})

    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": msg})


@app.route("/api/student/submit-request", methods=["POST"])
@login_required
def api_student_submit_request():
    """Student submits a general assistance, special permission, or other request."""
    user_id = session.get("user_id")
    if session.get("user_role") != "student":
        return jsonify({"success": False, "error": "Only students can submit requests."}), 403

    data = request.get_json(silent=True) or request.form
    request_type = (data.get("request_type") or "other").strip()
    reason = (data.get("reason") or "").strip()
    exam_id = data.get("exam_id")
    submission_id = data.get("submission_id")

    if not reason:
        return jsonify({"success": False, "error": "Please provide a reason or description for your request."}), 400

    if request_type not in ("device_switch", "exam_assistance", "special_permission", "other"):
        request_type = "other"

    conn = get_connection()
    cursor = conn.cursor()

    # Prevent duplicate pending request with same type for this student
    cursor.execute("""
        SELECT id FROM device_switch_requests
        WHERE student_id = ? AND request_type = ? AND status = 'pending'
    """, (user_id, request_type))
    existing = cursor.fetchone()
    if existing:
        conn.close()
        return jsonify({
            "success": True,
            "request_id": existing["id"],
            "status": "pending",
            "message": "You already have a pending request of this type under review."
        })

    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
    user_agent = request.headers.get("User-Agent", "")[:250]

    cursor.execute("""
        INSERT INTO device_switch_requests (student_id, exam_id, submission_id, request_type, reason, status, client_ip, user_agent)
        VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
    """, (user_id, exam_id or None, submission_id or None, request_type, reason, client_ip, user_agent))
    req_id = cursor.lastrowid

    # If linked to a submission, create alert in proctor_messages
    if submission_id:
        try:
            cursor.execute("""
                INSERT INTO proctor_messages (submission_id, sender_id, message_text, severity, is_read)
                VALUES (?, ?, ?, 'warning', 0)
            """, (submission_id, user_id, f"Student request ({request_type}): {reason[:120]}"))
        except Exception:
            pass

    conn.commit()
    conn.close()
    return jsonify({
        "success": True,
        "request_id": req_id,
        "status": "pending",
        "message": "Your request has been submitted to your instructors."
    })


@app.route("/api/tutor/student-requests", methods=["GET"])
@admin_required
def api_tutor_get_student_requests():
    """Real-time polling endpoint returning all student requests and pending count for admin dashboard."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT r.*,
               u.full_name as student_name, u.username, u.roll_number,
               e.title as exam_title,
               res_u.full_name as resolved_by_name
        FROM device_switch_requests r
        JOIN users u ON r.student_id = u.id
        LEFT JOIN exams e ON r.exam_id = e.id
        LEFT JOIN users res_u ON r.resolved_by = res_u.id
        ORDER BY r.created_at DESC
        LIMIT 100
    """)
    requests_list = [dict(r) for r in cursor.fetchall()]
    pending_count = sum(1 for req in requests_list if req.get('status') == 'pending')
    conn.close()

    return jsonify({
        "success": True,
        "pending_count": pending_count,
        "requests": requests_list
    })


@app.route("/api/admin/security/incidents", methods=["GET"])
@admin_required
def api_admin_get_security_incidents():
    """Returns recent security incidents and live metrics for the SOC dashboard."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT i.*, u.full_name as actor_name, u.roll_number as actor_roll
        FROM security_incidents i
        LEFT JOIN users u ON i.primary_actor_id = u.id
        ORDER BY i.created_at DESC
        LIMIT 50
    """)
    incidents = [dict(r) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT e.*, u.full_name as actor_name, u.roll_number as actor_roll
        FROM security_events e
        LEFT JOIN users u ON e.actor_id = u.id
        ORDER BY e.timestamp DESC
        LIMIT 50
    """)
    events = [dict(r) for r in cursor.fetchall()]
    conn.close()

    crit_cnt = sum(1 for inc in incidents if (inc.get("severity") or "").upper() == "CRITICAL")
    high_cnt = sum(1 for inc in incidents if (inc.get("severity") or "").upper() == "HIGH")
    open_cnt = sum(1 for inc in incidents if (inc.get("status") or "").upper() in ("OPEN", "INVESTIGATING"))
    res_cnt = sum(1 for inc in incidents if (inc.get("status") or "").upper() in ("RESOLVED", "FALSE_POSITIVE"))

    return jsonify({
        "success": True,
        "incidents": incidents,
        "events": events,
        "stats": {
            "total_incidents": len(incidents),
            "critical_count": crit_cnt,
            "high_count": high_cnt,
            "open_count": open_cnt,
            "resolved_count": res_cnt,
            "total_events": len(events)
        }
    })


@app.route("/api/admin/security/incident/<incident_id>", methods=["GET"])
@admin_required
def api_admin_get_incident_detail(incident_id):
    """
    Retrieves full unified incident investigation dossier:
    - Incident details, notes, and audit history.
    - Correlated security events and entity relationships.
    - Related security recommendations and review decisions.
    - Historical risk transitions from risk_audit_log.
    - Unified chronological investigation timeline.
    """
    try:
        from security import get_unified_incident_intelligence
        intel = get_unified_incident_intelligence(incident_id)
        if not intel:
            return jsonify({"success": False, "error": f"Incident '{incident_id}' not found."}), 404
        return jsonify(intel)
    except Exception as e:
        logger.error("Error in api_admin_get_incident_detail for %s: %s", incident_id, e)
        return jsonify({"success": False, "error": "Failed to assemble unified incident intelligence."}), 500


@app.route("/api/admin/security/incident/<incident_id>/status", methods=["POST"])
@admin_required
def api_admin_update_incident_status(incident_id):
    """Updates incident status with validation and audit logging."""
    data = request.get_json(silent=True) or request.form
    new_status = data.get("status")
    notes = data.get("notes") or ""

    if not new_status:
        return jsonify({"success": False, "error": "Target status is required."}), 400

    actor_id = session.get("user_id")
    actor_name = session.get("user_name") or session.get("username") or "Admin"

    ok, msg = transition_incident_status(
        incident_id=incident_id,
        new_status=new_status,
        actor_id=actor_id,
        actor_name=actor_name,
        notes=notes
    )
    if not ok:
        return jsonify({"success": False, "error": msg}), 400
    return jsonify({"success": True, "message": msg})


@app.route("/api/admin/security/incident/<incident_id>/note", methods=["POST"])
@admin_required
def api_admin_add_incident_note(incident_id):
    """Appends an immutable investigation note to a security incident."""
    data = request.get_json(silent=True) or request.form
    note_text = (data.get("note") or "").strip()

    if not note_text:
        return jsonify({"success": False, "error": "Note text cannot be empty."}), 400

    actor_id = session.get("user_id") or 0
    actor_name = session.get("user_name") or session.get("username") or "Admin"

    ok = add_incident_note(
        incident_id=incident_id,
        author_id=actor_id,
        author_name=actor_name,
        note_text=note_text
    )
    if not ok:
        return jsonify({"success": False, "error": "Failed to add investigation note."}), 500
    return jsonify({"success": True, "message": "Investigation note recorded."})


@app.route("/api/admin/security/recommendation/<recommendation_id>/review", methods=["POST"])
@admin_required
def api_admin_review_security_recommendation(recommendation_id):
    """
    Authorized Administrator Review endpoint for Adaptive Security Recommendations.
    Enforces:
    - @admin_required authentication & role gating.
    - CSRF protection via synchronizer token.
    - Server-side derived reviewer identity from session (cannot be spoofed in payload).
    - Status transitions exclusively to APPROVED, REJECTED, or DISMISSED.
    - Execution notes sanitization.
    """
    data = request.get_json(silent=True) or request.form
    action = (data.get("action") or "").strip().upper()
    notes = (data.get("notes") or "").strip()

    if not action:
        return jsonify({"success": False, "error": "Review action ('APPROVED', 'REJECTED', 'DISMISSED') is required."}), 400

    if action not in ("APPROVED", "REJECTED", "DISMISSED"):
        return jsonify({"success": False, "error": f"Invalid review action '{action}'. Must be APPROVED, REJECTED, or DISMISSED."}), 400

    reviewer_id = session.get("user_id")
    reviewer_role = session.get("user_role")

    if not reviewer_id or reviewer_role != "admin":
        return jsonify({"success": False, "error": "Unauthorized: Only authenticated administrators can review recommendations."}), 403

    ok, msg = review_security_recommendation(
        recommendation_id=recommendation_id,
        action=action,
        reviewer_id=reviewer_id,
        reviewer_role=reviewer_role,
        notes=notes
    )

    if not ok:
        return jsonify({"success": False, "error": msg}), 400

    return jsonify({"success": True, "message": msg})


# --- PHASE 4 STEP 4.1: SOC DASHBOARD BACKEND APIS ---

@app.route("/api/admin/security/overview", methods=["GET"])
@admin_required
def api_admin_security_overview():
    """
    SOC Overview Metrics:
    Returns high-level statistics across security events, incidents, recommendations,
    and risk distribution without loading all event details into memory.
    """
    try:
        conn = get_connection()
        cursor = conn.cursor()

        # 1. Total security events count
        cursor.execute("SELECT COUNT(*) as cnt FROM security_events")
        row = cursor.fetchone()
        total_events = row["cnt"] if row else 0

        # 2. Incident status and severity breakdowns
        cursor.execute("""
            SELECT status, severity, COUNT(*) as cnt
            FROM security_incidents
            GROUP BY status, severity
        """)
        inc_rows = cursor.fetchall()

        open_incidents = 0
        investigating_incidents = 0
        critical_incidents = 0
        high_risk_incidents = 0
        resolved_incidents = 0

        for r in inc_rows:
            st = (r["status"] or "").upper()
            sev = (r["severity"] or "").upper()
            cnt = r["cnt"]

            if st == "OPEN":
                open_incidents += cnt
            elif st == "INVESTIGATING":
                investigating_incidents += cnt
            elif st in ("RESOLVED", "FALSE_POSITIVE"):
                resolved_incidents += cnt

            if sev == "CRITICAL" and st not in ("RESOLVED", "FALSE_POSITIVE"):
                critical_incidents += cnt
            elif sev == "HIGH" and st not in ("RESOLVED", "FALSE_POSITIVE"):
                high_risk_incidents += cnt

        # 3. Pending recommendations count and distribution
        cursor.execute("""
            SELECT recommended_action, COUNT(*) as cnt
            FROM security_recommendations
            WHERE status = 'PENDING_REVIEW'
            GROUP BY recommended_action
        """)
        rec_rows = cursor.fetchall()
        pending_recommendations = sum(r["cnt"] for r in rec_rows)
        pending_by_action = {r["recommended_action"]: r["cnt"] for r in rec_rows}

        # 4. Canonical Risk distribution based on active incidents (LOW: 0-19, MEDIUM: 20-44, HIGH: 45-74, CRITICAL: 75-100)
        cursor.execute("""
            SELECT
                SUM(CASE WHEN risk_score < 20 THEN 1 ELSE 0 END) as low_cnt,
                SUM(CASE WHEN risk_score >= 20 AND risk_score < 45 THEN 1 ELSE 0 END) as med_cnt,
                SUM(CASE WHEN risk_score >= 45 AND risk_score < 75 THEN 1 ELSE 0 END) as high_cnt,
                SUM(CASE WHEN risk_score >= 75 THEN 1 ELSE 0 END) as crit_cnt
            FROM security_incidents
            WHERE status IN ('OPEN', 'INVESTIGATING')
        """)
        dist_row = cursor.fetchone()
        risk_distribution = {
            "low": (dist_row["low_cnt"] or 0) if dist_row else 0,
            "medium": (dist_row["med_cnt"] or 0) if dist_row else 0,
            "high": (dist_row["high_cnt"] or 0) if dist_row else 0,
            "critical": (dist_row["crit_cnt"] or 0) if dist_row else 0,
        }

        # 5. Recent security activity (last 10 events, sensitive data sanitized and session tokens anonymized)
        cursor.execute("""
            SELECT id, event_id, event_type, severity, actor_id, actor_role,
                   target_resource, target_resource_id, timestamp
            FROM security_events
            ORDER BY timestamp DESC, id DESC
            LIMIT 10
        """)
        raw_recent = [dict(r) for r in cursor.fetchall()]
        recent_activity = []
        for act in raw_recent:
            if (act.get("target_resource") or "").lower() == "session":
                act["target_resource_id"] = anonymize_session_identifier(act.get("target_resource_id"))
            recent_activity.append(act)

        conn.close()

        return jsonify({
            "success": True,
            "overview": {
                "total_security_events": total_events,
                "open_incidents": open_incidents,
                "investigating_incidents": investigating_incidents,
                "critical_incidents": critical_incidents,
                "high_risk_incidents": high_risk_incidents,
                "resolved_incidents": resolved_incidents,
                "pending_recommendations": pending_recommendations,
                "pending_recommendations_by_action": pending_by_action,
                "risk_distribution": risk_distribution,
                "recent_activity": recent_activity,
            }
        })
    except Exception as e:
        logger.error("Error in api_admin_security_overview: %s", e)
        return jsonify({"success": False, "error": "Failed to retrieve security overview metrics."}), 500


@app.route("/api/admin/security/events", methods=["GET"])
@admin_required
def api_admin_security_events():
    """
    Paginated & Filterable Security Events API.
    Supports:
    - page, per_page (capped at 100)
    - severity (INFO, LOW, MEDIUM, HIGH, CRITICAL)
    - event_type
    - actor_id
    - start_date, end_date (ISO format YYYY-MM-DD or full timestamp)
    - search (matches event_type, endpoint, source_ip)
    Data Minimization:
    - Redacts passwords, tokens, cookies, and clipboard contents.
    """
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(100, max(1, int(request.args.get("per_page", 25))))
        offset = (page - 1) * per_page

        severity = (request.args.get("severity") or "").strip().upper()
        event_type = (request.args.get("event_type") or "").strip()
        actor_id_param = (request.args.get("actor_id") or "").strip()
        start_date = (request.args.get("start_date") or "").strip()
        end_date = (request.args.get("end_date") or "").strip()
        search = (request.args.get("search") or "").strip()

        where_clauses = []
        params = []

        if severity:
            where_clauses.append("severity = ?")
            params.append(severity[:16])

        if event_type:
            where_clauses.append("event_type = ?")
            params.append(event_type[:64])

        if actor_id_param:
            try:
                where_clauses.append("actor_id = ?")
                params.append(int(actor_id_param))
            except ValueError:
                return jsonify({"success": False, "error": "Invalid actor_id parameter."}), 400

        if start_date:
            where_clauses.append("timestamp >= ?")
            params.append(start_date[:32])

        if end_date:
            where_clauses.append("timestamp <= ?")
            params.append(end_date[:32])

        if search:
            where_clauses.append("(event_type LIKE ? OR endpoint LIKE ? OR source_ip LIKE ?)")
            wildcard = f"%{search[:64]}%"
            params.extend([wildcard, wildcard, wildcard])

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        conn = get_connection()
        cursor = conn.cursor()

        # Total count query
        cursor.execute(f"SELECT COUNT(*) as cnt FROM security_events {where_sql}", params)
        total_count = cursor.fetchone()["cnt"]

        # Paginated fetch
        fetch_params = list(params)
        fetch_params.extend([per_page, offset])
        cursor.execute(f"""
            SELECT e.id, e.event_id, e.event_type, e.severity, e.actor_id, e.actor_role,
                   e.target_resource, e.target_resource_id, e.correlation_id,
                   e.source_ip, e.endpoint, e.event_category, e.details_json, e.timestamp,
                   u.full_name as actor_name, u.roll_number as actor_roll
            FROM security_events e
            LEFT JOIN users u ON e.actor_id = u.id
            {where_sql}
            ORDER BY e.timestamp DESC, e.id DESC
            LIMIT ? OFFSET ?
        """, fetch_params)

        raw_events = [dict(r) for r in cursor.fetchall()]
        conn.close()

        # Sanitize details_json and mask any sensitive fields; anonymize session identifiers
        sanitized_events = []
        for ev in raw_events:
            try:
                details = json.loads(ev.get("details_json") or "{}")
            except Exception:
                details = {}
            ev["details"] = sanitize_security_details(details)
            ev.pop("details_json", None)

            # Anonymize session identifier if target_resource is session
            if (ev.get("target_resource") or "").lower() == "session":
                ev["target_resource_id"] = anonymize_session_identifier(ev.get("target_resource_id"))

            sanitized_events.append(ev)

        total_pages = (total_count + per_page - 1) // per_page

        return jsonify({
            "success": True,
            "events": sanitized_events,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_items": total_count,
                "total_pages": total_pages,
            }
        })
    except Exception as e:
        logger.error("Error in api_admin_security_events: %s", e)
        return jsonify({"success": False, "error": "Failed to retrieve security events."}), 500


@app.route("/api/admin/security/risks", methods=["GET"])
@admin_required
def api_admin_security_risks():
    """
    On-Demand & Historical Security Risk Assessment API.
    Supports query parameters:
    - scope: 'account', 'session', 'device', 'ip', 'examination'
    - target_id: ID of the account, device fingerprint, IP address, or submission_id
    If scope & target_id are provided:
      Evaluates and returns real-time explainable risk assessment for that target.
    If scope & target_id are omitted:
      Returns the most recent risk assessments recorded in `risk_audit_log` with pagination.
    Data Minimization:
    - Raw session tokens are never exposed.
    """
    try:
        scope = (request.args.get("scope") or "").strip().lower()
        target_id = (request.args.get("target_id") or "").strip()

        if scope and target_id:
            # Bound and validate target_id length to prevent abuse or log bloating
            if len(target_id) > 255:
                return jsonify({"success": False, "error": "target_id exceeds maximum permitted length (255 characters)."}), 400

            # Real-time explainable assessment for specific target
            if scope == "account":
                try:
                    actor_id = int(target_id)
                    if actor_id <= 0:
                        raise ValueError()
                except ValueError:
                    return jsonify({"success": False, "error": "Invalid target_id for account scope. Expected positive integer user_id."}), 400
                assessment = assess_account_risk(user_id=actor_id)
            elif scope == "session":
                assessment = assess_session_risk(session_token=target_id)
            elif scope == "device":
                assessment = assess_device_risk(device_fingerprint_or_ua=target_id)
            elif scope == "ip":
                # Validate IP address format safely without crashing
                clean_ip = target_id.strip()
                if not re.match(r"^[0-9a-fA-F.:]{3,45}$", clean_ip):
                    return jsonify({"success": False, "error": "Invalid IP address format."}), 400
                assessment = assess_ip_context_risk(ip_address=clean_ip)
            elif scope in ("examination", "submission"):
                try:
                    sub_id = int(target_id)
                    if sub_id <= 0:
                        raise ValueError()
                except ValueError:
                    return jsonify({"success": False, "error": "Invalid target_id for examination scope. Expected positive integer submission_id."}), 400
                assessment = assess_examination_risk(submission_id=sub_id)
            else:
                return jsonify({"success": False, "error": f"Invalid scope '{scope}'. Must be account, session, device, ip, or examination."}), 400

            return jsonify({
                "success": True,
                "assessment": assessment.to_dict()
            })

        # Default mode: return latest transitions from risk_audit_log
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(100, max(1, int(request.args.get("per_page", 25))))
        offset = (page - 1) * per_page

        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) as cnt FROM risk_audit_log")
        total_count = cursor.fetchone()["cnt"]

        cursor.execute("""
            SELECT id, entity_type, entity_id, old_score, new_score, factors_json, trigger_event, timestamp
            FROM risk_audit_log
            ORDER BY timestamp DESC, id DESC
            LIMIT ? OFFSET ?
        """, (per_page, offset))
        rows = [dict(r) for r in cursor.fetchall()]
        conn.close()

        # Parse factors_json and sanitize
        audit_entries = []
        for r in rows:
            try:
                factors = json.loads(r.get("factors_json") or "[]")
            except Exception:
                factors = []
            r["factors"] = factors
            r.pop("factors_json", None)

            # Anonymize session tokens into non-reversible surrogate references if entity_type is session
            if (r.get("entity_type") or "").lower() == "session":
                r["entity_id"] = anonymize_session_identifier(r.get("entity_id"))

            audit_entries.append(r)

        total_pages = (total_count + per_page - 1) // per_page

        return jsonify({
            "success": True,
            "risk_audits": audit_entries,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_items": total_count,
                "total_pages": total_pages,
            }
        })
    except Exception as e:
        logger.error("Error in api_admin_security_risks: %s", e)
        return jsonify({"success": False, "error": "Failed to calculate or retrieve risk assessment data."}), 500


@app.route("/api/admin/security/recommendation/<recommendation_id>", methods=["GET"])
@admin_required
def api_admin_get_recommendation_detail(recommendation_id):
    """
    Retrieves full recommendation traceability:
    - Target actor & resource.
    - Risk score and policy evaluation.
    - Triggering events list.
    - Linked incident metadata.
    - Review decision and execution notes.
    """
    try:
        from security.policy_engine import get_recommendation_details
        detail = get_recommendation_details(recommendation_id)
        if not detail:
            return jsonify({"success": False, "error": f"Recommendation '{recommendation_id}' not found."}), 404
        return jsonify({"success": True, "recommendation": detail})
    except Exception as e:
        logger.error("Error in api_admin_get_recommendation_detail: %s", e)
        return jsonify({"success": False, "error": "Failed to retrieve recommendation details."}), 500


@app.route("/api/admin/security/incident/<incident_id>/timeline", methods=["GET"])
@admin_required
def api_admin_get_incident_timeline(incident_id):
    """
    Retrieves unified chronological investigation timeline for a given incident.
    """
    try:
        from security import get_unified_incident_intelligence
        intel = get_unified_incident_intelligence(incident_id)
        if not intel:
            return jsonify({"success": False, "error": f"Incident '{incident_id}' not found."}), 404
        return jsonify({
            "success": True,
            "incident_id": incident_id,
            "timeline": intel.get("timeline", [])
        })
    except Exception as e:
        logger.error("Error in api_admin_get_incident_timeline: %s", e)
        return jsonify({"success": False, "error": "Failed to assemble investigation timeline."}), 500


@app.route("/api/admin/security/recommendations", methods=["GET"])

@admin_required
def api_admin_security_recommendations():
    """
    Paginated & Filterable Security Recommendations API.
    Supports:
    - status ('PENDING_REVIEW', 'APPROVED', 'REJECTED', 'DISMISSED', 'SUPERSEDED')
    - risk_level ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
    - action (e.g. 'recommend_mfa_stepup', 'flag_proctor_review', etc.)
    - page, per_page
    - search (matches explanation, recommendation_id, target_resource_id)
    """
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(100, max(1, int(request.args.get("per_page", 25))))
        offset = (page - 1) * per_page

        status = (request.args.get("status") or "").strip().upper()
        risk_level = (request.args.get("risk_level") or "").strip().upper()
        action = (request.args.get("action") or "").strip()
        search = (request.args.get("search") or "").strip()

        where_clauses = []
        params = []

        if status:
            where_clauses.append("r.status = ?")
            params.append(status[:32])

        if action:
            where_clauses.append("r.recommended_action = ?")
            params.append(action[:64])

        if risk_level:
            if risk_level == "LOW":
                where_clauses.append("r.risk_score < 20")
            elif risk_level == "MEDIUM":
                where_clauses.append("(r.risk_score >= 20 AND r.risk_score < 45)")
            elif risk_level == "HIGH":
                where_clauses.append("(r.risk_score >= 45 AND r.risk_score < 75)")
            elif risk_level == "CRITICAL":
                where_clauses.append("r.risk_score >= 75")

        if search:
            where_clauses.append("(r.explanation LIKE ? OR r.recommendation_id LIKE ? OR r.target_resource_id LIKE ?)")
            wildcard = f"%{search[:64]}%"
            params.extend([wildcard, wildcard, wildcard])

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        conn = get_connection()
        cursor = conn.cursor()

        # Count total
        cursor.execute(f"SELECT COUNT(*) as cnt FROM security_recommendations r {where_sql}", params)
        total_count = cursor.fetchone()["cnt"]

        # Fetch records
        fetch_params = list(params)
        fetch_params.extend([per_page, offset])
        cursor.execute(f"""
            SELECT r.id, r.recommendation_id, r.incident_id, r.target_actor_id,
                   r.target_resource, r.target_resource_id, r.risk_score,
                   r.triggering_events_json, r.explanation, r.recommended_action,
                   r.potential_impact, r.required_role, r.status, r.reviewed_by,
                   r.reviewed_at, r.execution_notes, r.created_at,
                   u.full_name as target_actor_name, u.roll_number as target_actor_roll,
                   rev.full_name as reviewer_name
            FROM security_recommendations r
            LEFT JOIN users u ON r.target_actor_id = u.id
            LEFT JOIN users rev ON r.reviewed_by = rev.id
            {where_sql}
            ORDER BY
                CASE WHEN r.status = 'PENDING_REVIEW' THEN 0 ELSE 1 END ASC,
                r.risk_score DESC,
                r.created_at DESC
            LIMIT ? OFFSET ?
        """, fetch_params)

        rows = [dict(row) for row in cursor.fetchall()]
        conn.close()

        recommendations = []
        for r in rows:
            try:
                r["triggering_events"] = json.loads(r.get("triggering_events_json") or "[]")
            except Exception:
                r["triggering_events"] = []
            r.pop("triggering_events_json", None)

            # Anonymize session token into non-reversible surrogate reference if target_resource is session
            if (r.get("target_resource") or "").lower() == "session":
                r["target_resource_id"] = anonymize_session_identifier(r.get("target_resource_id"))

            recommendations.append(r)

        total_pages = (total_count + per_page - 1) // per_page

        return jsonify({
            "success": True,
            "recommendations": recommendations,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_items": total_count,
                "total_pages": total_pages,
            }
        })
    except Exception as e:
        logger.error("Error in api_admin_security_recommendations: %s", e)
        return jsonify({"success": False, "error": "Failed to retrieve security recommendations."}), 500




# --- PHASE 3: MFA & ADVANCED AUTHENTICATION ROUTES ---

@app.route("/mfa/verify", methods=["GET", "POST"])
def mfa_verify_view():
    """Two-factor verification challenge for accounts with MFA enabled."""
    user_id = session.get("pending_mfa_user_id")
    if not user_id:
        return redirect(url_for("login"))

    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT id, username, full_name, role, mfa_secret, mfa_recovery_codes_json FROM users WHERE id = ?", (user_id,))
    user = c.fetchone()
    conn.close()

    if not user:
        session.pop("pending_mfa_user_id", None)
        return redirect(url_for("login"))

    if request.method == "POST":
        token = request.form.get("mfa_code", "").strip()
        recovery_code = request.form.get("recovery_code", "").strip()
        client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()

        verified = False
        used_recovery = False

        if token:
            verified = verify_totp_code(user["mfa_secret"], token)
        elif recovery_code:
            ok, updated_codes = verify_and_consume_recovery_code(recovery_code, user["mfa_recovery_codes_json"] or "[]")
            if ok:
                verified = True
                used_recovery = True
                conn = get_connection()
                c = conn.cursor()
                c.execute("UPDATE users SET mfa_recovery_codes_json = ? WHERE id = ?", (updated_codes, user["id"]))
                conn.commit()
                conn.close()

        if verified:
            session.pop("pending_mfa_user_id", None)
            next_url = session.pop("pending_mfa_next", None)

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["user_name"] = user["full_name"]
            session["user_role"] = user["role"]
            rotate_session()

            record_security_event(
                event_type="auth.mfa_success",
                severity="INFO",
                event_category="auth",
                actor_id=user["id"],
                actor_role=user["role"],
                source_ip=client_ip,
                endpoint="/mfa/verify",
                details={"method": "recovery_code" if used_recovery else "totp"}
            )
            flash("Multi-Factor Authentication successful!", "success")
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("tutor_dashboard"))
        else:
            record_security_event(
                event_type="auth.mfa_failure",
                severity="HIGH",
                event_category="auth",
                actor_id=user["id"],
                actor_role=user["role"],
                source_ip=client_ip,
                endpoint="/mfa/verify",
                details={"reason": "Invalid TOTP or recovery code"}
            )
            flash("Invalid authentication code or recovery code. Please try again.", "danger")

    return render_template("mfa_verify.html", username=user["username"])


@app.route("/api/admin/mfa/setup", methods=["GET"])
@admin_required
def api_admin_mfa_setup():
    """Generates an ephemeral MFA secret and OTP URI for authenticator QR enrollment."""
    user_id = session.get("user_id")
    secret = generate_mfa_secret()
    username = session.get("username", "admin")
    otp_uri = get_totp_uri(secret, username)
    plain_codes, hashed_codes = generate_recovery_codes()

    # Store ephemeral secret in session pending verification
    session["pending_mfa_enroll_secret"] = secret
    session["pending_mfa_recovery_hashes"] = hashed_codes

    return jsonify({
        "success": True,
        "secret": secret,
        "otp_uri": otp_uri,
        "recovery_codes": plain_codes
    })


@app.route("/api/admin/mfa/confirm", methods=["POST"])
@admin_required
def api_admin_mfa_confirm():
    """Confirms TOTP enrollment by verifying a live 6-digit code before activating MFA on user profile."""
    data = request.get_json(silent=True) or request.form
    token = (data.get("code") or "").strip()
    secret = session.get("pending_mfa_enroll_secret")
    recovery_hashes = session.get("pending_mfa_recovery_hashes") or []
    user_id = session.get("user_id")

    if not secret:
        return jsonify({"success": False, "error": "No pending MFA enrollment session found. Please click Setup MFA again."}), 400

    if not verify_totp_code(secret, token):
        record_security_event(
            event_type="auth.mfa_enroll_failed",
            severity="MEDIUM",
            event_category="auth",
            actor_id=user_id,
            actor_role="admin",
            endpoint="/api/admin/mfa/confirm",
            details={"reason": "Incorrect code during MFA enrollment activation"}
        )
        return jsonify({"success": False, "error": "Invalid verification code. Please check your authenticator clock."}), 400

    encrypted_secret = encrypt_mfa_secret(secret)
    conn = get_connection()
    c = conn.cursor()
    c.execute(
        """
        UPDATE users
        SET mfa_enabled = 1, mfa_secret = ?, mfa_recovery_codes_json = ?, mfa_enrolled_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (encrypted_secret, json.dumps(recovery_hashes), user_id),
    )
    conn.commit()
    conn.close()

    session.pop("pending_mfa_enroll_secret", None)
    session.pop("pending_mfa_recovery_hashes", None)

    record_security_event(
        event_type="auth.mfa_enabled",
        severity="INFO",
        event_category="auth",
        actor_id=user_id,
        actor_role="admin",
        endpoint="/api/admin/mfa/confirm",
        details={"status": "MFA successfully activated"}
    )

    return jsonify({"success": True, "message": "Two-factor authentication has been successfully activated for your account!"})


@app.route("/api/admin/mfa/disable", methods=["POST"])
@admin_required
def api_admin_mfa_disable():
    """Allows an administrator to disable MFA after re-verifying current password."""
    data = request.get_json(silent=True) or request.form
    password = (data.get("password") or "").strip()
    user_id = session.get("user_id")

    if not password:
        return jsonify({"success": False, "error": "Current account password is required to disable MFA."}), 400

    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,))
    row = c.fetchone()
    if not row:
        conn.close()
        return jsonify({"success": False, "error": "Account not found."}), 404

    from werkzeug.security import check_password_hash
    if not check_password_hash(row["password_hash"], password):
        conn.close()
        record_security_event(
            event_type="auth.mfa_disable_failed",
            severity="HIGH",
            event_category="auth",
            actor_id=user_id,
            actor_role="admin",
            endpoint="/api/admin/mfa/disable",
            details={"reason": "Incorrect password during MFA disable request"}
        )
        return jsonify({"success": False, "error": "Incorrect password."}), 401

    c.execute(
        "UPDATE users SET mfa_enabled = 0, mfa_secret = '', mfa_recovery_codes_json = '[]' WHERE id = ?",
        (user_id,),
    )
    conn.commit()
    conn.close()

    record_security_event(
        event_type="auth.mfa_disabled",
        severity="MEDIUM",
        event_category="auth",
        actor_id=user_id,
        actor_role="admin",
        endpoint="/api/admin/mfa/disable",
        details={"status": "MFA disabled by user"}
    )
    return jsonify({"success": True, "message": "Two-factor authentication has been disabled."})


@app.route("/api/admin/student/<int:student_id>/terminate-session", methods=["POST"])
@admin_required
def api_admin_terminate_student_session(student_id):
    """Tutor or Administrator manually terminates an active student session."""
    conn = get_connection()
    cursor = conn.cursor()
    # Lock the student row FIRST in consistent lock order
    cursor.execute("SELECT id, username, full_name, active_session_token FROM users WHERE id = ? AND role = 'student' /* FOR UPDATE */", (student_id,))
    student = cursor.fetchone()
    if not student:
        conn.close()
        return jsonify({"success": False, "error": "Student account not found."}), 404

    # Check for active exam
    cursor.execute("""
        SELECT s.id, s.exam_id, e.title as exam_title
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.user_id = ? AND s.status IN ('in_progress', 'paused', 'pause_requested')
        ORDER BY s.started_at DESC LIMIT 1
    """, (student_id,))
    active_exam = cursor.fetchone()
    had_active_exam = 1 if active_exam else 0
    exam_id_val = active_exam["exam_id"] if active_exam else None
    sub_id_val = active_exam["id"] if active_exam else None

    # Clear active session token and any pending switch authorizations atomically
    cursor.execute("UPDATE users SET active_session_token = '' WHERE id = ?", (student_id,))
    cursor.execute("UPDATE pending_device_switches SET status = 'CANCELLED' WHERE student_id = ? AND status = 'PENDING'", (student_id,))
    cursor.execute("UPDATE device_switch_requests SET status = 'rejected', rejection_reason = 'Terminated by administrator' WHERE student_id = ? AND status = 'pending'", (student_id,))
    if active_exam:
        cursor.execute("UPDATE submissions SET device_switch_approved = 0 WHERE id = ?", (sub_id_val,))

    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
    cursor.execute("""
        INSERT INTO device_switch_history (student_id, switch_type, had_active_exam, exam_id, submission_id, client_ip, user_agent)
        VALUES (?, 'tutor_terminated', ?, ?, ?, ?, ?)
    """, (student_id, had_active_exam, exam_id_val, sub_id_val, client_ip, f"Terminated by Tutor #{session.get('user_id')}"))

    # Broadcast session_terminated event to disconnect student device in real-time
    publish_student_sync_event(
        event_type="session_terminated",
        target_student_id=student_id,
        exam_id=exam_id_val,
        submission_id=sub_id_val,
        payload={
            "reason": "Your active session was terminated by an administrator.",
            "had_active_exam": bool(had_active_exam),
            "exam_title": active_exam["exam_title"] if active_exam else ""
        },
        conn=conn
    )

    record_security_event(
        event_type="auth.session_terminated_by_admin",
        severity="MEDIUM",
        event_category="session",
        actor_id=session.get("user_id"),
        actor_role="admin",
        target_resource="student",
        target_resource_id=str(student_id),
        source_ip=client_ip,
        user_agent=request.user_agent.string if request.user_agent else None,
        endpoint=f"/api/admin/student/{student_id}/terminate-session",
        details={"student_username": student["username"], "had_active_exam": bool(had_active_exam)}
    )

    conn.commit()
    conn.close()
    return jsonify({
        "success": True,
        "message": f"Session terminated for student '{student['full_name']}' ({student['username']})."
    })


@app.route("/api/admin/students/terminate-all-sessions", methods=["POST"])
@admin_required
def api_admin_terminate_all_sessions():
    """Tutor or Administrator terminates all currently active student sessions."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, full_name FROM users WHERE role = 'student' AND active_session_token != '' AND active_session_token IS NOT NULL ORDER BY id /* FOR UPDATE */")
    active_students = cursor.fetchall()

    if not active_students:
        conn.close()
        return jsonify({"success": True, "count": 0, "message": "No active student sessions found."})

    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
    terminated_count = 0

    for st in active_students:
        st_id = st["id"]
        cursor.execute("UPDATE users SET active_session_token = '' WHERE id = ?", (st_id,))
        cursor.execute("UPDATE pending_device_switches SET status = 'CANCELLED' WHERE student_id = ? AND status = 'PENDING'", (st_id,))
        cursor.execute("UPDATE device_switch_requests SET status = 'rejected', rejection_reason = 'Bulk terminated by administrator' WHERE student_id = ? AND status = 'pending'", (st_id,))
        cursor.execute("UPDATE submissions SET device_switch_approved = 0 WHERE user_id = ? AND status IN ('in_progress', 'paused', 'pause_requested')", (st_id,))
        cursor.execute("""
            INSERT INTO device_switch_history (student_id, switch_type, had_active_exam, client_ip, user_agent)
            VALUES (?, 'tutor_terminated_all', 0, ?, ?)
        """, (st_id, client_ip, f"Bulk Terminated by Tutor #{session.get('user_id')}"))

        publish_student_sync_event(
            event_type="session_terminated",
            target_student_id=st_id,
            payload={"reason": "All active student sessions were reset by an administrator."},
            conn=conn
        )
        terminated_count += 1

    record_security_event(
        event_type="auth.all_sessions_terminated_by_admin",
        severity="HIGH",
        event_category="session",
        actor_id=session.get("user_id"),
        actor_role="admin",
        target_resource="users",
        source_ip=client_ip,
        user_agent=request.user_agent.string if request.user_agent else None,
        endpoint="/api/admin/students/terminate-all-sessions",
        details={"terminated_count": terminated_count}
    )

    conn.commit()
    conn.close()
    return jsonify({
        "success": True,
        "count": terminated_count,
        "message": f"Successfully terminated {terminated_count} active student session(s)."
    })


@app.route("/api/admin/device-switch-history", methods=["GET"])
@admin_required
def api_admin_device_switch_history():
    """Tutors view history of device switches and session terminations."""
    student_id = request.args.get("student_id", type=int)
    limit = min(request.args.get("limit", default=50, type=int), 200)

    conn = get_connection()
    cursor = conn.cursor()
    if student_id:
        cursor.execute("""
            SELECT h.id, h.student_id, h.switch_type, h.had_active_exam, h.exam_id, h.submission_id,
                   h.client_ip, h.user_agent, h.created_at,
                   u.username, u.full_name, e.title as exam_title
            FROM device_switch_history h
            JOIN users u ON h.student_id = u.id
            LEFT JOIN exams e ON h.exam_id = e.id
            WHERE h.student_id = ?
            ORDER BY h.created_at DESC
            LIMIT ?
        """, (student_id, limit))
    else:
        cursor.execute("""
            SELECT h.id, h.student_id, h.switch_type, h.had_active_exam, h.exam_id, h.submission_id,
                   h.client_ip, h.user_agent, h.created_at,
                   u.username, u.full_name, e.title as exam_title
            FROM device_switch_history h
            JOIN users u ON h.student_id = u.id
            LEFT JOIN exams e ON h.exam_id = e.id
            ORDER BY h.created_at DESC
            LIMIT ?
        """, (limit,))
    rows = cursor.fetchall()
    conn.close()

    history = [dict(r) for r in rows]
    return jsonify({"success": True, "history": history})


@app.route("/api/student/request-device-switch", methods=["POST"])
def api_student_request_device_switch():
    """Candidate creates a backend request to switch devices during an active exam attempt."""
    # Trust Werkzeug ProxyFix (x_for=1) instead of raw client-controlled leftmost X-Forwarded-For
    client_ip = (request.remote_addr or "127.0.0.1").strip()

    # IP-based brute-force lockout (shared with /login)
    locked, rem_secs = is_ip_locked_out(client_ip)
    if locked:
        record_security_event(
            event_type="auth.repeated_failed_login",
            severity="HIGH",
            event_category="auth",
            source_ip=client_ip,
            user_agent=request.user_agent.string if request.user_agent else None,
            endpoint="/api/student/request-device-switch",
            details={"remaining_seconds": rem_secs, "reason": "Device-switch credential lockout active"}
        )
        return jsonify({
            "success": False,
            "error": f"Too many failed attempts. Please try again in {rem_secs // 60 + 1} minute(s)."
        }), 429

    # Lightweight burst throttle to prevent request flooding
    rate_key = f"{client_ip}:device_switch_req"
    now_ts = time.time()
    with _rate_limit_lock:
        last_req = _api_last_request.get(rate_key, 0)
        if now_ts - last_req < 1.0:
            return jsonify({"success": False, "error": "Please wait before submitting another device-switch request."}), 429
        _api_last_request[rate_key] = now_ts

    data = request.get_json(silent=True) or request.form
    identifier = (data.get("identifier") or "").strip()
    password = (data.get("password") or "").strip()
    exam_id = data.get("exam_id")
    submission_id = data.get("submission_id")

    if not identifier or not password or not exam_id or not submission_id:
        return jsonify({"success": False, "error": "Missing required authentication and exam details."}), 400

    user = authenticate_user(identifier, password)
    if not user:
        record_failed_login(client_ip)
        record_security_event(
            event_type="auth.failed_login",
            severity="MEDIUM",
            event_category="auth",
            source_ip=client_ip,
            user_agent=request.user_agent.string if request.user_agent else None,
            endpoint="/api/student/request-device-switch",
            details={"reason": "Invalid credentials on device-switch request"}
        )
        return jsonify({"success": False, "error": "Invalid student credentials."}), 401

    live_user = _get_live_user_account_state(user["id"])
    if not isinstance(live_user, dict) or not _is_account_active(user) or not _is_account_active(live_user):
        record_security_event(
            event_type="session.revocation_violation",
            severity="HIGH",
            event_category="session",
            actor_id=user["id"],
            actor_role=(live_user.get("role") if isinstance(live_user, dict) else user.get("role")) or "unknown",
            source_ip=client_ip,
            user_agent=request.user_agent.string if request.user_agent else None,
            endpoint="/api/student/request-device-switch",
            details={"reason": "Disabled or deleted account attempted device-switch request"}
        )
        return jsonify({"success": False, "error": "Your account is no longer active. Please contact an administrator."}), 401

    live_role = (live_user.get("role") or "").strip().lower()
    if live_role != "student":
        record_failed_login(client_ip)
        record_security_event(
            event_type="auth.failed_login",
            severity="MEDIUM",
            event_category="auth",
            source_ip=client_ip,
            user_agent=request.user_agent.string if request.user_agent else None,
            endpoint="/api/student/request-device-switch",
            details={"reason": "Invalid role on device-switch request"}
        )
        return jsonify({"success": False, "error": "Invalid student credentials."}), 401

    reset_login_attempts(client_ip)
    conn = get_connection()
    cursor = conn.cursor()

    # Verify submission belongs to this student and is active (require non-empty roll number for legacy fallback)
    user_roll = (user.get("roll_number") or "").strip()
    if user_roll:
        cursor.execute("""
            SELECT s.id, s.exam_id, s.user_id, s.status, s.student_name, e.title as exam_title
            FROM submissions s
            JOIN exams e ON s.exam_id = e.id
            WHERE s.id = ? AND (s.user_id = ? OR (s.user_id IS NULL AND s.roll_number != '' AND LOWER(s.roll_number) = LOWER(?)))
              AND s.status IN ('in_progress', 'paused', 'pause_requested')
        """, (submission_id, user["id"], user_roll))
    else:
        cursor.execute("""
            SELECT s.id, s.exam_id, s.user_id, s.status, s.student_name, e.title as exam_title
            FROM submissions s
            JOIN exams e ON s.exam_id = e.id
            WHERE s.id = ? AND s.user_id = ?
              AND s.status IN ('in_progress', 'paused', 'pause_requested')
        """, (submission_id, user["id"]))
    sub = cursor.fetchone()

    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "No active exam attempt found for these credentials."}), 404

    # Check for existing pending request to prevent duplicates
    cursor.execute("""
        SELECT id, status FROM device_switch_requests
        WHERE student_id = ? AND submission_id = ? AND status = 'pending'
        ORDER BY created_at DESC LIMIT 1
    """, (user["id"], submission_id))
    existing_req = cursor.fetchone()
    if existing_req:
        conn.close()
        return jsonify({
            "success": True,
            "request_id": existing_req["id"],
            "status_token": _make_device_switch_status_token(existing_req["id"], user["id"]),
            "status": "pending",
            "message": "A device switch request is already pending tutor review."
        })

    user_agent = request.headers.get("User-Agent", "")[:250]
    old_session_token = (live_user.get("active_session_token") or "")

    cursor.execute("""
        INSERT INTO device_switch_requests (student_id, exam_id, submission_id, request_type, reason, old_session_token, status, client_ip, user_agent)
        VALUES (?, ?, ?, 'device_switch', 'Device switch authorization requested during active examination.', ?, 'pending', ?, ?)
    """, (user["id"], sub["exam_id"], sub["id"], old_session_token, client_ip, user_agent))
    req_id = cursor.lastrowid

    # Create proctor alert message for tutors
    try:
        cursor.execute("""
            INSERT INTO proctor_messages (submission_id, sender_id, message_text, severity, is_read)
            VALUES (?, ?, ?, 'warning', 0)
        """, (sub["id"], user["id"], f"Student {sub['student_name']} requested Device Switch authorization from IP {client_ip}."))
    except Exception:
        pass

    conn.commit()
    conn.close()

    record_security_event(
        event_type="auth.unusual_device_switch",
        severity="MEDIUM",
        event_category="session",
        actor_id=user["id"],
        actor_role="student",
        target_resource="submission",
        target_resource_id=str(sub["id"]),
        source_ip=client_ip,
        user_agent=user_agent,
        endpoint="/api/student/request-device-switch",
        details={"exam_id": sub["exam_id"], "exam_title": sub["exam_title"], "request_id": req_id}
    )

    return jsonify({
        "success": True,
        "request_id": req_id,
        "status_token": _make_device_switch_status_token(req_id, user["id"]),
        "status": "pending",
        "message": "Device switch request submitted. Waiting for tutor approval."
    })


@app.route("/api/student/device-switch-status/<int:request_id>", methods=["GET"])
def api_student_device_switch_status(request_id):
    """Poll status of a pending device switch request (requires owner/admin session or signed status_token)."""
    # Prefer X-Status-Token header; keep query parameter compatibility for existing clients
    status_token = (request.headers.get("X-Status-Token") or "").strip() or (request.args.get("token") or "").strip()
    auth_uid = session.get("user_id")

    if not auth_uid and not status_token:
        return jsonify({"success": False, "error": "Authentication or valid status token required."}), 401

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT r.id, r.student_id, r.status, r.rejection_reason, r.exam_id, r.submission_id, s.device_switch_approved
        FROM device_switch_requests r
        JOIN submissions s ON r.submission_id = s.id
        WHERE r.id = ?
    """, (request_id,))
    req = cursor.fetchone()
    conn.close()

    if not req:
        return jsonify({"success": False, "error": "Request not found."}), 404

    req_student_id = row_get(req, "student_id")
    authorized = False
    if status_token and _verify_device_switch_status_token(status_token, request_id, req_student_id):
        # Verify the associated student account still exists and is active
        target_user = _get_live_user_account_state(req_student_id)
        if _is_account_active(target_user) and (target_user.get("role") or "").strip().lower() == "student":
            authorized = True
    if not authorized and auth_uid:
        live_user = _get_live_user_account_state(auth_uid)
        if _is_account_active(live_user):
            live_role = (live_user.get("role") or "").strip().lower()
            if live_role == "admin":
                session_role = (session.get("user_role") or "").strip().lower()
                if session_role != "admin":
                    session.clear()
                    return jsonify({"success": False, "error": "Invalid administrator session. Please sign in again."}), 401
                try:
                    valid, timeout_msg = check_session_validity()
                except (TypeError, ValueError):
                    valid, timeout_msg = False, "Invalid session. Please sign in again."
                if not valid:
                    session.clear()
                    return jsonify({"success": False, "error": timeout_msg or "Session expired. Please sign in again."}), 401
                authorized = True
            elif live_role == "student" and int(auth_uid) == int(req_student_id):
                # Enforce single-device check for authenticated student polling
                my_token = session.get("session_token")
                active_token = (live_user.get("active_session_token") or "")
                if not my_token or (active_token and active_token == my_token):
                    authorized = True

    if not authorized:
        _record_unauthorized_submission_access(
            row_get(req, "submission_id"),
            "Unauthorized device-switch status access"
        )
        return jsonify({"success": False, "error": "Access denied."}), 403

    return jsonify({
        "success": True,
        "status": req["status"],
        "rejection_reason": req["rejection_reason"] or "",
        "device_switch_approved": bool(req["device_switch_approved"])
    })


@app.route("/api/tutor/device-switch/<int:request_id>/resolve", methods=["POST"])
@admin_required
def api_resolve_device_switch_request(request_id):
    """Tutor approves or rejects a student's device switch request."""
    data = request.get_json(silent=True) or request.form
    action = (data.get("action") or "").strip().lower()
    reason = (data.get("reason") or "").strip()
    tutor_id = session.get("user_id")

    if action not in ("approve", "reject"):
        return jsonify({"success": False, "error": "Invalid action. Must be 'approve' or 'reject'."}), 400

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT r.id, r.student_id, r.exam_id, r.submission_id, r.request_type, r.status,
               COALESCE(s.student_name, u.full_name) as student_name, u.username
        FROM device_switch_requests r
        JOIN users u ON r.student_id = u.id
        LEFT JOIN submissions s ON r.submission_id = s.id
        WHERE r.id = ?
    """, (request_id,))
    req = cursor.fetchone()

    if not req:
        conn.close()
        return jsonify({"success": False, "error": "Device switch request not found."}), 404

    if req["status"] != "pending":
        conn.close()
        return jsonify({"success": False, "error": f"Request has already been {req['status']}."}), 400

    from datetime import datetime, timezone
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    if action == "approve":
        # 1. Update request status to approved
        cursor.execute("""
            UPDATE device_switch_requests
            SET status = 'approved', resolved_by = ?, resolved_at = ?
            WHERE id = ?
        """, (tutor_id, now_str, request_id))

        # 2. If submission exists, grant device switch authorization if applicable
        if req["submission_id"]:
            cursor.execute("""
                UPDATE submissions SET device_switch_approved = 1 WHERE id = ?
            """, (req["submission_id"],))

            # 3. Securely revoke previous device active token
            cursor.execute("""
                UPDATE users SET active_session_token = '' WHERE id = ?
            """, (req["student_id"],))

            # 4. Audit trail entry in violations table
            v_type = 'device_switch_approved' if req['request_type'] == 'device_switch' else 'student_request_approved'
            v_code = 'SEC-DEV-OK' if req['request_type'] == 'device_switch' else 'SEC-REQ-OK'
            cursor.execute("""
                INSERT INTO violations (submission_id, violation_type, details, severity, event_code)
                VALUES (?, ?, ?, 'INFO', ?)
            """, (req["submission_id"], v_type, f"Request approved by tutor #{tutor_id} for student {req['student_name']}.", v_code))

            # 5. Notify student in active exam via proctor_messages
            try:
                cursor.execute("""
                    INSERT INTO proctor_messages (submission_id, sender_id, message_text, severity, is_read)
                    VALUES (?, ?, ?, 'info', 0)
                """, (req["submission_id"], tutor_id, f"Your request has been APPROVED by your instructor."))
            except Exception:
                pass

        publish_student_sync_event(
            event_type="device_switch_approved",
            target_student_id=row_get(req, "student_id"),
            exam_id=row_get(req, "exam_id"),
            submission_id=row_get(req, "submission_id"),
            payload={"request_id": request_id, "status": "approved"},
            conn=conn
        )

        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "status": "approved",
            "message": f"Device switch approved for {req['student_name']}. Old device revoked; new device can now log in."
        })

    else: # reject
        rejection_note = reason or "Device switch request rejected by tutor."
        cursor.execute("""
            UPDATE device_switch_requests
            SET status = 'rejected', rejection_reason = ?, resolved_by = ?, resolved_at = ?
            WHERE id = ?
        """, (rejection_note, tutor_id, now_str, request_id))

        if req["submission_id"]:
            v_rej_type = 'device_switch_rejected' if req['request_type'] == 'device_switch' else 'student_request_rejected'
            v_rej_code = 'SEC-DEV-DENY' if req['request_type'] == 'device_switch' else 'SEC-REQ-DENY'
            cursor.execute("""
                INSERT INTO violations (submission_id, violation_type, details, severity, event_code)
                VALUES (?, ?, ?, 'WARNING', ?)
            """, (req["submission_id"], v_rej_type, f"Request rejected by tutor #{tutor_id}: {rejection_note}", v_rej_code))

            # Notify student in active exam via proctor_messages
            try:
                cursor.execute("""
                    INSERT INTO proctor_messages (submission_id, sender_id, message_text, severity, is_read)
                    VALUES (?, ?, ?, 'warning', 0)
                """, (req["submission_id"], tutor_id, f"Your request was REJECTED: {rejection_note}"))
            except Exception:
                pass

        publish_student_sync_event(
            event_type="device_switch_rejected",
            target_student_id=row_get(req, "student_id"),
            exam_id=row_get(req, "exam_id"),
            submission_id=row_get(req, "submission_id"),
            payload={"request_id": request_id, "status": "rejected", "reason": rejection_note},
            conn=conn
        )

        conn.commit()
        conn.close()
        return jsonify({
            "success": True,
            "status": "rejected",
            "message": f"Device switch rejected for {req['student_name']}."
        })


@app.route("/api/tutor/submission/<int:submission_id>/approve-device-switch", methods=["POST"])
@admin_required
def api_approve_device_switch(submission_id):
    """Admin grants permission for a student to switch devices while their exam is in progress."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.id, s.student_name, s.user_id, s.exam_id
        FROM submissions s WHERE s.id = ?
    """, (submission_id,))
    sub = cursor.fetchone()
    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    tutor_id = session.get("user_id")
    from datetime import datetime, timezone
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    # Authorize device switch for the submission
    cursor.execute("UPDATE submissions SET device_switch_approved = 1 WHERE id = ?", (submission_id,))

    # Invalidate old active session token for the user so simultaneous logins are prevented
    sub_user_id = row_get(sub, "user_id")
    if sub_user_id:
        cursor.execute("UPDATE users SET active_session_token = '' WHERE id = ?", (sub_user_id,))

    # If there was a pending request in device_switch_requests, mark it approved
    cursor.execute("""
        UPDATE device_switch_requests
        SET status = 'approved', resolved_by = ?, resolved_at = ?
        WHERE submission_id = ? AND status = 'pending'
    """, (tutor_id, now_str, submission_id))

    # Audit log entry in violations
    cursor.execute("""
        INSERT INTO violations (submission_id, violation_type, details, severity, event_code)
        VALUES (?, 'device_switch_approved', ?, 'INFO', 'SEC-DEV-OK')
    """, (submission_id, f"Device switch approved by tutor #{tutor_id} for student {sub['student_name']}."))

    # Dispatch sync event for the student
    publish_student_sync_event(
        event_type="device_switch_approved",
        target_student_id=sub_user_id,
        exam_id=row_get(sub, "exam_id"),
        submission_id=submission_id,
        payload={"submission_id": submission_id, "status": "approved"},
        conn=conn
    )

    conn.commit()
    conn.close()
    return jsonify({
        "success": True,
        "message": f"Device switch approved for {sub['student_name']}. They can now sign in and continue their exam on a new device."
    })


@app.route("/api/tutor/exam/<int:exam_id>/toggle-publish-results", methods=["POST"])
@admin_required
def api_toggle_exam_results_published(exam_id):
    """Admin publishes or unpublishes answers & detailed mistakes/evaluation for all students in an exam."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, results_published FROM exams WHERE id = ?", (exam_id,))
    exam = cursor.fetchone()
    if not exam:
        conn.close()
        return jsonify({"success": False, "error": "Exam not found."}), 404

    current_val = int(row_get(exam, "results_published", 0) or 0)
    new_val = 0 if current_val == 1 else 1

    cursor.execute("UPDATE exams SET results_published = ? WHERE id = ?", (new_val, exam_id))
    # Also sync is_published to all submissions for this exam
    cursor.execute("UPDATE submissions SET is_published = ? WHERE exam_id = ?", (new_val, exam_id))

    # When results are officially published, automatically resolve & archive SOC cyber incidents for this exam
    if new_val == 1:
        cursor.execute("""
            UPDATE violations
            SET is_resolved = 1
            WHERE submission_id IN (SELECT id FROM submissions WHERE exam_id = ?)
        """, (exam_id,))

    # Publish sync event so students currently viewing result page or dashboard update immediately
    publish_student_sync_event(
        event_type="result_published" if new_val == 1 else "result_unpublished",
        exam_id=exam_id,
        payload={"exam_id": exam_id, "is_published": bool(new_val)},
        conn=conn
    )

    conn.commit()
    conn.close()

    status_str = "Published to Students" if new_val == 1 else "Hidden from Students (Awaiting Evaluation)"
    return jsonify({
        "success": True,
        "results_published": bool(new_val),
        "message": f"Results and question review are now {status_str}."
    })


@app.route("/api/tutor/submission/<int:submission_id>/toggle-publish", methods=["POST"])
@admin_required
def api_toggle_submission_published(submission_id):
    """Admin publishes or unpublishes evaluation review for an individual student."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, student_name, is_published FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()
    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    current_val = int(row_get(sub, "is_published", 0) or 0)
    new_val = 0 if current_val == 1 else 1

    cursor.execute("UPDATE submissions SET is_published = ? WHERE id = ?", (new_val, submission_id))

    # If published, mark violations for this submission as resolved
    if new_val == 1:
        cursor.execute("UPDATE violations SET is_resolved = 1 WHERE submission_id = ?", (submission_id,))

    cursor.execute("SELECT user_id, exam_id FROM submissions WHERE id = ?", (submission_id,))
    s_meta = cursor.fetchone()
    if s_meta:
        publish_student_sync_event(
            event_type="result_published" if new_val == 1 else "result_unpublished",
            target_student_id=s_meta["user_id"],
            exam_id=s_meta["exam_id"],
            submission_id=submission_id,
            payload={"submission_id": submission_id, "is_published": bool(new_val)},
            conn=conn
        )

    conn.commit()
    conn.close()

    status_str = "Published" if new_val == 1 else "Unpublished"

    # Send Result Published Email Notification via Resend (Free-for-dev)
    if new_val == 1:
        try:
            cursor.execute("SELECT u.email, e.title as exam_title, s.score, s.total_points, s.percentage FROM submissions s JOIN users u ON s.user_id = u.id JOIN exams e ON s.exam_id = e.id WHERE s.id = ?", (submission_id,))
            student_info = cursor.fetchone()
            if student_info and student_info.get("email"):
                st_email = student_info["email"]
                st_score = student_info.get("score", 0.0)
                st_tot = student_info.get("total_points", 0.0)
                st_pct = student_info.get("percentage", 0.0)
                exam_t = student_info.get("exam_title", "Examination")
                res_url = f"{request.host_url.rstrip('/')}/student/result/{submission_id}"

                email_html = f"""
                <div style='font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e2e8f0; border-radius: 12px;'>
                    <h2 style='color: #0284c7; margin-bottom: 8px;'>ExamGuard AI &bull; Results Published</h2>
                    <p style='color: #475569; font-size: 14px;'>Hello <strong>{sub['student_name']}</strong>,</p>
                    <p style='color: #475569; font-size: 14px;'>Your tutor has reviewed, verified, and published your evaluation report for <strong>{exam_t}</strong>.</p>
                    <div style='background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 15px; margin: 20px 0; text-align: center;'>
                        <p style='margin: 0; font-size: 13px; color: #64748b; text-transform: uppercase;'>Your Final Score</p>
                        <h1 style='margin: 5px 0; color: #0f172a;'>{st_score} / {st_tot}</h1>
                        <p style='margin: 0; color: #0284c7; font-weight: bold;'>{st_pct}%</p>
                    </div>
                    <p style='text-align: center; margin: 25px 0;'>
                        <a href='{res_url}' style='background: #0284c7; color: white; padding: 12px 24px; text-decoration: none; border-radius: 8px; font-weight: bold; font-size: 14px; display: inline-block;'>View Detailed Mistake Breakdown &amp; Solutions &rarr;</a>
                    </p>
                    <p style='font-size: 11px; color: #94a3b8; border-top: 1px solid #e2e8f0; padding-top: 12px;'>ExamGuard AI Assessment Security System</p>
                </div>
                """
                threading.Thread(target=send_transactional_email, args=(st_email, f"Results Published: {exam_t}", email_html), daemon=True).start()
        except Exception as mail_err:
            print(f"[Resend] Notification skipped: {mail_err}")

    return jsonify({
        "success": True,
        "is_published": bool(new_val),
        "message": f"Evaluation report for {sub['student_name']} is now {status_str}."
    })


@app.route("/api/submission/<int:submission_id>/publish-status", methods=["GET"])
@login_required
def api_submission_publish_status(submission_id):
    """Secure status endpoint for student evaluation progress and result publication."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.id, s.user_id, s.roll_number, s.is_published,
               s.evaluation_status, s.evaluation_progress,
               s.evaluation_total_questions, s.evaluation_error,
               s.score, s.total_points, s.percentage,
               e.results_published
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        return jsonify({"success": False, "error": "Submission not found."}), 404

    if session.get("user_role") == "student":
        owns_submission = (
            (row["user_id"] is not None and row["user_id"] == session.get("user_id"))
            or (row["user_id"] is None and row["roll_number"] == session.get("roll_number"))
        )
        if not owns_submission:
            return jsonify({"success": False, "error": "Access denied."}), 403

    is_pub = bool(row["is_published"] or row["results_published"])
    eval_status = row["evaluation_status"] or "not_started"
    eval_complete = eval_status in ("awaiting_teacher", "needs_review", "evaluated")
    score_visible = is_pub or eval_complete or (session.get("user_role") == "admin")

    resp_data = {
        "success": True,
        "is_published": is_pub,
        "published": is_pub,
        "evaluation_status": eval_status,
        "evaluation_complete": eval_complete,
        "evaluation_progress": int(row["evaluation_progress"] or 0),
        "evaluation_total_questions": int(row["evaluation_total_questions"] or 0),
        "evaluation_error": row["evaluation_error"] or ""
    }

    if score_visible:
        resp_data["score"] = round(float(row["score"] or 0.0), 1)
        resp_data["total_points"] = round(float(row["total_points"] or 0.0), 1)
        resp_data["percentage"] = round(float(row["percentage"] or 0.0), 1)

    return jsonify(resp_data)



# ---------------------------------------------------------------------------
# Live Proctoring Cockpit API: Real-time candidate telemetry & status stream
# ---------------------------------------------------------------------------
@app.route("/api/tutor/exam/<int:exam_id>/live-proctor", methods=["GET"])
@admin_required
def api_exam_live_proctor(exam_id):
    """Returns active and recent candidate telemetry for the real-time proctoring cockpit."""
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT s.id, s.exam_id, s.user_id, s.student_name, s.roll_number, s.status,
               s.warnings_count, s.score, s.total_points, s.client_ip, s.time_remaining_seconds,
               s.started_at, s.submitted_at, s.verified_face_url, s.is_face_verified,
               s.face_match_confidence, s.pause_reason, s.honeypot_snared, s.honeypot_details,
               u.profile_photo AS student_profile_photo,
               (SELECT COUNT(*) FROM violations v WHERE v.submission_id = s.id) AS violation_count,
               (SELECT v.violation_type FROM violations v WHERE v.submission_id = s.id ORDER BY v.timestamp DESC LIMIT 1) AS last_violation_type,
               (SELECT v.timestamp FROM violations v WHERE v.submission_id = s.id ORDER BY v.timestamp DESC LIMIT 1) AS last_violation_time
        FROM submissions s
        LEFT JOIN users u ON s.user_id = u.id
        WHERE s.exam_id = ?
        ORDER BY
            CASE
                WHEN s.status = 'in_progress' THEN 1
                WHEN s.status = 'pause_requested' THEN 2
                WHEN s.status = 'paused' THEN 3
                WHEN s.status = 'terminated' THEN 4
                ELSE 5
            END,
            s.started_at DESC
    """, (exam_id,))

    rows = cursor.fetchall()
    conn.close()

    candidates = []
    for r in rows:
        d = dict(r)
        candidates.append(d)

    return jsonify({
        "success": True,
        "exam_id": exam_id,
        "total_candidates": len(candidates),
        "candidates": candidates
    })


@app.route("/api/tutor/live-active-candidates", methods=["GET"])
@admin_required
def api_tutor_live_active_candidates():
    """
    Returns real-time ongoing exam attempts across all examinations for the Tutor Dashboard.
    """
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.id, s.exam_id, s.user_id, s.student_name, s.roll_number, s.status,
               s.started_at, s.time_remaining_seconds, s.warnings_count,
               e.title as exam_title, COALESCE(e.subject, 'General') as subject, e.duration_minutes
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.status IN ('in_progress', 'paused', 'pause_requested')
        ORDER BY s.started_at DESC
    """)
    rows = cursor.fetchall()
    conn.close()

    candidates = [dict(r) for r in rows]
    ongoing_count = sum(1 for c in candidates if c["status"] == "in_progress")
    paused_count = sum(1 for c in candidates if c["status"] in ("paused", "pause_requested"))

    return jsonify({
        "success": True,
        "candidates": candidates,
        "total_active": len(candidates),
        "ongoing_count": ongoing_count,
        "paused_count": paused_count
    })


@app.route("/api/tutor/submission/<int:submission_id>/force-terminate", methods=["POST"])
@admin_required
def api_tutor_force_terminate(submission_id):
    """Tutor immediately terminates an active exam session for severe malpractice."""
    data = request.get_json() or {}
    reason = (data.get("reason") or "Directly terminated by Proctor for academic malpractice.").strip()

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, exam_id, user_id, student_name, status FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()

    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    cursor.execute("""
        UPDATE submissions
        SET status = 'terminated', termination_reason = ?
        WHERE id = ?
    """, (reason, submission_id))

    # Log critical violation incident
    cursor.execute("""
        INSERT INTO violations (submission_id, violation_type, details, severity, event_code)
        VALUES (?, 'PROCTOR_MANUAL_TERMINATION', ?, 'CRITICAL', 'SEC-009')
    """, (submission_id, f"Proctor action: {reason}"))

    # Publish sync event so the student exam page can handle immediate termination
    publish_student_sync_event(
        event_type="exam_terminated",
        target_student_id=sub["user_id"],
        exam_id=sub["exam_id"],
        submission_id=submission_id,
        payload={"reason": reason, "status": "terminated"},
        conn=conn
    )

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": f"Exam attempt for {sub['student_name']} has been terminated immediately."
    })


# ---------------------------------------------------------------------------
# Silent Proctor Intercom / Candidate Warning Nudge APIs
# ---------------------------------------------------------------------------
@app.route("/api/tutor/submission/<int:submission_id>/send-message", methods=["POST"])
@admin_required
def api_send_proctor_message(submission_id):
    """Tutor sends an instant walkie-talkie voice clip or silent intercom warning notice to an active candidate."""
    data = request.get_json() or {}
    message_text = (data.get("message") or "").strip()
    severity = (data.get("severity") or "warning").strip()
    audio_payload = (data.get("audio_payload") or "").strip()

    if not message_text and not audio_payload:
        return jsonify({"success": False, "error": "Message content or voice recording required."}), 400

    if not message_text:
        message_text = "🎙️ Live Proctor Voice Intercom Alert"

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, student_name, status FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()
    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    sender_id = session.get("user_id", 0)
    cursor.execute("""
        INSERT INTO proctor_messages (submission_id, sender_id, message_text, severity, audio_payload, is_read)
        VALUES (?, ?, ?, ?, ?, 0)
    """, (submission_id, sender_id, message_text, severity, audio_payload))

    # Also log a proctor communication event into audit log
    comm_summary = f"Tutor issued formal notice: '{message_text[:80]}'"
    if audio_payload:
        comm_summary = f"Tutor transmitted live voice walkie-talkie alert: '{message_text[:80]}'"

    cursor.execute("""
        INSERT INTO violations (submission_id, violation_type, details, severity, event_code)
        VALUES (?, 'PROCTOR_COMMUNICATION_DISPATCHED', ?, 'MEDIUM', 'SEC-COM')
    """, (submission_id, comm_summary))

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": f"Walkie-talkie notice dispatched to {sub['student_name']}."
    })


@app.route("/api/submission/<int:submission_id>/proctor-messages", methods=["GET"])
@login_required
def api_get_student_proctor_messages(submission_id):
    """Student polling endpoint to retrieve unread proctor advisories, warnings, and live voice audio."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, user_id, roll_number FROM submissions WHERE id = ?", (submission_id,))
    sub = cursor.fetchone()
    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404
    if not user_can_access_submission(sub):
        conn.close()
        _record_unauthorized_submission_access(submission_id, "Unauthorized proctor messages access")
        return jsonify({"success": False, "error": "Access denied."}), 403

    try:
        cursor.execute("""
            SELECT id, message_text, severity, audio_payload, created_at
            FROM proctor_messages
            WHERE submission_id = ? AND is_read = 0
            ORDER BY created_at ASC
        """, (submission_id,))
        unread = cursor.fetchall()
    except Exception:
        # Roll back failed statement so PostgreSQL exits aborted-transaction state before fallback query.
        # Do not run DDL migrations from a GET request handler.
        try:
            conn.rollback()
        except Exception:
            pass
        cursor.execute("""
            SELECT id, message_text, severity, '' AS audio_payload, created_at
            FROM proctor_messages
            WHERE submission_id = ? AND is_read = 0
            ORDER BY created_at ASC
        """, (submission_id,))
        unread = cursor.fetchall()

    messages = [dict(m) for m in unread]

    # Only the owning student marks retrieved messages as read (active admin inspection leaves unread state intact)
    live_user = _get_live_user_account_state(session.get("user_id"))
    live_role = (live_user.get("role") or "").strip().lower() if isinstance(live_user, dict) else ""
    if messages and live_role == "student":
        msg_ids = [m["id"] for m in messages]
        placeholders = ",".join(["?"] * len(msg_ids))
        cursor.execute(
            f"UPDATE proctor_messages SET is_read = 1 WHERE submission_id = ? AND id IN ({placeholders})",
            (submission_id, *msg_ids)
        )
        conn.commit()

    conn.close()
    return jsonify({
        "success": True,
        "messages": messages
    })


# ---------------------------------------------------------------------------
# Universal Student Synchronization & Live Exam Control APIs
# ---------------------------------------------------------------------------
@app.route("/api/student/sync-events", methods=["GET"])
@login_required
def api_student_sync_events():
    """
    Authenticated incremental cursor polling endpoint for student clients.
    Returns events created after the given 'since' cursor matching the student's ID or class.
    """
    user_id = session.get("user_id")
    if session.get("user_role") != "student" and session.get("user_role") != "admin":
        return jsonify({"success": False, "error": "Access denied."}), 403

    try:
        since_cursor = int(request.args.get("since", 0))
    except (ValueError, TypeError):
        since_cursor = 0

    conn = get_connection()
    cursor = conn.cursor()

    # Determine student class
    user_class = ""
    if user_id:
        cursor.execute("SELECT class_name FROM users WHERE id = ?", (user_id,))
        u_row = cursor.fetchone()
        if u_row:
            user_class = (row_get(u_row, "class_name", "") or "").strip().lower()

    cursor.execute("""
        SELECT id, event_type, target_student_id, target_class, exam_id, submission_id, payload_json, created_at
        FROM student_sync_events
        WHERE id > ?
          AND (target_student_id IS NULL OR target_student_id = ?)
          AND (target_class IS NULL OR target_class = '' OR LOWER(target_class) = ?)
        ORDER BY id ASC
        LIMIT 50
    """, (since_cursor, user_id, user_class))
    rows = cursor.fetchall()
    conn.close()

    events = []
    max_cursor = since_cursor
    for r in rows:
        r_dict = dict(r)
        if r_dict["id"] > max_cursor:
            max_cursor = r_dict["id"]
        payload = {}
        if r_dict.get("payload_json"):
            try:
                payload = json.loads(r_dict["payload_json"])
            except Exception:
                payload = {}
        r_dict["payload"] = payload
        events.append(r_dict)

    return jsonify({
        "success": True,
        "cursor": max_cursor,
        "events": events
    })


@app.route("/api/tutor/submission/<int:submission_id>/extend-time", methods=["POST"])
@admin_required
def api_tutor_extend_time(submission_id):
    """
    Tutor extends the live duration of an active student exam attempt.
    Accredits additional minutes to time_remaining_seconds, records an audit log in
    exam_time_extensions, and dispatches an exam_time_extended sync event.
    """
    data = request.get_json(silent=True) or request.form
    try:
        minutes_to_add = int(data.get("minutes", 0))
    except (ValueError, TypeError):
        minutes_to_add = 0

    if minutes_to_add <= 0 or minutes_to_add > 180:
        return jsonify({"success": False, "error": "Extension minutes must be a positive integer between 1 and 180."}), 400

    reason = (data.get("reason") or "Tutor granted live time extension").strip()
    tutor_id = session.get("user_id")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT s.id, s.exam_id, s.user_id, s.student_name, s.status, s.time_remaining_seconds,
               e.duration_minutes
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    sub = cursor.fetchone()

    if not sub:
        conn.close()
        return jsonify({"success": False, "error": "Submission not found."}), 404

    sub_status = sub["status"]
    if sub_status not in ("in_progress", "paused", "pause_requested"):
        conn.close()
        return jsonify({"success": False, "error": f"Cannot extend time for submission with status '{sub_status}'."}), 400

    # Calculate authoritative remaining time
    current_rem = row_get(sub, "time_remaining_seconds")
    if current_rem is None:
        duration_mins = row_get(sub, "duration_minutes", 30) or 30
        prev_seconds = int(duration_mins * 60)
    else:
        prev_seconds = max(0, int(current_rem))

    added_seconds = int(minutes_to_add * 60)
    new_seconds = prev_seconds + added_seconds

    # Update submission
    cursor.execute("""
        UPDATE submissions
        SET time_remaining_seconds = ?
        WHERE id = ?
    """, (new_seconds, submission_id))

    # Record extension in audit table
    record_exam_time_extension(
        exam_id=sub["exam_id"],
        submission_id=submission_id,
        student_id=sub["user_id"],
        tutor_id=tutor_id,
        prev_seconds=prev_seconds,
        new_seconds=new_seconds,
        minutes_added=minutes_to_add,
        reason=reason,
        conn=conn
    )

    # Publish sync event for the student
    publish_student_sync_event(
        event_type="exam_time_extended",
        target_student_id=sub["user_id"],
        exam_id=sub["exam_id"],
        submission_id=submission_id,
        payload={
            "minutes_added": minutes_to_add,
            "previous_time_remaining_seconds": prev_seconds,
            "new_time_remaining_seconds": new_seconds,
            "reason": reason
        },
        conn=conn
    )

    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "message": f"Successfully added {minutes_to_add} minute(s) to {sub['student_name']}'s exam.",
        "minutes_added": minutes_to_add,
        "new_time_remaining_seconds": new_seconds
    })


@app.route("/student/result/<int:submission_id>")
@login_required
def exam_result(submission_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT s.*, e.title, e.max_warnings, e.passing_percentage, e.results_published
        FROM submissions s
        JOIN exams e ON s.exam_id = e.id
        WHERE s.id = ?
    """, (submission_id,))
    submission = cursor.fetchone()

    if not submission:
        conn.close()
        return "Result not found", 404

    # Authorization Check: Students can ONLY view their own results!
    if session.get("user_role") == "student":
        sub_uid = submission["user_id"]
        sub_roll = submission["roll_number"]
        curr_uid = session.get("user_id")
        curr_roll = session.get("roll_number")
        if (sub_uid and sub_uid != curr_uid) or (not sub_uid and sub_roll != curr_roll):
            conn.close()
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
            record_security_event(
                event_type="authorization.idor_attempt",
                severity="HIGH",
                event_category="authorization",
                actor_id=curr_uid,
                actor_role="student",
                target_resource="result",
                target_resource_id=str(submission_id),
                source_ip=client_ip,
                user_agent=request.user_agent.string if request.user_agent else None,
                endpoint=request.path,
                details={"target_owner_uid": sub_uid, "reason": "Student attempted to view another candidate's results"}
            )
            flash("Access Restricted: You can only view your own examination results.", "danger")
            return redirect(url_for("student_dashboard"))

    cursor.execute("SELECT * FROM violations WHERE submission_id = ? ORDER BY timestamp ASC", (submission_id,))
    violations = cursor.fetchall()
    conn.close()

    sub_dict = dict(submission)
    raw_pct = sub_dict.get("percentage")
    raw_pass = sub_dict.get("passing_percentage")

    try:
        pct_val = float(raw_pct) if raw_pct is not None else 0.0
    except (ValueError, TypeError):
        pct_val = 0.0

    try:
        pass_val = float(raw_pass) if raw_pass is not None else 50.0
    except (ValueError, TypeError):
        pass_val = 50.0

    # Ensure display values in template are never None
    sub_dict["percentage"] = round(pct_val, 1)
    sub_dict["score"] = round(float(sub_dict.get("score") or 0.0), 1)
    sub_dict["total_points"] = round(float(sub_dict.get("total_points") or 0.0), 1)

    is_published = bool(sub_dict.get("is_published") or sub_dict.get("results_published"))
    passed = is_published and (pct_val >= pass_val) and (sub_dict.get("status") != "terminated")

    # Admin / Tutor can always preview the provisional evaluation for review.
    if session.get("user_role") == "admin":
        is_published = True
        passed = (pct_val >= pass_val) and (sub_dict.get("status") != "terminated")

    # Students may see the AI-calculated total once grading is complete, but
    # question-level answers, correct answers, and feedback remain unpublished.
    evaluation_complete = sub_dict.get("evaluation_status") in ("awaiting_teacher", "needs_review", "evaluated")
    score_visible = is_published or evaluation_complete
    if session.get("user_role") == "student" and not score_visible:
        sub_dict["score"] = None
        sub_dict["total_points"] = None
        sub_dict["percentage"] = None
    if session.get("user_role") == "student" and not is_published:
        passed = False

    questions_review = []
    if is_published:
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM questions WHERE exam_id = ? ORDER BY id ASC", (submission["exam_id"],))
        raw_questions = cursor.fetchall()
        conn.close()

        student_answers = json.loads(submission["answers_json"]) if submission["answers_json"] else {}
        if not student_answers and row_get(submission, "progress_answers_json"):
            try:
                student_answers = json.loads(submission["progress_answers_json"])
            except Exception:
                student_answers = {}
        manual_eval = json.loads(submission["manual_evaluation_json"]) if submission["manual_evaluation_json"] else {}

        questions_review = prepare_questions_review(raw_questions, student_answers, manual_eval)

    # Educational Intelligence: Compute Weak-Area Diagnostic Breakdown
    topic_breakdown = {}
    for q in questions_review:
        topic = (q.get("topic_category") or "General Core Concept").strip()
        try:
            pts_earned = float(q.get("awarded_marks", 0.0) or 0.0)
        except (ValueError, TypeError):
            pts_earned = 0.0
        try:
            pts_max = float(q.get("points", 1.0) or 1.0)
        except (ValueError, TypeError):
            pts_max = 1.0
        if topic not in topic_breakdown:
            topic_breakdown[topic] = {"earned": 0.0, "total": 0.0, "count": 0}
        topic_breakdown[topic]["earned"] += pts_earned
        topic_breakdown[topic]["total"] += pts_max
        topic_breakdown[topic]["count"] += 1

    diagnostic_summary = []
    for topic, stats in topic_breakdown.items():
        pct = round((stats["earned"] / stats["total"] * 100), 1) if stats["total"] > 0 else 0.0
        level = "Mastered" if pct >= 80 else ("Moderate" if pct >= 50 else "Needs Revision")
        diagnostic_summary.append({
            "topic": topic,
            "earned": round(stats["earned"], 1),
            "total": round(stats["total"], 1),
            "percentage": pct,
            "status": level,
            "questions_count": stats["count"]
        })
    diagnostic_summary.sort(key=lambda x: x["percentage"])

    expected_hash = generate_submission_integrity_hash(
        sub_dict["id"],
        sub_dict["roll_number"],
        sub_dict.get("score") or 0.0,
        sub_dict.get("total_points") or 0.0,
        sub_dict.get("warnings_count") or 0,
        sub_dict.get("status") or "submitted",
        sub_dict.get("answers_json")
    )
    expected_legacy_hash = generate_legacy_submission_integrity_hash(
        sub_dict["id"], sub_dict["roll_number"], sub_dict.get("score") or 0.0,
        sub_dict.get("total_points") or 0.0, sub_dict.get("warnings_count") or 0,
        sub_dict.get("status") or "submitted"
    )

    stored_hash = sub_dict.get("integrity_hash") or ""
    # If not previously stored (historical submission), persist current valid hash
    if not stored_hash and sub_dict.get("status") in ("submitted", "terminated"):
        try:
            conn = get_connection()
            conn.cursor().execute("UPDATE submissions SET integrity_hash = ? WHERE id = ?", (expected_hash, sub_dict["id"]))
            conn.commit()
            conn.close()
            stored_hash = expected_hash
            sub_dict["integrity_hash"] = expected_hash
        except Exception:
            stored_hash = expected_hash

    # Accept valid V1 signatures for historical records; all new writes use V2.
    is_tamper_verified = bool(
        stored_hash and (
            hmac.compare_digest(stored_hash, expected_hash)
            or hmac.compare_digest(stored_hash, expected_legacy_hash)
        )
    )

    return render_template("exam_result.html",
                           submission=sub_dict,
                           violations=violations,
                           passed=passed,
                           is_published=is_published,
                           evaluation_complete=evaluation_complete,
                           score_visible=score_visible,
                           questions=questions_review,
                           diagnostic_summary=diagnostic_summary,
                           integrity_hash=stored_hash or expected_hash,
                           is_tamper_verified=is_tamper_verified)

def _recover_queued_evaluations():
    """Resume jobs that were queued but not started before the app process stopped."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id FROM submissions
        WHERE status = 'submitted' AND evaluation_status = 'queued' AND is_published = 0
        ORDER BY submitted_at ASC
    """)
    pending_ids = [row["id"] for row in cursor.fetchall()]
    conn.close()
    for pending_id in pending_ids:
        threading.Thread(
            target=_run_submission_evaluation,
            args=(pending_id,),
            daemon=True
        ).start()


# Recover persisted jobs that were waiting in the queue during a prior process shutdown.
try:
    _recover_queued_evaluations()
except Exception:
    app.logger.exception("Could not recover queued AI evaluation jobs")


if __name__ == "__main__":
    is_debug = os.environ.get("FLASK_DEBUG", "False").strip().lower() in ("true", "1", "t")
    app.run(host="127.0.0.1", port=5000, debug=is_debug)
