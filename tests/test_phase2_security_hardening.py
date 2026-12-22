"""
Isolated Phase 2 security hardening regression tests.

Covers:
1. Live DB verification in admin_required & login_required (deleted, demoted, deactivated).
2. Legacy face verification rejects ambiguous duplicate roll-number matches.
3. Proctor-message audio_payload fallback rolls back aborted PostgreSQL transactions without DDL.
4. /student/start requires student authentication and blocks legacy roll-number hijacking.
5. /api/job-status/<job_id> requires admin authorization.
6. /api/student/request-device-switch & /api/student/device-switch-status enforce ownership,
   signed status tokens, legacy non-empty roll checks, and brute-force/burst rate limits.
"""

import base64
import io
import os
import time
import pytest
from PIL import Image
from werkzeug.security import generate_password_hash

import app as app_module
import database


def _make_jpeg_bytes():
    buf = io.BytesIO()
    img = Image.new("RGB", (32, 32), color=(90, 140, 190))
    img.save(buf, format="JPEG")
    return buf.getvalue()


@pytest.fixture
def phase2_env(tmp_path, monkeypatch):
    db_path = tmp_path / "test_phase2.db"
    monkeypatch.setattr(database, "DATABASE_URL", "")
    monkeypatch.setattr(database, "DB_PATH", str(db_path))
    monkeypatch.setattr(app_module, "upload_image_to_cloud", lambda *a, **kw: (False, None))
    monkeypatch.setattr(
        "cloud_services.get_ip_intelligence",
        lambda ip: {"ip": ip, "city": "Local", "is_suspicious": False, "risk_reason": None},
    )

    if hasattr(app_module.app, "_users_is_active_cache"):
        app_module.app._users_is_active_cache.clear()
    with app_module._rate_limit_lock:
        app_module._login_attempts.clear()
        app_module._api_last_request.clear()

    database.init_db()
    app_module.app.config["TESTING"] = True

    ref_photo_rel = f"/static/profile_photos/p2_ref_{tmp_path.name}.jpg"
    ref_bytes = _make_jpeg_bytes()
    database.save_persistent_asset(ref_photo_rel.replace("/static/", ""), "image/jpeg", ref_bytes)

    conn = database.get_connection()
    cur = conn.cursor()
    pw_hash = generate_password_hash("StrongPass123!")
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (301, 'p2_admin', 'p2admin@test.local', ?, 'P2 Admin', 'admin', '', '', '', '')",
        (pw_hash,),
    )
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (302, 'p2_stu_a', 'p2a@test.local', ?, 'Student A', 'student', 'UNIQ-A', 'CSE', 'tok-p2-a', ?)",
        (pw_hash, ref_photo_rel),
    )
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (303, 'p2_stu_b', 'p2b@test.local', ?, 'Student B', 'student', 'DUP-ROLL', 'CSE', 'tok-p2-b', ?)",
        (pw_hash, ref_photo_rel),
    )
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (304, 'p2_stu_c', 'p2c@test.local', ?, 'Student C', 'student', 'dup-roll', 'CSE', 'tok-p2-c', ?)",
        (pw_hash, ref_photo_rel),
    )
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (305, 'p2_stu_blank', 'p2blank@test.local', ?, 'Student Blank', 'student', '', 'CSE', 'tok-p2-blank', '')",
        (pw_hash,),
    )
    cur.execute(
        "INSERT INTO exams (id, exam_code, title, duration_minutes, max_warnings, is_active, access_type) "
        "VALUES (701, 'P2OPEN', 'Phase 2 Open Exam', 30, 5, 1, 'all')"
    )
    # Active submission for Student A
    cur.execute(
        "INSERT INTO submissions (id, exam_id, user_id, student_name, roll_number, status, warnings_count) "
        "VALUES (801, 701, 302, 'Student A', 'UNIQ-A', 'in_progress', 0)"
    )
    # Ambiguous legacy submission with duplicate roll number
    cur.execute(
        "INSERT INTO submissions (id, exam_id, user_id, student_name, roll_number, status, warnings_count) "
        "VALUES (802, 701, NULL, 'Dup Legacy', 'DUP-ROLL', 'in_progress', 0)"
    )
    # Unique legacy submission for Student A
    cur.execute(
        "INSERT INTO submissions (id, exam_id, user_id, student_name, roll_number, status, warnings_count) "
        "VALUES (803, 701, NULL, 'Unique Legacy A', 'UNIQ-A', 'in_progress', 0)"
    )
    # Legacy submission with empty roll number
    cur.execute(
        "INSERT INTO submissions (id, exam_id, user_id, student_name, roll_number, status, warnings_count) "
        "VALUES (804, 701, NULL, 'Empty Roll Legacy', '', 'in_progress', 0)"
    )
    cur.execute(
        "INSERT INTO proctor_messages (submission_id, sender_id, message_text, severity, is_read) "
        "VALUES (801, 301, 'Check posture', 'warning', 0)"
    )
    conn.commit()
    conn.close()

    created_static = [
        os.path.join(os.path.dirname(app_module.__file__), ref_photo_rel.lstrip("/").replace("/", os.sep))
    ]
    with app_module.app.test_client() as client:
        yield client, created_static, ref_bytes

    for p in created_static:
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass
    with app_module._rate_limit_lock:
        app_module._login_attempts.clear()
        app_module._api_last_request.clear()
    if hasattr(app_module.app, "_users_is_active_cache"):
        app_module.app._users_is_active_cache.clear()


def _set_sess(client, uid, role, roll="", token="", csrf="p2-csrf-token-abcdef1234567890"):
    with client.session_transaction() as sess:
        sess.clear()
        sess["user_id"] = uid
        sess["user_role"] = role
        sess["user_name"] = f"User {uid}"
        sess["roll_number"] = roll
        sess["session_token"] = token
        sess["csrf_token"] = csrf
        now_ts = int(time.time())
        sess["_created_at"] = now_ts
        sess["_last_active"] = now_ts
    return {"X-CSRF-Token": csrf, "Origin": "http://localhost"}


def test_admin_session_revoked_when_demoted_or_deleted(phase2_env):
    client, _, _ = phase2_env
    _set_sess(client, 301, "admin")

    # Active admin succeeds
    assert client.get("/api/admin/security/overview").status_code == 200

    # Demote admin in DB while keeping stale admin session cookie -> 403 & session cleared
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE users SET role = 'student' WHERE id = 301")
    conn.commit()
    conn.close()

    res_demoted = client.get("/api/admin/security/overview")
    assert res_demoted.status_code == 403

    # Re-create stale admin session, then delete user -> 401 & session cleared
    _set_sess(client, 301, "admin")
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM users WHERE id = 301")
    conn.commit()
    conn.close()

    res_deleted = client.get("/api/admin/security/overview")
    assert res_deleted.status_code == 401

    # Deleted student also blocked on @login_required
    _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM users WHERE id = 302")
    conn.commit()
    conn.close()

    assert client.get("/api/student/active-exams").status_code == 401


def test_admin_and_student_blocked_when_is_active_zero(phase2_env):
    client, _, _ = phase2_env
    # Add optional is_active column to isolated temp DB only and clear cache
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 1")
    cur.execute("UPDATE users SET is_active = 0 WHERE id IN (301, 302)")
    conn.commit()
    conn.close()
    app_module.app._users_is_active_cache.clear()

    _set_sess(client, 301, "admin")
    assert client.get("/api/admin/security/overview").status_code == 401

    _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
    assert client.get("/api/student/active-exams").status_code == 401


def test_legacy_face_verification_rejects_duplicate_roll_numbers(phase2_env, monkeypatch):
    client, created_static, img_bytes = phase2_env
    called = {"ai": 0}

    def fake_verify(**kwargs):
        called["ai"] += 1
        return {"success": True, "is_match": True, "confidence": 91.0, "reason": "Mock match"}

    monkeypatch.setattr(app_module, "verify_faces_with_gemini", fake_verify)
    b64_img = "data:image/jpeg;base64," + base64.b64encode(img_bytes).decode("ascii")

    # Student with ambiguous duplicate roll MUST be denied 403 at ownership check (no AI call, no snapshot saved);
    # admin passes ownership check and MUST still get 409 Conflict on ambiguous reference-photo lookup.
    headers_b = _set_sess(client, 303, "student", "DUP-ROLL", "tok-p2-b")
    res_stu = client.post("/api/submission/802/verify-face-ai", data={"snapshot_base64": b64_img}, headers=headers_b)
    assert res_stu.status_code == 403
    assert called["ai"] == 0

    headers_admin = _set_sess(client, 301, "admin")
    res_adm = client.post("/api/submission/802/verify-face-ai", data={"snapshot_base64": b64_img}, headers=headers_admin)
    assert res_adm.status_code == 409
    assert called["ai"] == 0

    # Unique legacy submission (803) still works cleanly
    headers_a = _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
    res_ok = client.post("/api/submission/803/verify-face-ai", data={"snapshot_base64": b64_img}, headers=headers_a)
    assert res_ok.status_code == 200
    assert called["ai"] == 1
    v_url = res_ok.get_json().get("verified_face_url", "")
    if v_url.startswith("/static/"):
        created_static.append(os.path.join(os.path.dirname(app_module.__file__), v_url.lstrip("/").replace("/", os.sep)))


def test_proctor_messages_fallback_rolls_back_aborted_pg_transaction(phase2_env, monkeypatch):
    client, _, _ = phase2_env
    _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")

    state = {"aborted": False, "rollback_calls": 0, "ddl_attempted": False}

    class FakePgCursor:
        def __init__(self):
            self._rows = []

        def execute(self, sql, params=None):
            if "ALTER TABLE" in sql.upper():
                state["ddl_attempted"] = True
                raise AssertionError("Must not execute DDL ALTER TABLE during GET fallback")
            if state["aborted"]:
                raise RuntimeError("current transaction is aborted, commands ignored until end of transaction block")
            if "FROM submissions" in sql:
                self._rows = [{"id": 801, "user_id": 302, "roll_number": "UNIQ-A"}]
            elif "audio_payload," in sql and "'' AS audio_payload" not in sql:
                state["aborted"] = True
                raise RuntimeError("column audio_payload does not exist")
            elif "'' AS audio_payload" in sql:
                self._rows = [{"id": 1, "message_text": "Hello", "severity": "info", "audio_payload": "", "created_at": "2026-12-22 10:00:00"}]
            elif "UPDATE proctor_messages" in sql:
                self._rows = []

        def fetchone(self):
            return self._rows[0] if self._rows else None

        def fetchall(self):
            return list(self._rows)

    class FakePgConn:
        def cursor(self):
            return FakePgCursor()

        def rollback(self):
            state["aborted"] = False
            state["rollback_calls"] += 1

        def commit(self):
            pass

        def close(self):
            pass

    real_get_conn = database.get_connection

    def fake_get_conn():
        # Only intercept inside proctor-messages request; login_required uses real DB
        return FakePgConn()

    # Pre-warm Flask g live-user check by patching app_module.get_connection after auth check uses database.get_connection
    monkeypatch.setattr(app_module, "_get_live_user_account_state", lambda uid: {"id": uid, "role": "student", "active_session_token": "tok-p2-a"})
    monkeypatch.setattr(app_module, "get_connection", fake_get_conn)

    res = client.get("/api/submission/801/proctor-messages")
    assert res.status_code == 200
    assert state["rollback_calls"] == 1
    assert state["ddl_attempted"] is False
    assert len(res.get_json()["messages"]) == 1
    # Restore real reference cleanly
    monkeypatch.setattr(app_module, "get_connection", real_get_conn)


def test_student_start_requires_student_auth_and_prevents_legacy_hijack(phase2_env):
    client, _, _ = phase2_env

    # Unauthenticated POST blocked
    client.get("/login")
    with client.session_transaction() as sess:
        csrf = sess["csrf_token"]
    res_unauth = client.post(
        "/student/start",
        data={"csrf_token": csrf, "exam_code": "P2OPEN", "student_name": "Anon", "roll_number": "FAKE"},
        headers={"Origin": "http://localhost"},
        follow_redirects=False,
    )
    assert res_unauth.status_code == 302
    assert "/login" in res_unauth.headers.get("Location", "")

    # Admin redirected to tutor dashboard
    headers_admin = _set_sess(client, 301, "admin")
    res_admin = client.post(
        "/student/start",
        data={"exam_code": "P2OPEN", "student_name": "Admin", "roll_number": "ADM"},
        headers=headers_admin,
        follow_redirects=False,
    )
    assert res_admin.status_code == 302
    assert "/tutor" in res_admin.headers.get("Location", "")

    # Student B tries to hijack Student A's legacy submission (803, UNIQ-A) by spoofing roll_number form field
    headers_b = _set_sess(client, 303, "student", "DUP-ROLL", "tok-p2-b")
    res_hijack = client.post(
        "/student/start",
        data={"exam_code": "P2OPEN", "student_name": "Spoofer", "roll_number": "UNIQ-A"},
        headers=headers_b,
        follow_redirects=False,
    )
    assert res_hijack.status_code == 302
    assert "/student/exam/803" not in res_hijack.headers.get("Location", "")


def test_job_status_requires_admin(phase2_env):
    client, _, _ = phase2_env
    job_id = "test-job-secret-123"
    with app_module._job_lock:
        app_module._job_store[job_id] = {
            "status": "done",
            "result": {"questions": [{"question_text": "Secret question?", "correct_answer": "42"}]},
            "created_at": time.time(),
            "extracted_figures": [],
        }

    try:
        # Unauthenticated -> 401
        assert client.get(f"/api/job-status/{job_id}").status_code == 401

        # Student -> 403
        _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
        res_stu = client.get(f"/api/job-status/{job_id}")
        assert res_stu.status_code == 403
        assert "Secret question" not in res_stu.get_data(as_text=True)

        # Active Admin -> 200
        _set_sess(client, 301, "admin")
        res_adm = client.get(f"/api/job-status/{job_id}")
        assert res_adm.status_code == 200
        assert res_adm.get_json()["status"] == "done"
    finally:
        with app_module._job_lock:
            app_module._job_store.pop(job_id, None)


def test_device_switch_status_ownership_tokens_and_rate_limiting(phase2_env):
    client, _, _ = phase2_env

    # Obtain CSRF token
    client.get("/login")
    with client.session_transaction() as sess:
        csrf = sess["csrf_token"]
    headers = {"X-CSRF-Token": csrf, "Origin": "http://localhost"}

    # Empty-roll student cannot claim empty-roll legacy submission (804)
    res_empty = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_blank", "password": "StrongPass123!", "exam_id": 701, "submission_id": 804},
        headers=headers,
    )
    assert res_empty.status_code == 404

    # Reset burst throttle for clean next call
    with app_module._rate_limit_lock:
        app_module._api_last_request.clear()

    # Valid device-switch request returns request_id + signed status_token
    res_req = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_a", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers=headers,
    )
    assert res_req.status_code == 200
    body = res_req.get_json()
    req_id = body["request_id"]
    status_token = body["status_token"]
    assert status_token

    # Immediate repeat hits burst throttle (429)
    res_burst = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_a", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers=headers,
    )
    assert res_burst.status_code == 429

    # Unauthenticated poll without token -> 401
    assert client.get(f"/api/student/device-switch-status/{req_id}").status_code == 401

    # Wrong token -> 403
    assert client.get(f"/api/student/device-switch-status/{req_id}?token=bad-token").status_code == 403

    # Valid signed status_token via preferred X-Status-Token header -> 200
    res_hdr = client.get(
        f"/api/student/device-switch-status/{req_id}",
        headers={"X-Status-Token": status_token},
    )
    assert res_hdr.status_code == 200
    assert res_hdr.get_json()["status"] == "pending"

    # Valid signed status_token via query parameter compatibility -> 200
    res_tok = client.get(f"/api/student/device-switch-status/{req_id}?token={status_token}")
    assert res_tok.status_code == 200
    assert res_tok.get_json()["status"] == "pending"

    # Other student (B) cannot poll Student A's request -> 403
    _set_sess(client, 303, "student", "DUP-ROLL", "tok-p2-b")
    assert client.get(f"/api/student/device-switch-status/{req_id}").status_code == 403

    # Owning Student A session -> 200
    _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
    assert client.get(f"/api/student/device-switch-status/{req_id}").status_code == 200

    # Admin session -> 200
    _set_sess(client, 301, "admin")
    assert client.get(f"/api/student/device-switch-status/{req_id}").status_code == 200

    # Brute-force lockout on repeated bad passwords (6 attempts -> lockout -> 429)
    client.get("/logout")
    client.get("/login")
    with client.session_transaction() as sess:
        csrf2 = sess["csrf_token"]
    headers2 = {"X-CSRF-Token": csrf2, "Origin": "http://localhost"}
    for _ in range(6):
        with app_module._rate_limit_lock:
            app_module._api_last_request.clear()
        r_bad = client.post(
            "/api/student/request-device-switch",
            json={"identifier": "p2_stu_a", "password": "WrongPassword123!", "exam_id": 701, "submission_id": 801},
            headers=headers2,
        )
        assert r_bad.status_code == 401

    with app_module._rate_limit_lock:
        app_module._api_last_request.clear()
    r_locked = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_a", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers=headers2,
    )
    assert r_locked.status_code == 429


def test_device_switch_status_token_expiry_binding_and_account_checks(phase2_env):
    """Covers expiry, tampering, wrong IDs, domain-separated signing key, and deleted/disabled account rejection."""
    client, _, _ = phase2_env

    # Seed a pending device-switch request owned by Student A (302)
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO device_switch_requests (id, student_id, exam_id, submission_id, status) "
        "VALUES (901, 302, 701, 801, 'pending')"
    )
    conn.commit()
    conn.close()

    now_ts = int(time.time())
    valid_tok = app_module._make_device_switch_status_token(901, 302, now_ts=now_ts)
    exp_part, sig_part = valid_tok.split(".", 1)
    assert int(exp_part) == now_ts + app_module.DEVICE_SWITCH_STATUS_TOKEN_TTL_SECONDS

    # 1. Domain-separated key must differ from raw app.secret_key hash / literal
    assert app_module._get_device_switch_status_signing_key() != app_module.app.secret_key.encode("utf-8")

    # 2. Valid unexpired token works via X-Status-Token header
    res_ok = client.get("/api/student/device-switch-status/901", headers={"X-Status-Token": valid_tok})
    assert res_ok.status_code == 200
    assert res_ok.get_json()["status"] == "pending"

    # 3. Missing token without session -> 401
    assert client.get("/api/student/device-switch-status/901").status_code == 401

    # 4. Expired token (at or after expiration time) -> rejected
    exact_exp_tok = app_module._make_device_switch_status_token(901, 302, ttl_seconds=60, now_ts=now_ts - 60)
    assert app_module._verify_device_switch_status_token(exact_exp_tok, 901, 302, now_ts=now_ts - 1) is True
    assert app_module._verify_device_switch_status_token(exact_exp_tok, 901, 302, now_ts=now_ts) is False
    assert app_module._verify_device_switch_status_token(exact_exp_tok, 901, 302, now_ts=now_ts + 1) is False
    expired_tok = app_module._make_device_switch_status_token(901, 302, ttl_seconds=60, now_ts=now_ts - 120)
    res_expired = client.get("/api/student/device-switch-status/901", headers={"X-Status-Token": expired_tok})
    assert res_expired.status_code == 403
    assert expired_tok not in res_expired.get_data(as_text=True)

    # 5. Modified expiry timestamp or signature -> 403
    tampered_exp = f"{int(exp_part) + 3600}.{sig_part}"
    tampered_sig = f"{exp_part}.{'0' if sig_part[0] != '0' else '1'}{sig_part[1:]}"
    assert client.get("/api/student/device-switch-status/901", headers={"X-Status-Token": tampered_exp}).status_code == 403
    assert client.get("/api/student/device-switch-status/901", headers={"X-Status-Token": tampered_sig}).status_code == 403
    assert client.get("/api/student/device-switch-status/901", headers={"X-Status-Token": "malformed"}).status_code == 403

    # 6. Wrong request ID and wrong student ID -> rejected
    wrong_req_tok = app_module._make_device_switch_status_token(999, 302, now_ts=now_ts)
    assert client.get("/api/student/device-switch-status/901", headers={"X-Status-Token": wrong_req_tok}).status_code == 403
    assert app_module._verify_device_switch_status_token(valid_tok, 901, 303, now_ts=now_ts) is False
    assert app_module._verify_device_switch_status_token(valid_tok, 902, 302, now_ts=now_ts) is False

    # 7. Disabled student (is_active = 0) cannot poll using a valid unexpired token -> 403
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 1")
    cur.execute("UPDATE users SET is_active = 0 WHERE id = 302")
    conn.commit()
    conn.close()
    app_module.app._users_is_active_cache.clear()
    assert client.get("/api/student/device-switch-status/901", headers={"X-Status-Token": valid_tok}).status_code == 403

    # 8. Deleted student cannot poll using a valid unexpired token (404 via FK cascade or 403 fail-closed)
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM users WHERE id = 302")
    conn.commit()
    conn.close()
    res_deleted = client.get("/api/student/device-switch-status/901", headers={"X-Status-Token": valid_tok})
    assert res_deleted.status_code in (403, 404)
    assert "approved" not in (res_deleted.get_json() or {})

    # 9. Non-cascading orphan request (student deleted without FK cascade) fails closed with 403
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("PRAGMA foreign_keys = OFF")
    cur.execute(
        "INSERT INTO device_switch_requests (id, student_id, exam_id, submission_id, status) "
        "VALUES (902, 99999, 701, 801, 'pending')"
    )
    conn.commit()
    conn.close()
    orphan_tok = app_module._make_device_switch_status_token(902, 99999, now_ts=now_ts)
    assert client.get("/api/student/device-switch-status/902", headers={"X-Status-Token": orphan_tok}).status_code == 403


def test_admin_access_preserved_with_disabled_or_orphan_student_status_token(phase2_env):
    """Admin session fallback must still run when a valid status token belongs to a disabled/orphaned student."""
    client, _, _ = phase2_env
    now_ts = int(time.time())

    # Add is_active column, disable Student A (302), create request 911 for disabled student
    # and orphan request 912 for non-existent student 88888 (non-cascading DB structure).
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 1")
    cur.execute("UPDATE users SET is_active = 0 WHERE id = 302")
    cur.execute(
        "INSERT INTO device_switch_requests (id, student_id, exam_id, submission_id, status) "
        "VALUES (911, 302, 701, 801, 'pending')"
    )
    conn.commit()
    cur.execute("PRAGMA foreign_keys = OFF")
    cur.execute(
        "INSERT INTO device_switch_requests (id, student_id, exam_id, submission_id, status) "
        "VALUES (912, 88888, 701, 801, 'pending')"
    )
    conn.commit()
    conn.close()
    app_module.app._users_is_active_cache.clear()

    disabled_tok = app_module._make_device_switch_status_token(911, 302, now_ts=now_ts)
    orphan_tok = app_module._make_device_switch_status_token(912, 88888, now_ts=now_ts)
    expired_tok = app_module._make_device_switch_status_token(911, 302, ttl_seconds=60, now_ts=now_ts - 120)

    # Active admin retains access even while supplying disabled or orphaned student's valid token
    _set_sess(client, 301, "admin")
    res_adm_disabled = client.get("/api/student/device-switch-status/911", headers={"X-Status-Token": disabled_tok})
    assert res_adm_disabled.status_code == 200
    assert res_adm_disabled.get_json()["status"] == "pending"

    res_adm_orphan = client.get("/api/student/device-switch-status/912", headers={"X-Status-Token": orphan_tok})
    assert res_adm_orphan.status_code == 200
    assert res_adm_orphan.get_json()["status"] == "pending"

    # Ordinary unauthorized student (303) still denied on another student's request
    _set_sess(client, 303, "student", "DUP-ROLL", "tok-p2-b")
    assert client.get("/api/student/device-switch-status/911").status_code == 403
    assert client.get("/api/student/device-switch-status/911", headers={"X-Status-Token": disabled_tok}).status_code == 403
    assert client.get("/api/student/device-switch-status/912", headers={"X-Status-Token": orphan_tok}).status_code == 403
    assert client.get("/api/student/device-switch-status/911", headers={"X-Status-Token": "invalid.token"}).status_code == 403
    assert client.get("/api/student/device-switch-status/911", headers={"X-Status-Token": expired_tok}).status_code == 403

    # Unauthenticated requests with invalid/expired tokens still denied
    client.get("/logout")
    assert client.get("/api/student/device-switch-status/911", headers={"X-Status-Token": "invalid.token"}).status_code == 403
    assert client.get("/api/student/device-switch-status/911", headers={"X-Status-Token": expired_tok}).status_code == 403
    assert client.get("/api/student/device-switch-status/911", headers={"X-Status-Token": disabled_tok}).status_code == 403
    assert client.get("/api/student/device-switch-status/912", headers={"X-Status-Token": orphan_tok}).status_code == 403


def test_student_start_validates_live_db_role(phase2_env):
    """/student/start must validate the user's current DB role rather than trusting a stale session role."""
    client, _, _ = phase2_env

    # 1. Active admin (DB='admin', session='admin') still redirects to /tutor
    headers_adm = _set_sess(client, 301, "admin")
    res_adm = client.post(
        "/student/start",
        data={"exam_code": "P2OPEN", "student_name": "Admin", "roll_number": "ADM"},
        headers=headers_adm,
        follow_redirects=False,
    )
    assert res_adm.status_code == 302
    assert "/tutor" in res_adm.headers.get("Location", "")

    # Count submissions before role-mismatch tests
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS cnt FROM submissions")
    before_count = cur.fetchone()["cnt"]

    # 2. Student promoted to admin in DB with stale student session -> cleared & redirected to login by login_required (no exam started)
    cur.execute("UPDATE users SET role = 'admin' WHERE id = 303")
    conn.commit()
    conn.close()

    headers_promoted = _set_sess(client, 303, "student", "DUP-ROLL", "tok-p2-b")
    res_promoted = client.post(
        "/student/start",
        data={"exam_code": "P2OPEN", "student_name": "Student B", "roll_number": "DUP-ROLL"},
        headers=headers_promoted,
        follow_redirects=False,
    )
    assert res_promoted.status_code == 302
    assert "/login" in res_promoted.headers.get("Location", "")
    assert "/tutor" not in res_promoted.headers.get("Location", "")
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    # 3. Admin demoted to student in DB with stale admin session -> cleared & redirected to login (NOT /tutor)
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE users SET role = 'student' WHERE id = 301")
    conn.commit()
    conn.close()

    headers_demoted = _set_sess(client, 301, "admin")
    res_demoted = client.post(
        "/student/start",
        data={"exam_code": "P2OPEN", "student_name": "Demoted", "roll_number": "DEM"},
        headers=headers_demoted,
        follow_redirects=False,
    )
    assert res_demoted.status_code == 302
    assert "/login" in res_demoted.headers.get("Location", "")
    assert "/tutor" not in res_demoted.headers.get("Location", "")
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    # 4. Non-student/non-admin DB role ('observer') with stale student session -> cleared & redirected to login
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE users SET role = 'observer' WHERE id = 304")
    conn.commit()
    conn.close()

    headers_other = _set_sess(client, 304, "student", "DUP-ROLL", "tok-p2-c")
    res_other = client.post(
        "/student/start",
        data={"exam_code": "P2OPEN", "student_name": "Student C", "roll_number": "DUP-ROLL"},
        headers=headers_other,
        follow_redirects=False,
    )
    assert res_other.status_code == 302
    assert "/login" in res_other.headers.get("Location", "")
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS cnt FROM submissions")
    assert cur.fetchone()["cnt"] == before_count
    conn.close()

    # 5. Active student (DB='student', session='student') still resumes/starts normally
    headers_stu = _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
    res_stu = client.post(
        "/student/start",
        data={"exam_code": "P2OPEN", "student_name": "Student A", "roll_number": "UNIQ-A"},
        headers=headers_stu,
        follow_redirects=False,
    )
    assert res_stu.status_code == 302
    assert "/student/exam/801" in res_stu.headers.get("Location", "")


def test_request_device_switch_rejects_disabled_or_deleted_student(phase2_env, monkeypatch):
    """/api/student/request-device-switch must fail safely for disabled, deleted, or non-student accounts."""
    client, _, _ = phase2_env

    # Disable Student A (302) and seed an existing pending request so we also verify no status_token is re-issued
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 1")
    cur.execute("UPDATE users SET is_active = 0 WHERE id = 302")
    cur.execute(
        "INSERT INTO device_switch_requests (id, student_id, exam_id, submission_id, status) "
        "VALUES (921, 302, 701, 801, 'pending')"
    )
    conn.commit()
    conn.close()
    app_module.app._users_is_active_cache.clear()

    client.get("/login")
    with client.session_transaction() as sess:
        csrf = sess["csrf_token"]
    headers = {"X-CSRF-Token": csrf, "Origin": "http://localhost"}

    # 1. Disabled student with valid password -> 401, no status_token, no new row
    res_disabled = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_a", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers=headers,
    )
    assert res_disabled.status_code == 401
    disabled_body = res_disabled.get_json()
    assert disabled_body["success"] is False
    assert "status_token" not in disabled_body

    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS cnt FROM device_switch_requests WHERE student_id = 302")
    assert cur.fetchone()["cnt"] == 1
    cur.execute("SELECT COUNT(*) AS cnt FROM security_events WHERE event_type = 'session.revocation_violation'")
    assert cur.fetchone()["cnt"] >= 1
    conn.close()

    # 2. Deleted student (simulates deletion right after authenticate_user succeeds) -> 401, no status_token
    real_auth = app_module.authenticate_user
    monkeypatch.setattr(
        app_module,
        "authenticate_user",
        lambda ident, pw: {
            "id": 77777,
            "role": "student",
            "roll_number": "GHOST",
            "active_session_token": "tok-ghost",
            "is_active": 1,
        },
    )
    with app_module._rate_limit_lock:
        app_module._api_last_request.clear()
    res_deleted = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "ghost_student", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers=headers,
    )
    assert res_deleted.status_code == 401
    deleted_body = res_deleted.get_json()
    assert deleted_body["success"] is False
    assert "status_token" not in deleted_body

    # 3. Non-student account (admin) -> 401, no status_token
    monkeypatch.setattr(app_module, "authenticate_user", real_auth)
    with app_module._rate_limit_lock:
        app_module._api_last_request.clear()
    res_admin = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_admin", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers=headers,
    )
    assert res_admin.status_code == 401
    assert "status_token" not in res_admin.get_json()

    # 4. Re-enabled active student still creates/retrieves a device-switch request cleanly -> 200 + status_token
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE users SET is_active = 1 WHERE id = 302")
    conn.commit()
    conn.close()
    app_module.app._users_is_active_cache.clear()
    with app_module._rate_limit_lock:
        app_module._api_last_request.clear()
    res_ok = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_a", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers=headers,
    )
    assert res_ok.status_code == 200
    ok_body = res_ok.get_json()
    assert ok_body["success"] is True
    assert ok_body["request_id"] == 921
    assert ok_body["status_token"]


def test_device_switch_status_admin_session_validity(phase2_env):
    """Admin access on /api/student/device-switch-status must enforce check_session_validity()."""
    from security.session_security import ADMIN_IDLE_TIMEOUT_SECONDS, ADMIN_ABSOLUTE_LIFETIME_SECONDS
    client, _, _ = phase2_env
    now_ts = int(time.time())

    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO device_switch_requests (id, student_id, exam_id, submission_id, status) "
        "VALUES (931, 302, 701, 801, 'pending')"
    )
    conn.commit()
    conn.close()

    # 1. Valid admin session -> 200
    _set_sess(client, 301, "admin")
    assert client.get("/api/student/device-switch-status/931").status_code == 200

    # 2. Idle-expired admin session -> 401 and session cleared
    with client.session_transaction() as sess:
        sess["_last_active"] = now_ts - ADMIN_IDLE_TIMEOUT_SECONDS - 10
    res_idle = client.get("/api/student/device-switch-status/931")
    assert res_idle.status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    # 3. Absolute-lifetime-expired admin session -> 401 and session cleared
    _set_sess(client, 301, "admin")
    with client.session_transaction() as sess:
        sess["_created_at"] = now_ts - ADMIN_ABSOLUTE_LIFETIME_SECONDS - 10
    res_abs = client.get("/api/student/device-switch-status/931")
    assert res_abs.status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    # 4. Invalid admin session (corrupted timestamp & mismatched session role) -> 401 and session cleared
    _set_sess(client, 301, "admin")
    with client.session_transaction() as sess:
        sess["_last_active"] = "corrupted-ts"
    res_corrupt = client.get("/api/student/device-switch-status/931")
    assert res_corrupt.status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    _set_sess(client, 301, "student")
    res_role_mismatch = client.get("/api/student/device-switch-status/931")
    assert res_role_mismatch.status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    # 5. Valid student ownership and signed-token polling remain intact
    _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
    assert client.get("/api/student/device-switch-status/931").status_code == 200
    client.get("/logout")
    tok = app_module._make_device_switch_status_token(931, 302, now_ts=now_ts)
    assert client.get("/api/student/device-switch-status/931", headers={"X-Status-Token": tok}).status_code == 200


def test_device_switch_rate_limit_ignores_spoofed_xff_leftmost_ip(phase2_env):
    """Rotating spoofed leftmost X-Forwarded-For entries must not bypass rate limits or lockout behind ProxyFix(x_for=1)."""
    client, _, _ = phase2_env

    client.get("/login")
    with client.session_transaction() as sess:
        csrf = sess["csrf_token"]

    # 1. Burst throttle must group by trusted proxy IP (203.0.113.10), not spoofed leftmost XFF
    r1 = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_a", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers={"X-CSRF-Token": csrf, "Origin": "http://localhost", "X-Forwarded-For": "1.1.1.1, 203.0.113.10"},
    )
    assert r1.status_code == 200
    r2 = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_a", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers={"X-CSRF-Token": csrf, "Origin": "http://localhost", "X-Forwarded-For": "2.2.2.2, 203.0.113.10"},
    )
    assert r2.status_code == 429

    # 2. Brute-force IP lockout must still trigger across rotating spoofed leftmost XFF values
    for i in range(6):
        with app_module._rate_limit_lock:
            app_module._api_last_request.clear()
        rb = client.post(
            "/api/student/request-device-switch",
            json={"identifier": "p2_stu_a", "password": "WrongPassword123!", "exam_id": 701, "submission_id": 801},
            headers={"X-CSRF-Token": csrf, "Origin": "http://localhost", "X-Forwarded-For": f"10.0.0.{i + 1}, 203.0.113.20"},
        )
        assert rb.status_code == 401

    with app_module._rate_limit_lock:
        app_module._api_last_request.clear()
    r_locked = client.post(
        "/api/student/request-device-switch",
        json={"identifier": "p2_stu_a", "password": "StrongPass123!", "exam_id": 701, "submission_id": 801},
        headers={"X-CSRF-Token": csrf, "Origin": "http://localhost", "X-Forwarded-For": "10.0.0.99, 203.0.113.20"},
    )
    assert r_locked.status_code == 429


def test_login_required_invalidates_stale_session_role(phase2_env):
    """login_required must clear session and reject with 401 when session role differs from live DB role."""
    client, _, _ = phase2_env

    # 1. Normal student and admin sessions work
    _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
    assert client.get("/api/student/active-exams").status_code == 200
    _set_sess(client, 301, "admin")
    assert client.get("/api/admin/security/overview").status_code == 200

    # 2. Admin demoted to student with stale admin session -> 401 and session cleared on @login_required route
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE users SET role = 'student' WHERE id = 301")
    conn.commit()
    conn.close()

    _set_sess(client, 301, "admin")
    res_demoted = client.get("/api/student/active-exams")
    assert res_demoted.status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    # 3. Student role changed to another role ('observer') with stale student session -> 401 and session cleared
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE users SET role = 'observer' WHERE id = 303")
    conn.commit()
    conn.close()

    _set_sess(client, 303, "student", "DUP-ROLL", "tok-p2-b")
    res_changed = client.get("/api/student/active-exams")
    assert res_changed.status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    # 4. Deleted account with existing session -> 401 and session cleared
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM users WHERE id = 304")
    conn.commit()
    conn.close()

    _set_sess(client, 304, "student", "DUP-ROLL", "tok-p2-c")
    res_deleted = client.get("/api/student/active-exams")
    assert res_deleted.status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get("user_id")


def test_is_active_schema_inspection_fails_closed(phase2_env, monkeypatch):
    """Schema inspection must distinguish absent column (False) from inspection failure (None -> fail closed)."""
    client, _, _ = phase2_env

    # 1. SQLite: column genuinely does not exist -> False (cached) and account still active
    if hasattr(app_module.app, "_users_is_active_cache"):
        app_module.app._users_is_active_cache.clear()
    conn = database.get_connection()
    assert app_module._users_has_is_active_column(conn) is False
    conn.close()
    assert app_module._is_account_active({"id": 302, "role": "student"}) is True

    # 2. SQLite: schema inspection exception -> None (NOT cached), _get_live_user_account_state fails closed
    app_module.app._users_is_active_cache.clear()

    class BrokenSqliteCursor:
        def execute(self, sql, params=None):
            raise RuntimeError("sqlite pragma failure")

    class BrokenSqliteConn:
        def __init__(self):
            self.rolled_back = False

        def cursor(self):
            return BrokenSqliteCursor()

        def rollback(self):
            self.rolled_back = True

        def close(self):
            pass

    broken_sq = BrokenSqliteConn()
    assert app_module._users_has_is_active_column(broken_sq) is None
    assert broken_sq.rolled_back is True
    assert len(app_module.app._users_is_active_cache) == 0

    # Empty PRAGMA table_info result also treated as failure (None)
    class EmptyPragmaCursor:
        def execute(self, sql, params=None):
            return self

        def fetchall(self):
            return []

    class EmptyPragmaConn:
        def cursor(self):
            return EmptyPragmaCursor()

        def rollback(self):
            pass

        def close(self):
            pass

    assert app_module._users_has_is_active_column(EmptyPragmaConn()) is None
    assert len(app_module.app._users_is_active_cache) == 0

    # End-to-end: login_required rejects with 401 when schema inspection fails
    monkeypatch.setattr(app_module, "get_connection", lambda: BrokenSqliteConn())
    _set_sess(client, 302, "student", "UNIQ-A", "tok-p2-a")
    res_fail_closed = client.get("/api/student/active-exams")
    assert res_fail_closed.status_code == 401
    with client.session_transaction() as sess:
        assert not sess.get("user_id")

    # 3. PostgreSQL: query filters by table_schema = current_schema(), and failures return None + rollback (not cached)
    monkeypatch.setattr(database, "DATABASE_URL", "postgresql://example.invalid/testdb")
    app_module.app._users_is_active_cache.clear()
    captured_sql = []

    class FakePgSchemaCursor:
        def __init__(self, mode):
            self.mode = mode

        def execute(self, sql, params=None):
            captured_sql.append(sql)
            if self.mode == "error":
                raise RuntimeError("pg information_schema failure")

        def fetchone(self):
            return (1,) if self.mode == "exists" else None

    class FakePgSchemaConn:
        def __init__(self, mode):
            self.mode = mode
            self.rolled_back = False

        def cursor(self):
            return FakePgSchemaCursor(self.mode)

        def rollback(self):
            self.rolled_back = True

    pg_err = FakePgSchemaConn("error")
    assert app_module._users_has_is_active_column(pg_err) is None
    assert pg_err.rolled_back is True
    assert len(app_module.app._users_is_active_cache) == 0
    assert "table_schema = current_schema()" in captured_sql[-1].lower()
    assert "table_name = 'users'" in captured_sql[-1].lower()
    assert "column_name = 'is_active'" in captured_sql[-1].lower()

    # After recovery: column exists -> True (cached)
    assert app_module._users_has_is_active_column(FakePgSchemaConn("exists")) is True
    assert len(app_module.app._users_is_active_cache) == 1

    # Distinct DSN -> column genuinely absent -> False (cached)
    monkeypatch.setattr(database, "DATABASE_URL", "postgresql://example.invalid/otherdb")
    assert app_module._users_has_is_active_column(FakePgSchemaConn("absent")) is False
    assert len(app_module.app._users_is_active_cache) == 2

    # 4. Activation / deactivation helper semantics
    assert app_module._is_account_active({"id": 1, "role": "student", "is_active": 1}) is True
    assert app_module._is_account_active({"id": 1, "role": "student", "is_active": 0}) is False
    assert app_module._is_account_active({"id": 1, "role": "student", "is_active": "invalid"}) is False
    assert app_module._is_account_active({"id": 1, "role": "student"}) is True
    assert app_module._is_account_active(None) is False
    assert app_module._is_account_active({}) is False
    assert app_module._is_account_active("not-a-dict") is False
