"""
Isolated regression tests for submission ownership authorization hardening
and registration single-device session initialization.

Uses a temporary SQLite database per test and mocks external AI / cloud services.
Never touches production or workspace examguard.db records.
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
    img = Image.new("RGB", (32, 32), color=(120, 160, 200))
    img.save(buf, format="JPEG")
    return buf.getvalue()


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Configures app/database to run against an isolated temporary SQLite database."""
    db_path = tmp_path / "test_auth_hardening.db"
    monkeypatch.setattr(database, "DATABASE_URL", "")
    monkeypatch.setattr(database, "DB_PATH", str(db_path))
    monkeypatch.setattr(app_module, "upload_image_to_cloud", lambda *a, **kw: (False, None))

    # Avoid mutating real static directories during file write tests
    database.init_db()
    app_module.app.config["TESTING"] = True

    with app_module._mobile_cam_lock:
        app_module._mobile_camera_sessions.clear()

    # Seed isolated fixture users, exam, modern & legacy submissions, proctor message, and reference photo
    ref_photo_rel = f"/static/profile_photos/test_ref_{tmp_path.name}.jpg"
    ref_bytes = _make_jpeg_bytes()
    database.save_persistent_asset(ref_photo_rel.replace("/static/", ""), "image/jpeg", ref_bytes)

    conn = database.get_connection()
    cur = conn.cursor()
    pw_hash = generate_password_hash("StrongPass123!")
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (101, 'student_a', 'a@test.local', ?, 'Student A', 'student', 'ROLL-A', 'CSE', 'tok-a', ?)",
        (pw_hash, ref_photo_rel),
    )
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (102, 'student_b', 'b@test.local', ?, 'Student B', 'student', 'ROLL-B', 'CSE', 'tok-b', ?)",
        (pw_hash, ref_photo_rel),
    )
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (103, 'student_blank', 'blank@test.local', ?, 'Student Blank', 'student', '', 'CSE', 'tok-blank', '')",
        (pw_hash,),
    )
    cur.execute(
        "INSERT INTO users (id, username, email, password_hash, full_name, role, roll_number, class_name, active_session_token, profile_photo) "
        "VALUES (201, 'admin_u', 'admin@test.local', ?, 'Admin User', 'admin', '', '', '', '')",
        (pw_hash,),
    )
    cur.execute(
        "INSERT INTO exams (id, exam_code, title, duration_minutes, max_warnings, is_active) "
        "VALUES (501, 'AUTH01', 'Auth Hardening Test Exam', 30, 5, 1)"
    )
    # Modern submission owned by Student B
    cur.execute(
        "INSERT INTO submissions (id, exam_id, user_id, student_name, roll_number, status, warnings_count) "
        "VALUES (601, 501, 102, 'Student B', 'ROLL-B', 'in_progress', 0)"
    )
    # Legacy submission (user_id IS NULL) belonging to Student B via roll number
    cur.execute(
        "INSERT INTO submissions (id, exam_id, user_id, student_name, roll_number, status, warnings_count) "
        "VALUES (602, 501, NULL, 'Student B Legacy', 'roll-b', 'in_progress', 0)"
    )
    # Ambiguous legacy submission (user_id IS NULL AND empty roll_number) -> must fail closed for students
    cur.execute(
        "INSERT INTO submissions (id, exam_id, user_id, student_name, roll_number, status, warnings_count) "
        "VALUES (603, 501, NULL, 'Unknown Legacy', '', 'in_progress', 0)"
    )
    cur.execute(
        "INSERT INTO proctor_messages (submission_id, sender_id, message_text, severity, is_read) "
        "VALUES (601, 201, 'Private warning for Student B', 'warning', 0)"
    )
    cur.execute(
        "INSERT INTO proctor_messages (submission_id, sender_id, message_text, severity, is_read) "
        "VALUES (602, 201, 'Legacy warning for Student B', 'warning', 0)"
    )
    conn.commit()
    conn.close()

    with app_module._mobile_cam_lock:
        app_module._mobile_camera_sessions[601] = {
            "token": "pair-tok-b",
            "paired": True,
            "last_frame_ts": time.time(),
            "last_frame_url": "/static/mobile_frames/secret_b.jpg",
            "desk_objects_detected": ["cell phone"],
            "created_at": time.time(),
        }
        app_module._mobile_camera_sessions[602] = {
            "token": "pair-tok-legacy",
            "paired": True,
            "last_frame_ts": time.time(),
            "last_frame_url": "/static/mobile_frames/secret_legacy.jpg",
            "desk_objects_detected": [],
            "created_at": time.time(),
        }

    created_static_files = []
    # Track reference photo path if restored onto disk during verify-face-ai
    ref_disk_path = os.path.join(app_module.os.path.dirname(app_module.__file__), ref_photo_rel.lstrip("/").replace("/", os.sep))
    created_static_files.append(ref_disk_path)

    with app_module.app.test_client() as client:
        yield client, created_static_files, ref_bytes

    with app_module._mobile_cam_lock:
        app_module._mobile_camera_sessions.clear()

    # Cleanup any test images written to static/ during this test
    for p in created_static_files:
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass


def _set_session(client, user_id, role, roll_number, session_token, csrf_token="csrf-test-token-1234567890"):
    with client.session_transaction() as sess:
        sess.clear()
        sess["user_id"] = user_id
        sess["user_role"] = role
        sess["roll_number"] = roll_number
        sess["session_token"] = session_token
        sess["csrf_token"] = csrf_token
        now_ts = int(time.time())
        sess["_created_at"] = now_ts
        sess["_last_active"] = now_ts
    return {"X-CSRF-Token": csrf_token, "Origin": "http://localhost"}


def test_helper_user_can_access_submission_fail_closed():
    """Unit test for reusable ownership helper using live account state across modern, legacy, admin, and invalid contexts."""
    modern_b = {"id": 601, "user_id": 102, "roll_number": "ROLL-B"}
    legacy_b = {"id": 602, "user_id": None, "roll_number": " roll-b "}
    legacy_empty = {"id": 603, "user_id": None, "roll_number": ""}

    # Student A vs B
    sess_a = {"user_id": 101, "user_role": "student", "roll_number": "ROLL-A"}
    live_a = {"id": 101, "role": "student", "is_active": 1}
    sess_b = {"user_id": 102, "user_role": "student", "roll_number": "ROLL-B"}
    live_b = {"id": 102, "role": "student", "is_active": 1}
    sess_blank = {"user_id": 103, "user_role": "student", "roll_number": ""}
    live_blank = {"id": 103, "role": "student", "is_active": 1}
    sess_admin = {"user_id": 201, "user_role": "admin", "roll_number": ""}
    live_admin = {"id": 201, "role": "admin", "is_active": 1}
    sess_unknown = {"user_id": 999, "user_role": "observer", "roll_number": "ROLL-B"}
    live_unknown = {"id": 999, "role": "observer", "is_active": 1}

    assert app_module.user_can_access_submission(modern_b, sess_a, live_user=live_a) is False
    assert app_module.user_can_access_submission(modern_b, sess_b, live_user=live_b) is True
    assert app_module.user_can_access_submission(legacy_b, sess_a, live_user=live_a) is False
    assert app_module.user_can_access_submission(legacy_b, sess_b, live_user=live_b) is True
    assert app_module.user_can_access_submission(legacy_empty, sess_blank, live_user=live_blank) is False
    assert app_module.user_can_access_submission(modern_b, sess_admin, live_user=live_admin) is True
    assert app_module.user_can_access_submission(legacy_empty, sess_admin, live_user=live_admin) is True
    assert app_module.user_can_access_submission(modern_b, sess_unknown, live_user=live_unknown) is False
    assert app_module.user_can_access_submission(None, sess_admin, live_user=live_admin) is False
    assert app_module.user_can_access_submission(modern_b, {}, live_user=live_admin) is False

    # Stale admin session must NOT grant admin access when live DB role is demoted, disabled, missing, or invalid
    live_demoted_admin = {"id": 201, "role": "student", "is_active": 1}
    live_disabled_admin = {"id": 201, "role": "admin", "is_active": 0}
    live_wrong_id = {"id": 999, "role": "admin", "is_active": 1}
    assert app_module.user_can_access_submission(modern_b, sess_admin, live_user=live_demoted_admin) is False
    assert app_module.user_can_access_submission(legacy_b, sess_admin, live_user=live_demoted_admin) is False
    assert app_module.user_can_access_submission(modern_b, sess_admin, live_user=live_disabled_admin) is False
    assert app_module.user_can_access_submission(modern_b, sess_admin, live_user=live_wrong_id) is False
    assert app_module.user_can_access_submission(modern_b, sess_admin, live_user={"role": "admin", "is_active": 1}) is False
    assert app_module.user_can_access_submission(modern_b, sess_admin, live_user=None) is False
    assert app_module.user_can_access_submission(modern_b, sess_admin, live_user="invalid") is False

    # Roll number collision must NEVER grant access to a modern submission with a different user_id
    sess_colliding_roll = {"user_id": 101, "user_role": "student", "roll_number": "ROLL-B"}
    assert app_module.user_can_access_submission(modern_b, sess_colliding_roll, live_user=live_a) is False


def test_student_a_cannot_read_or_mark_student_b_proctor_messages(isolated_env):
    client, _, _ = isolated_env
    _set_session(client, 101, "student", "ROLL-A", "tok-a")

    res = client.get("/api/submission/601/proctor-messages?user_id=102")
    assert res.status_code == 403
    assert res.get_json()["success"] is False

    # Student B's message must remain unread
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT is_read FROM proctor_messages WHERE submission_id = 601")
    assert cur.fetchone()["is_read"] == 0

    # Security event recorded without leaking student names or roll numbers
    cur.execute("SELECT event_type, details_json FROM security_events WHERE event_type = 'authorization.idor_attempt'")
    ev = cur.fetchone()
    conn.close()
    assert ev is not None
    assert "Student B" not in ev["details_json"]
    assert "ROLL-B" not in ev["details_json"]


def test_student_b_and_admin_can_access_proctor_messages(isolated_env):
    client, _, _ = isolated_env

    # Admin inspection succeeds without marking Student B's messages as read
    _set_session(client, 201, "admin", "", "")
    res_admin = client.get("/api/submission/601/proctor-messages")
    assert res_admin.status_code == 200
    assert len(res_admin.get_json()["messages"]) == 1

    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT is_read FROM proctor_messages WHERE submission_id = 601")
    assert cur.fetchone()["is_read"] == 0
    conn.close()

    # Owning Student B reads and marks message as read
    _set_session(client, 102, "student", "ROLL-B", "tok-b")
    res_owner = client.get("/api/submission/601/proctor-messages")
    assert res_owner.status_code == 200
    assert len(res_owner.get_json()["messages"]) == 1

    res_owner_again = client.get("/api/submission/601/proctor-messages")
    assert res_owner_again.status_code == 200
    assert len(res_owner_again.get_json()["messages"]) == 0


def test_mobile_camera_status_and_pair_token_authorization(isolated_env):
    client, _, _ = isolated_env

    # Student A blocked from Student B's mobile status & pairing token
    _set_session(client, 101, "student", "ROLL-A", "tok-a")
    res_status_a = client.get("/api/submission/601/mobile-status")
    assert res_status_a.status_code == 403
    assert "secret_b.jpg" not in res_status_a.get_data(as_text=True)

    res_pair_a = client.get("/api/submission/601/mobile-pair-token")
    assert res_pair_a.status_code == 403

    # Owning Student B allowed
    _set_session(client, 102, "student", "ROLL-B", "tok-b")
    res_status_b = client.get("/api/submission/601/mobile-status")
    assert res_status_b.status_code == 200
    assert res_status_b.get_json()["paired"] is True
    assert res_status_b.get_json()["last_frame_url"] == "/static/mobile_frames/secret_b.jpg"

    res_pair_b = client.get("/api/submission/601/mobile-pair-token")
    assert res_pair_b.status_code == 200
    assert res_pair_b.get_json()["success"] is True

    # Admin allowed
    _set_session(client, 201, "admin", "", "")
    assert client.get("/api/submission/601/mobile-status").status_code == 200
    assert client.get("/api/submission/601/mobile-pair-token").status_code == 200


def test_verify_face_ai_and_upload_answer_authorization(isolated_env, monkeypatch):
    client, created_static_files, img_bytes = isolated_env
    called = {"gemini": 0}

    def fake_verify(**kwargs):
        called["gemini"] += 1
        return {"success": True, "is_match": True, "confidence": 92.0, "reason": "Mock match"}

    monkeypatch.setattr(app_module, "verify_faces_with_gemini", fake_verify)
    b64_img = "data:image/jpeg;base64," + base64.b64encode(img_bytes).decode("ascii")

    # Student A cannot verify Student B's modern submission or create violations on it
    headers_a = _set_session(client, 101, "student", "ROLL-A", "tok-a")
    res_face_a = client.post(
        "/api/submission/601/verify-face-ai",
        data={"snapshot_base64": b64_img, "user_id": "102"},
        headers=headers_a,
    )
    assert res_face_a.status_code == 403
    assert called["gemini"] == 0

    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT warnings_count FROM submissions WHERE id = 601")
    assert cur.fetchone()["warnings_count"] == 0
    cur.execute("SELECT COUNT(*) AS cnt FROM violations WHERE submission_id = 601")
    assert cur.fetchone()["cnt"] == 0
    conn.close()

    # Student A cannot upload answer image to Student B's submission
    res_up_a = client.post(
        "/api/submission/601/upload-answer-image",
        data={"question_id": "1", "answer_image": (io.BytesIO(img_bytes), "ans.jpg")},
        content_type="multipart/form-data",
        headers=headers_a,
    )
    assert res_up_a.status_code == 403

    # Owning Student B can verify their own face (with mocked AI)
    headers_b = _set_session(client, 102, "student", "ROLL-B", "tok-b")
    res_face_b = client.post(
        "/api/submission/601/verify-face-ai",
        data={"snapshot_base64": b64_img},
        headers=headers_b,
    )
    assert res_face_b.status_code == 200
    face_data = res_face_b.get_json()
    assert face_data["success"] is True
    assert face_data["is_match"] is True
    assert called["gemini"] == 1
    if face_data.get("verified_face_url", "").startswith("/static/"):
        created_static_files.append(
            os.path.join(os.path.dirname(app_module.__file__), face_data["verified_face_url"].lstrip("/").replace("/", os.sep))
        )


def test_legacy_submission_authorization_enforced(isolated_env, monkeypatch):
    client, created_static_files, img_bytes = isolated_env
    called = {"gemini": 0}

    def fake_verify(**kwargs):
        called["gemini"] += 1
        return {"success": True, "is_match": True, "confidence": 90.0, "reason": "Mock legacy match"}

    monkeypatch.setattr(app_module, "verify_faces_with_gemini", fake_verify)
    b64_img = "data:image/jpeg;base64," + base64.b64encode(img_bytes).decode("ascii")

    # Student A denied across all endpoints on Student B's legacy submission (602)
    headers_a = _set_session(client, 101, "student", "ROLL-A", "tok-a")
    assert client.get("/api/submission/602/proctor-messages").status_code == 403
    assert client.get("/api/submission/602/mobile-status").status_code == 403
    assert client.get("/api/submission/602/mobile-pair-token").status_code == 403
    assert client.post(
        "/api/submission/602/verify-face-ai",
        data={"snapshot_base64": b64_img},
        headers=headers_a,
    ).status_code == 403
    assert called["gemini"] == 0

    # Student with empty roll number denied on ambiguous legacy submission (603)
    headers_blank = _set_session(client, 103, "student", "", "tok-blank")
    assert client.get("/api/submission/603/proctor-messages").status_code == 403
    assert client.get("/api/submission/603/mobile-status").status_code == 403
    assert client.post(
        "/api/submission/603/verify-face-ai",
        data={"snapshot_base64": b64_img},
        headers=headers_blank,
    ).status_code == 403

    # Owning Student B (case-insensitive roll match) allowed on legacy submission (602)
    headers_b = _set_session(client, 102, "student", "ROLL-B", "tok-b")
    assert client.get("/api/submission/602/proctor-messages").status_code == 200
    assert client.get("/api/submission/602/mobile-status").status_code == 200
    assert client.get("/api/submission/602/mobile-pair-token").status_code == 200
    res_legacy_face = client.post(
        "/api/submission/602/verify-face-ai",
        data={"snapshot_base64": b64_img},
        headers=headers_b,
    )
    assert res_legacy_face.status_code == 200
    assert called["gemini"] == 1
    face_data = res_legacy_face.get_json()
    if face_data.get("verified_face_url", "").startswith("/static/"):
        created_static_files.append(
            os.path.join(os.path.dirname(app_module.__file__), face_data["verified_face_url"].lstrip("/").replace("/", os.sep))
        )


def test_registration_creates_rotated_single_device_session(isolated_env):
    client, created_static_files, img_bytes = isolated_env

    # Obtain initial CSRF token via GET /register
    assert client.get("/register").status_code == 200
    with client.session_transaction() as sess:
        initial_csrf = sess["csrf_token"]

    res = client.post(
        "/register",
        data={
            "csrf_token": initial_csrf,
            "full_name": "New Student",
            "roll_number": "ROLL-NEW-1",
            "username": "new_student_1",
            "email": "newstudent1@example.com",
            "class_name": "CSE",
            "password": "StrongPassword123!",
            "profile_photo": (io.BytesIO(img_bytes), "selfie.jpg"),
        },
        content_type="multipart/form-data",
        headers={"Origin": "http://localhost"},
        follow_redirects=False,
    )
    assert res.status_code == 302
    assert "/student/dashboard" in res.headers.get("Location", "")

    with client.session_transaction() as sess:
        reg_uid = sess.get("user_id")
        reg_token = sess.get("session_token")
        new_csrf = sess.get("csrf_token")
        created_at = sess.get("_created_at")
        last_active = sess.get("_last_active")
        profile_photo = sess.get("profile_photo", "")

    if profile_photo.startswith("/static/"):
        created_static_files.append(
            os.path.join(os.path.dirname(app_module.__file__), profile_photo.lstrip("/").replace("/", os.sep))
        )

    assert reg_uid is not None
    assert reg_token and len(reg_token) >= 32
    assert new_csrf != initial_csrf  # session rotated on registration
    assert created_at is not None and last_active is not None

    # DB record must store the exact same active_session_token
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT active_session_token FROM users WHERE id = ?", (reg_uid,))
    db_token = cur.fetchone()["active_session_token"]
    assert db_token == reg_token

    # Single-device enforcement: replacing DB token must invalidate the newly registered session
    cur.execute("UPDATE users SET active_session_token = 'replacement-device-token' WHERE id = ?", (reg_uid,))
    conn.commit()
    conn.close()

    res_displaced = client.get("/api/student/active-exams")
    assert res_displaced.status_code == 401
    assert "another device" in res_displaced.get_json()["error"].lower()


def test_demoted_disabled_deleted_admin_loses_submission_access(isolated_env, monkeypatch):
    """
    Regression test: @login_required submission routes must derive admin privileges
    from the live database account role/status, never a stale session['user_role'].
    """
    client, created_static_files, img_bytes = isolated_env
    called = {"gemini": 0}

    def fake_verify(**kwargs):
        called["gemini"] += 1
        return {"success": True, "is_match": True, "confidence": 91.0, "reason": "Mock match"}

    monkeypatch.setattr(app_module, "verify_faces_with_gemini", fake_verify)
    b64_img = "data:image/jpeg;base64," + base64.b64encode(img_bytes).decode("ascii")

    # 1. Active DB admin can access Student B's modern (601) and legacy (602) submissions
    headers_admin = _set_session(client, 201, "admin", "", "")
    assert client.get("/api/submission/601/proctor-messages").status_code == 200
    assert client.get("/api/submission/601/mobile-status").status_code == 200
    assert client.get("/api/submission/601/mobile-pair-token").status_code == 200
    assert client.get("/api/submission/602/proctor-messages").status_code == 200
    assert client.get("/api/submission/602/mobile-status").status_code == 200

    # Student B's message must remain unread after active admin inspection
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("SELECT is_read FROM proctor_messages WHERE submission_id = 601")
    assert cur.fetchone()["is_read"] == 0

    # 2. Demote admin (201) to 'student' in DB while keeping stale admin session cookie
    cur.execute("UPDATE users SET role = 'student' WHERE id = 201")
    conn.commit()
    conn.close()

    headers_stale_admin = _set_session(client, 201, "admin", "", "")
    assert client.get("/api/submission/601/proctor-messages").status_code == 403
    assert client.get("/api/submission/601/mobile-status").status_code == 403
    assert client.get("/api/submission/601/mobile-pair-token").status_code == 403
    assert client.post(
        "/api/submission/601/verify-face-ai",
        data={"snapshot_base64": b64_img},
        headers=headers_stale_admin,
    ).status_code == 403
    assert client.post(
        "/api/submission/601/upload-answer-image",
        data={"question_id": "1", "answer_image": (io.BytesIO(img_bytes), "ans.jpg")},
        content_type="multipart/form-data",
        headers=headers_stale_admin,
    ).status_code == 403
    assert client.get("/api/submission/602/proctor-messages").status_code == 403
    assert client.get("/api/submission/602/mobile-status").status_code == 403
    assert client.post(
        "/api/submission/602/verify-face-ai",
        data={"snapshot_base64": b64_img},
        headers=headers_stale_admin,
    ).status_code == 403
    assert called["gemini"] == 0

    # 3. Restore role='admin' and disable account (is_active = 0) -> 401 across endpoints
    conn = database.get_connection()
    cur = conn.cursor()
    cur.execute("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 1")
    cur.execute("UPDATE users SET role = 'admin', is_active = 0 WHERE id = 201")
    conn.commit()
    conn.close()
    if hasattr(app_module.app, "_users_is_active_cache"):
        app_module.app._users_is_active_cache.clear()

    try:
        headers_disabled = _set_session(client, 201, "admin", "", "")
        assert client.get("/api/submission/601/proctor-messages").status_code == 401
        headers_disabled = _set_session(client, 201, "admin", "", "")
        assert client.get("/api/submission/601/mobile-status").status_code == 401
        headers_disabled = _set_session(client, 201, "admin", "", "")
        assert client.get("/api/submission/601/mobile-pair-token").status_code == 401
        headers_disabled = _set_session(client, 201, "admin", "", "")
        assert client.post(
            "/api/submission/601/verify-face-ai",
            data={"snapshot_base64": b64_img},
            headers=headers_disabled,
        ).status_code == 401
        headers_disabled = _set_session(client, 201, "admin", "", "")
        assert client.post(
            "/api/submission/601/upload-answer-image",
            data={"question_id": "1", "answer_image": (io.BytesIO(img_bytes), "ans.jpg")},
            content_type="multipart/form-data",
            headers=headers_disabled,
        ).status_code == 401

        # 4. Deleted admin -> 401 across endpoints
        conn = database.get_connection()
        cur = conn.cursor()
        cur.execute("DELETE FROM users WHERE id = 201")
        conn.commit()
        conn.close()

        _set_session(client, 201, "admin", "", "")
        assert client.get("/api/submission/601/proctor-messages").status_code == 401
        _set_session(client, 201, "admin", "", "")
        assert client.get("/api/submission/601/mobile-status").status_code == 401
        headers_deleted = _set_session(client, 201, "admin", "", "")
        assert client.post(
            "/api/submission/601/verify-face-ai",
            data={"snapshot_base64": b64_img},
            headers=headers_deleted,
        ).status_code == 401
        assert called["gemini"] == 0
        headers_deleted = _set_session(client, 201, "admin", "", "")
        assert client.post(
            "/api/submission/601/upload-answer-image",
            data={"question_id": "1", "answer_image": (io.BytesIO(img_bytes), "ans.jpg")},
            content_type="multipart/form-data",
            headers=headers_deleted,
        ).status_code == 401
        _set_session(client, 201, "admin", "", "")
        assert client.get("/api/submission/601/mobile-pair-token").status_code == 401

        # 5. Normal student modern & legacy ownership still works
        headers_b = _set_session(client, 102, "student", "ROLL-B", "tok-b")
        assert client.get("/api/submission/601/proctor-messages").status_code == 200
        assert client.get("/api/submission/601/mobile-status").status_code == 200
        assert client.get("/api/submission/602/mobile-status").status_code == 200
        res_b_face = client.post(
            "/api/submission/602/verify-face-ai",
            data={"snapshot_base64": b64_img},
            headers=headers_b,
        )
        assert res_b_face.status_code == 200
        assert called["gemini"] == 1
        v_url = res_b_face.get_json().get("verified_face_url", "")
        if v_url.startswith("/static/"):
            created_static_files.append(
                os.path.join(os.path.dirname(app_module.__file__), v_url.lstrip("/").replace("/", os.sep))
            )
    finally:
        if hasattr(app_module.app, "_users_is_active_cache"):
            app_module.app._users_is_active_cache.clear()
