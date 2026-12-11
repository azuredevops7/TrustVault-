import hashlib, json, os, re, secrets, sqlite3, threading, uuid
from datetime import datetime, timezone
from flask import Flask, g, jsonify, request, send_file, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,pass_hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'user');
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY,owner_id INTEGER NOT NULL REFERENCES users(id),name TEXT NOT NULL,mime TEXT NOT NULL,
  file TEXT NOT NULL,size INTEGER NOT NULL,created TEXT NOT NULL,deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS grants(doc_id TEXT NOT NULL REFERENCES docs(id),user_id INTEGER NOT NULL REFERENCES users(id),
  level TEXT NOT NULL CHECK(level IN('view','download')),PRIMARY KEY(doc_id,user_id));
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT NOT NULL,actor_id INTEGER,actor_email TEXT,
  action TEXT NOT NULL,doc_id TEXT,detail TEXT,prev_hash TEXT NOT NULL,hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit is append-only');END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit is append-only');END;
"""
UUID_RE = re.compile(r"^[0-9a-f-]{36}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()


def create_app(db_path=None, data_dir=None):
    data = data_dir or os.environ.get("DATA_DIR") or os.path.join(os.path.dirname(__file__), "data")
    files = os.path.join(data, "files")
    os.makedirs(files, exist_ok=True)
    db = sqlite3.connect(db_path or os.path.join(data, "trustvault.db"), check_same_thread=False,
                         isolation_level=None, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    lock, fails = threading.Lock(), {}

    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
    app.db = db

    # ---------- audit: append-only + hash chain ----------
    def chain(prev, r):
        return sha(json.dumps([prev, r["ts"], r["actor_id"], r["actor_email"], r["action"], r["doc_id"], r["detail"]]))

    def log(user, action, doc_id=None, detail=None, email=None):
        with lock:
            db.execute("BEGIN IMMEDIATE")
            try:
                last = db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
                prev = last["hash"] if last else "GENESIS"
                r = dict(ts=datetime.now(timezone.utc).isoformat(), actor_id=user["id"] if user else None,
                         actor_email=user["email"] if user else email, action=action, doc_id=doc_id, detail=detail)
                db.execute("INSERT INTO audit(ts,actor_id,actor_email,action,doc_id,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)",
                           (r["ts"], r["actor_id"], r["actor_email"], action, doc_id, detail, prev, chain(prev, r)))
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK"); raise

    def verify_chain():
        prev = "GENESIS"
        for r in db.execute("SELECT * FROM audit ORDER BY seq").fetchall():
            if r["prev_hash"] != prev or r["hash"] != chain(prev, dict(r)):
                return {"ok": False, "broken_at": r["seq"]}
            prev = r["hash"]
        return {"ok": True}
    app.verify_chain = verify_chain

    # ---------- sessions / auth ----------
    @app.before_request
    def load_user():
        g.user = None
        t = request.cookies.get("tv")
        if t:
            g.user = db.execute("SELECT u.id,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id "
                                "WHERE s.token_hash=? AND s.expires>?", (sha(t), __import__("time").time())).fetchone()

    @app.after_request
    def headers(resp):
        resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                             "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        return resp

    def start_session(resp, uid):
        t = secrets.token_hex(32)
        db.execute("INSERT INTO sessions VALUES(?,?,?)", (sha(t), uid, __import__("time").time() + 7 * 86400))
        resp.set_cookie("tv", t, httponly=True, samesite="Strict", max_age=7 * 86400,
                        secure=os.environ.get("FLASK_ENV") == "production" or os.environ.get("PRODUCTION") == "1")
        return resp

    def err(msg, code): return jsonify(error=msg), code

    def auth(f):
        def w(*a, **k):
            return f(*a, **k) if g.user else err("login required", 401)
        w.__name__ = f.__name__
        return w

    def body(): return request.get_json(silent=True) or {}

    @app.errorhandler(413)
    def too_big(e): return err("file too large", 413)

    @app.post("/api/signup")
    def signup():
        b = body(); email = str(b.get("email", "")).strip().lower(); pw = b.get("password")
        if len(email) > 254 or not EMAIL_RE.match(email) or not isinstance(pw, str) or not 8 <= len(pw) <= 200:
            return err("valid email and 8+ char password required", 400)
        if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return err("email taken", 409)
        admin = (os.environ.get("ADMIN_EMAIL") or "").lower()
        role = "admin" if admin and admin == email else "user"
        uid = db.execute("INSERT INTO users(email,pass_hash,role) VALUES(?,?,?)",
                         (email, generate_password_hash(pw), role)).lastrowid
        log({"id": uid, "email": email}, "signup")
        return start_session(jsonify(id=uid, email=email, role=role), uid)

    @app.post("/api/login")
    def login():
        import time
        b = body(); email = str(b.get("email", "")).strip().lower(); k = (email, request.remote_addr)
        n, t = fails.get(k, (0, time.time()))
        if time.time() - t > 600: n, t = 0, time.time()
        if n >= 10: return err("too many attempts", 429)
        u = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        pw = b.get("password")
        if not u or not isinstance(pw, str) or not check_password_hash(u["pass_hash"], pw):
            fails[k] = (n + 1, t); log(None, "login_failed", email=email)
            return err("invalid credentials", 401)
        fails.pop(k, None); log(u, "login")
        return start_session(jsonify(id=u["id"], email=u["email"], role=u["role"]), u["id"])

    @app.post("/api/logout")
    def logout():
        t = request.cookies.get("tv")
        if t: db.execute("DELETE FROM sessions WHERE token_hash=?", (sha(t),))
        r = jsonify(ok=True); r.delete_cookie("tv"); return r

    @app.get("/api/me")
    @auth
    def me(): return jsonify(dict(g.user))

    # ---------- documents ----------
    @app.post("/api/docs")
    @auth
    def upload():
        f = request.files.get("file")
        if not f: return err("file required", 400)
        disk, doc_id = secrets.token_hex(16), str(uuid.uuid4())
        path = os.path.join(files, disk); f.save(path)
        name = os.path.basename((f.filename or "file").replace("\\", "/"))[:200] or "file"
        db.execute("INSERT INTO docs VALUES(?,?,?,?,?,?,?,0)", (doc_id, g.user["id"], name,
                   f.mimetype or "application/octet-stream", disk, os.path.getsize(path),
                   datetime.now(timezone.utc).isoformat()))
        log(g.user, "upload", doc_id, name)
        return jsonify(id=doc_id), 201

    @app.get("/api/docs")
    @auth
    def list_docs():
        owned = db.execute("SELECT id,name,size,created FROM docs WHERE owner_id=? AND deleted=0 ORDER BY created DESC", (g.user["id"],)).fetchall()
        shared = db.execute("SELECT d.id,d.name,d.size,g.level,u.email owner FROM grants g JOIN docs d ON d.id=g.doc_id "
                            "JOIN users u ON u.id=d.owner_id WHERE g.user_id=? AND d.deleted=0", (g.user["id"],)).fetchall()
        return jsonify(owned=[dict(r) for r in owned], shared=[dict(r) for r in shared])

    def load_doc(i):
        return db.execute("SELECT * FROM docs WHERE id=? AND deleted=0", (i,)).fetchone() if UUID_RE.match(i) else None

    def content_level(u, d):  # live DB read on every request -> revoke is immediate
        if d["owner_id"] == u["id"]: return "owner"
        r = db.execute("SELECT level FROM grants WHERE doc_id=? AND user_id=?", (d["id"], u["id"])).fetchone()
        return r["level"] if r else None

    def can_manage(u, d): return d["owner_id"] == u["id"] or u["role"] == "admin"

    def manage(f):  # same 404 for "no such doc" and "not yours": ids can't be probed
        def w(doc_id):
            d = load_doc(doc_id)
            if not d: return err("not found", 404)
            if not can_manage(g.user, d):
                log(g.user, "access_denied", d["id"], f"{request.method} {request.endpoint}")
                return err("not found", 404)
            g.doc = d
            return f()
        w.__name__ = f.__name__
        return w

    def serve(mode):
        def h(doc_id):
            d = load_doc(doc_id); lvl = d and content_level(g.user, d)
            ok = lvl and (mode == "view" or lvl in ("owner", "download"))
            if not ok:
                if d: log(g.user, "access_denied", d["id"], mode)
                return err("insufficient permission", 403) if lvl else err("not found", 404)
            log(g.user, mode, d["id"])
            r = send_file(os.path.join(files, d["file"]), mimetype=d["mime"], as_attachment=(mode == "download"),
                          download_name=d["name"], conditional=False, etag=False)
            r.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
            return r
        h.__name__ = "serve_" + mode
        return h
    app.add_url_rule("/api/docs/<doc_id>/view", view_func=auth(serve("view")))
    app.add_url_rule("/api/docs/<doc_id>/download", view_func=auth(serve("download")))

    @app.post("/api/docs/<doc_id>/share")
    @auth
    @manage
    def share():
        b = body(); email = str(b.get("email", "")).strip().lower(); level = b.get("level")
        if level not in ("view", "download"): return err("level must be view or download", 400)
        t = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if not t: return err("no such user", 404)
        if t["id"] == g.doc["owner_id"]: return err("owner already has access", 400)
        db.execute("INSERT INTO grants VALUES(?,?,?) ON CONFLICT(doc_id,user_id) DO UPDATE SET level=excluded.level",
                   (g.doc["id"], t["id"], level))
        log(g.user, "share", g.doc["id"], f"{email}:{level}")
        return jsonify(ok=True)

    @app.post("/api/docs/<doc_id>/revoke")
    @auth
    @manage
    def revoke():
        email = str(body().get("email", "")).strip().lower()
        t = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if not t or db.execute("DELETE FROM grants WHERE doc_id=? AND user_id=?", (g.doc["id"], t["id"])).rowcount == 0:
            return err("no such grant", 404)
        log(g.user, "revoke", g.doc["id"], email)
        return jsonify(ok=True)

    @app.get("/api/docs/<doc_id>/grants")
    @auth
    @manage
    def grants():
        rows = db.execute("SELECT u.email,g.level FROM grants g JOIN users u ON u.id=g.user_id WHERE g.doc_id=?", (g.doc["id"],)).fetchall()
        return jsonify([dict(r) for r in rows])

    @app.delete("/api/docs/<doc_id>")
    @auth
    @manage
    def delete():
        db.execute("UPDATE docs SET deleted=1 WHERE id=?", (g.doc["id"],))
        db.execute("DELETE FROM grants WHERE doc_id=?", (g.doc["id"],))
        log(g.user, "delete", g.doc["id"])
        try: os.unlink(os.path.join(files, g.doc["file"]))
        except OSError: pass
        return jsonify(ok=True)

    # ---------- audit (read-only; no write routes exist) ----------
    COLS = "seq,ts,actor_email,action,doc_id,detail,hash"

    @app.get("/api/docs/<doc_id>/audit")
    @auth
    def doc_audit(doc_id):
        d = UUID_RE.match(doc_id) and db.execute("SELECT * FROM docs WHERE id=?", (doc_id,)).fetchone()
        if not d or not can_manage(g.user, d): return err("not found", 404)
        return jsonify([dict(r) for r in db.execute(f"SELECT {COLS} FROM audit WHERE doc_id=? ORDER BY seq", (doc_id,))])

    @app.get("/api/audit")
    @auth
    def all_audit():
        if g.user["role"] != "admin": return err("admin only", 403)
        return jsonify([dict(r) for r in db.execute(f"SELECT {COLS} FROM audit ORDER BY seq")])

    @app.get("/api/audit/verify")
    @auth
    def verify():
        return jsonify(verify_chain()) if g.user["role"] == "admin" else err("admin only", 403)

    @app.get("/")
    def index(): return send_from_directory(os.path.join(os.path.dirname(__file__), "public"), "index.html")

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=int(os.environ.get("PORT", 3000)))
