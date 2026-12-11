import io, os, sys, pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from app import create_app

@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_EMAIL", "admin@x.io")
    app = create_app(":memory:", str(tmp_path))
    def user(email):
        c = app.test_client()
        assert c.post("/api/signup", json={"email": email, "password": "password123"}).status_code == 200
        return c
    return app, user

def up(c, txt=b"SECRET"):
    return c.post("/api/docs", data={"file": (io.BytesIO(txt), "a.txt")}, content_type="multipart/form-data").json["id"]

def actions(app, i): return [r["action"] for r in app.db.execute("SELECT action FROM audit WHERE doc_id=? ORDER BY seq", (i,))]

def test_private_by_default_G1(env):
    app, user = env; o, m = user("o1@x.io"), user("m1@x.io"); i = up(o)
    for p in ("view", "download"): assert m.get(f"/api/docs/{i}/{p}").status_code == 404
    assert app.test_client().get(f"/api/docs/{i}/view").status_code == 401
    assert m.get("/api/docs/not-an-id/view").status_code == 404
    assert m.get(f"/api/docs/{i}/audit").status_code == 404
    assert m.get("/api/docs").json["shared"] == []

def test_permission_levels_G3(env):
    app, user = env; o, v, d = user("o2@x.io"), user("v2@x.io"), user("d2@x.io"); i = up(o)
    o.post(f"/api/docs/{i}/share", json={"email": "v2@x.io", "level": "view"})
    o.post(f"/api/docs/{i}/share", json={"email": "d2@x.io", "level": "download"})
    assert v.get(f"/api/docs/{i}/view").data == b"SECRET"
    assert v.get(f"/api/docs/{i}/download").status_code == 403
    assert d.get(f"/api/docs/{i}/download").data == b"SECRET"
    assert v.post(f"/api/docs/{i}/share", json={"email": "v2@x.io", "level": "download"}).status_code == 404

def test_owners_only_G4(env):
    app, user = env; o, x = user("o3@x.io"), user("x3@x.io"); i = up(o)
    o.post(f"/api/docs/{i}/share", json={"email": "x3@x.io", "level": "download"})
    assert x.post(f"/api/docs/{i}/share", json={"email": "x3@x.io", "level": "download"}).status_code == 404
    assert x.post(f"/api/docs/{i}/revoke", json={"email": "x3@x.io"}).status_code == 404
    assert x.delete(f"/api/docs/{i}").status_code == 404
    assert x.get(f"/api/docs/{i}/grants").status_code == 404
    assert x.get(f"/api/docs/{i}/download").status_code == 200

def test_revoke_immediate_G2(env):
    app, user = env; o, r = user("o4@x.io"), user("r4@x.io"); i = up(o)
    o.post(f"/api/docs/{i}/share", json={"email": "r4@x.io", "level": "download"})
    assert r.get(f"/api/docs/{i}/download").status_code == 200
    o.post(f"/api/docs/{i}/revoke", json={"email": "r4@x.io"})
    for p in ("view", "download"): assert r.get(f"/api/docs/{i}/{p}").status_code == 404
    assert r.get("/api/docs").json["shared"] == []

def test_admin_manages_but_cannot_read_content(env):
    app, user = env; o, a = user("o5@x.io"), user("admin@x.io"); i = up(o)
    assert a.get(f"/api/docs/{i}/audit").status_code == 200
    assert a.get(f"/api/docs/{i}/view").status_code == 404

def test_audit_complete_and_tamper_evident_G5(env):
    app, user = env; o, r = user("o6@x.io"), user("r6@x.io"); i = up(o)
    o.post(f"/api/docs/{i}/share", json={"email": "r6@x.io", "level": "download"})
    r.get(f"/api/docs/{i}/view"); r.get(f"/api/docs/{i}/download")
    o.post(f"/api/docs/{i}/revoke", json={"email": "r6@x.io"})
    assert actions(app, i) == ["upload", "share", "view", "download", "revoke"]
    with pytest.raises(Exception, match="append-only"): app.db.execute("UPDATE audit SET action='x' WHERE doc_id=?", (i,))
    with pytest.raises(Exception, match="append-only"): app.db.execute("DELETE FROM audit WHERE doc_id=?", (i,))
    assert app.verify_chain()["ok"]
    app.db.execute("DROP TRIGGER audit_no_update")
    app.db.execute("UPDATE audit SET detail='forged' WHERE doc_id=? AND action='share'", (i,))
    assert not app.verify_chain()["ok"]

def test_login_recorded(env):
    app, user = env; c = user("l7@x.io")
    c.post("/api/login", json={"email": "l7@x.io", "password": "password123"})
    assert app.db.execute("SELECT 1 FROM audit WHERE actor_email='l7@x.io' AND action='login'").fetchone()
