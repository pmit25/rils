import os
import re
import posixpath
import secrets
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

from flask import (
    Flask, request, redirect, abort, make_response, send_from_directory, url_for
)
from jinja2 import DictLoader
from werkzeug.utils import secure_filename

from sqlalchemy import Column, Integer, String, DateTime, select, text, create_engine
from sqlalchemy.orm import declarative_base, Session
import bcrypt


# =========================
# ----- Configuration -----
# =========================

APP_TITLE = "short321 – URL Shortener + Uploads"
PUBLIC_HOSTNAME = os.getenv("PUBLIC_HOSTNAME", "localhost")
REDIRECT_HOME_TO = os.getenv("REDIRECT_HOME_TO", f"https://{PUBLIC_HOSTNAME}")

SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_hex(32)
ADMIN_PASSWORD_BCRYPT = os.getenv("ADMIN_PASSWORD_BCRYPT", "")

def _psycopg_driver(url: str) -> str:
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+psycopg2://", 1)
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg2://", 1)
    return url

DATABASE_URL = _psycopg_driver(os.getenv("DATABASE_URL") or "sqlite:////app/data/urls.db")
engine = create_engine(DATABASE_URL, future=True, pool_pre_ping=True)

# Downloads directory inside the container; bind-mount this to your NAS folder
DOWNLOADS_DIR = os.getenv("DOWNLOADS_DIR", "/downloads")
Path(DOWNLOADS_DIR).mkdir(parents=True, exist_ok=True)

# Optional listing at /dl/
ALLOW_LISTING = os.getenv("ALLOW_LISTING", "false").lower() == "true"

# Upload size & extensions
MAX_CONTENT_MB = int(os.getenv("MAX_CONTENT_MB", "50"))
ALLOWED_EXTENSIONS = {
    ext.strip().lower()
    for ext in os.getenv(
        "ALLOWED_EXTENSIONS",
        ".exe,.msi,.ps1,.zip,.pdf,.txt,.csv,.json,.png,.jpg,.jpeg,.gif,.xml,.yml,.yaml"
    ).split(",")
    if ext.strip()
}

# X-Accel-Redirect (for huge downloads via DSM proxy)
X_ACCEL_ENABLED   = os.getenv("X_ACCEL_ENABLED", "true").lower() != "false"
X_ACCEL_INTERNAL  = os.getenv("X_ACCEL_INTERNAL", "/protected_dl/").rstrip("/") + "/"

# Flask
app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_MB * 1024 * 1024


# =========================
# ----- Database Model ----
# =========================

Base = declarative_base()

class Link(Base):
    __tablename__ = "links"
    slug       = Column(String(64), primary_key=True)         # even if DB PK differs, we still map slug
    dest_url   = Column(String(2048), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    clicks     = Column(Integer, default=0, nullable=False)   # new column


def _link_columns():
    """Return set of current column names in links table (SQLite)."""
    with engine.begin() as conn:
        return {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(links)")}

def _auto_migrate():
    """
    Ensure table exists; add 'clicks' if missing; backfill from legacy 'hits'
    if present; keep working even if 'hits' (NOT NULL) still exists.
    """
    Base.metadata.create_all(bind=engine)
    try:
        with engine.begin() as conn:
            cols = _link_columns()
            if "clicks" not in cols:
                conn.exec_driver_sql("ALTER TABLE links ADD COLUMN clicks INTEGER NOT NULL DEFAULT 0")
                cols.add("clicks")
            if "hits" in cols:
                conn.exec_driver_sql(
                    "UPDATE links SET clicks = COALESCE(clicks,0) "
                    "WHERE COALESCE(clicks,0) = 0 AND hits IS NOT NULL"
                )
    except Exception as e:
        print("Schema ensure failed:", e)

_auto_migrate()


# =========================
# ------- Templates -------
# =========================

TEMPLATES = {
"layout.html": """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>{{ title or "short321" }}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    body{font-family:system-ui,-apple-system,Segoe UI,roboto,Ubuntu,Arial,sans-serif;max-width:900px;margin:40px auto;padding:0 16px;line-height:1.5}
    header{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px}
    a.btn, button.btn, input[type=submit].btn{background:#0b74de;color:#fff;border:0;border-radius:8px;padding:8px 14px;text-decoration:none;cursor:pointer}
    .muted{color:#666}
    table{border-collapse:collapse;width:100%}
    th,td{border-bottom:1px solid #e7e7e7;padding:8px 6px;text-align:left}
    code{background:#f2f2f2;padding:2px 5px;border-radius:4px}
    .box{border:1px solid #eee;border-radius:10px;padding:16px;margin:18px 0}
    input[type=text],input[type=password],input[type=url],input[type=file]{width:100%;padding:8px;border:1px solid #ddd;border-radius:8px}
    .row{display:grid;gap:10px;grid-template-columns:2fr 5fr}
    .right{text-align:right}
  </style>
</head>
<body>
<header>
  <div><strong>{{ app_title }}</strong></div>
  <nav class="muted">
    <a href="/admin">Admin</a> |
    <a href="/dl/">Downloads</a> |
    <a href="/">Home</a>
  </nav>
</header>
{% block body %}{% endblock %}
</body>
</html>
""",
"admin.html": """
{% extends "layout.html" %}
{% block body %}
  <h2>Admin</h2>

  {% if not is_admin %}
    <div class="box">
      <h3>Login</h3>
      <form method="post" action="/admin/login" class="row">
        <label>Password</label>
        <input type="password" name="password" required>
        <div></div>
        <div class="right"><input class="btn" type="submit" value="Login"></div>
      </form>
    </div>
  {% else %}

    <p class="muted">Logged in. <a href="/logout">Logout</a></p>

    <div class="box">
      <h3>Create short link</h3>
      <form method="post" action="/admin/create" class="row">
        <label>Slug (path under /url or /)</label>
        <input type="text" name="slug" placeholder="mypromo" required>
        <label>Destination URL</label>
        <input type="url" name="dest_url" placeholder="https://example.com/..." required>
        <div></div>
        <div class="right"><input class="btn" type="submit" value="Create"></div>
      </form>
    </div>

    <div class="box">
      <h3>Existing links</h3>
      <table>
        <tr><th>Slug</th><th>Destination</th><th>Clicks</th><th>Created</th><th></th></tr>
        {% for row in links %}
          <tr>
            <td>
              <code>/{{ row.slug }}</code> &nbsp; | &nbsp;
              <code>/url/{{ row.slug }}</code>
            </td>
            <td><a href="{{ row.dest_url }}" target="_blank" rel="noopener">{{ row.dest_url }}</a></td>
            <td>{{ row.clicks }}</td>
            <td>{{ row.created_at.strftime('%Y-%m-%d') }}</td>
            <td class="right">
              <form method="post" action="/admin/delete" onsubmit="return confirm('Delete {{ row.slug }}?');">
                <input type="hidden" name="slug" value="{{ row.slug }}">
                <input type="submit" class="btn" value="Delete">
              </form>
            </td>
          </tr>
        {% else %}
          <tr><td colspan="5" class="muted">No links yet.</td></tr>
        {% endfor %}
      </table>
    </div>

    <div class="box">
      <h3>Upload file to /dl</h3>
      <form method="post" action="/admin/upload" enctype="multipart/form-data" class="row">
        <label>File</label>
        <input type="file" name="file" required>
        <div></div>
        <div class="right"><input class="btn" type="submit" value="Upload"></div>
      </form>
      <p class="muted">Allowed: {{ allowed_display }}. Max size: {{ max_mb }} MB.</p>
    </div>

  {% endif %}
{% endblock %}
""",
"list.html": """
{% extends "layout.html" %}
{% block body %}
  <h2>Downloads</h2>
  {% if files %}
    <table>
      <tr><th>Name</th><th class="muted">Size</th><th class="muted">Updated</th></tr>
      {% for f in files %}
        <tr>
          <td><a href="/dl/{{ f.rel }}">{{ f.name }}</a></td>
          <td class="muted">{{ f.size }}</td>
          <td class="muted">{{ f.mtime }}</td>
        </tr>
      {% endfor %}
    </table>
  {% else %}
    <p class="muted">Folder is empty.</p>
  {% endif %}
  <p class="muted">For huge files, if NGINX offload isn’t wired yet, add <code>?direct=1</code> to force app streaming.</p>
{% endblock %}
""",
}
app.jinja_loader = DictLoader(TEMPLATES)


# =========================
# -------- Helpers --------
# =========================

SLUG_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
RESERVED_SLUGS = {
    "admin","logout","create","delete","static","favicon.ico","robots.txt",
    "dl","url","health","uploads"
}

def good_url(u: str) -> bool:
    return u.startswith("http://") or u.startswith("https://")

def is_admin() -> bool:
    return request.cookies.get("is_admin") == "1"

def _check_admin_password(pw: str) -> bool:
    if not ADMIN_PASSWORD_BCRYPT:
        return False
    try:
        return bcrypt.checkpw(pw.encode("utf-8"), ADMIN_PASSWORD_BCRYPT.encode("utf-8"))
    except Exception:
        return False

def _allowed_ext(filename: str) -> bool:
    ext = os.path.splitext(filename)[1].lower()
    return ext in ALLOWED_EXTENSIONS if ALLOWED_EXTENSIONS else True

def _safe_join_downloads(rel_path: str) -> Path:
    rel = unquote(rel_path).strip("/").replace("\\", "/")
    abs_path = Path(DOWNLOADS_DIR).joinpath(*rel.split("/")).resolve()
    base = Path(DOWNLOADS_DIR).resolve()
    if not str(abs_path).startswith(str(base)):
        abort(403)
    return abs_path

def _x_accel_response(abs_path: Path, download_name: str):
    # NGINX custom block must map /protected_dl/ to your NAS path (alias)
    rel = os.path.relpath(str(abs_path), DOWNLOADS_DIR).replace("\\", "/")
    internal_path = posixpath.join(X_ACCEL_INTERNAL.rstrip("/"), rel)
    resp = make_response("", 200)
    resp.headers["X-Accel-Redirect"] = internal_path
    resp.headers["Content-Type"] = "application/octet-stream"
    resp.headers["Content-Disposition"] = f'attachment; filename="{download_name}"'
    return resp

def _fetch_by_slug(session: Session, slug: str):
    """Return Link row by slug regardless of the table's actual PK."""
    return session.execute(select(Link).where(Link.slug == slug)).scalar_one_or_none()


# =========================
# --------- Routes --------
# =========================

@app.get("/health")
def health():
    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT 1"))
        return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}

@app.get("/")
def home():
    return redirect(REDIRECT_HOME_TO, code=302)

# --- Admin ---

@app.get("/admin")
def admin_page():
    links = []
    if is_admin():
        with Session(engine) as s:
            rows = s.execute(select(Link).order_by(Link.created_at.desc()).limit(200)).all()
            links = [r[0] for r in rows]
    return app.jinja_env.get_template("admin.html").render(
        title="Admin", app_title=APP_TITLE, is_admin=is_admin(),
        links=links,
        allowed_display=", ".join(sorted(ALLOWED_EXTENSIONS)) if ALLOWED_EXTENSIONS else "any",
        max_mb=MAX_CONTENT_MB,
    )

@app.post("/admin/login")
def admin_login():
    pw = request.form.get("password", "")
    if _check_admin_password(pw):
        resp = redirect("/admin")
        resp.set_cookie("is_admin", "1", max_age=3600*8, httponly=True, samesite="Lax", secure=True)
        return resp
    return "Invalid password", 403

@app.get("/logout")
def admin_logout():
    resp = redirect("/admin")
    resp.delete_cookie("is_admin")
    return resp

@app.post("/admin/create")
def admin_create():
    if not is_admin(): abort(403)
    slug = (request.form.get("slug") or "").strip()
    dest_url = (request.form.get("dest_url") or "").strip()

    if slug in RESERVED_SLUGS or not SLUG_PATTERN.fullmatch(slug):
        return "Bad slug", 400
    if not good_url(dest_url):
        return "Bad URL", 400

    cols = _link_columns()
    with Session(engine) as s:
        if _fetch_by_slug(s, slug):
            return "Slug exists", 409

        now = datetime.utcnow()
        if "hits" in cols:
            # Legacy NOT NULL column must be populated explicitly
            s.execute(
                text(
                    "INSERT INTO links (slug, dest_url, created_at, clicks, hits) "
                    "VALUES (:slug, :dest, :created, :clicks, :hits)"
                ),
                {"slug": slug, "dest": dest_url, "created": now, "clicks": 0, "hits": 0},
            )
        else:
            s.add(Link(slug=slug, dest_url=dest_url, created_at=now, clicks=0))

        s.commit()
    return redirect("/admin")

@app.post("/admin/delete")
def admin_delete():
    if not is_admin(): abort(403)
    slug = (request.form.get("slug") or "").strip()
    with Session(engine) as s:
        obj = _fetch_by_slug(s, slug)
        if obj:
            s.delete(obj); s.commit()
    return redirect("/admin")

@app.post("/admin/upload")
def admin_upload():
    if not is_admin(): abort(403)
    if "file" not in request.files: return "No file", 400
    f = request.files["file"]
    if f.filename == "": return "No file selected", 400
    filename = secure_filename(f.filename)
    if not filename: return "Invalid filename", 400
    if not _allowed_ext(filename): return "File type not allowed", 400

    Path(DOWNLOADS_DIR).mkdir(parents=True, exist_ok=True)
    f.save(str(Path(DOWNLOADS_DIR) / filename))
    return redirect("/admin")

# --- Downloads ---

@app.get("/dl/")
def list_downloads():
    if not ALLOW_LISTING:
        abort(404)
    base = Path(DOWNLOADS_DIR)
    files = []
    for p in sorted(base.rglob("*")):
        if p.is_file():
            rel = p.relative_to(base).as_posix()
            st = p.stat()
            files.append({
                "name": p.name, "rel": rel,
                "size": f"{st.st_size/1024/1024:.1f} MB",
                "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
            })
    return app.jinja_env.get_template("list.html").render(
        title="Downloads", app_title=APP_TITLE, files=files
    )

@app.get("/dl/<path:relpath>")
def download_file(relpath: str):
    # Fallback: add ?direct=1 to bypass X-Accel and stream via Flask
    force_direct = request.args.get("direct") == "1"
    abs_path = _safe_join_downloads(relpath)
    if not abs_path.exists() or not abs_path.is_file():
        abort(404)

    if X_ACCEL_ENABLED and not force_direct:
        return _x_accel_response(abs_path, abs_path.name)

    rel = os.path.relpath(str(abs_path), DOWNLOADS_DIR)
    return send_from_directory(DOWNLOADS_DIR, rel, as_attachment=True, download_name=abs_path.name)

# --- Short links (two routes: /url/<slug> and /<slug>) ---

def _resolve_and_redirect(slug: str):
    if slug in RESERVED_SLUGS or not SLUG_PATTERN.fullmatch(slug):
        abort(404)
    cols = _link_columns()
    with Session(engine) as s:
        row = _fetch_by_slug(s, slug)
        if not row:
            abort(404)
        # increment the most modern metric we have
        if "clicks" in cols:
            row.clicks = (row.clicks or 0) + 1
            s.commit()
        elif "hits" in cols:
            s.execute("UPDATE links SET hits = COALESCE(hits,0) + 1 WHERE slug = :slug", {"slug": slug})
            s.commit()
        return redirect(row.dest_url, code=302)

@app.get("/url/<slug>")
def go_slug_url(slug: str):
    return _resolve_and_redirect(slug)

@app.get("/<slug>")
def go_slug_root(slug: str):
    return _resolve_and_redirect(slug)

# --- Misc ---

@app.get("/robots.txt")
def robots():
    return "User-agent: *\nDisallow:\n", 200, {"Content-Type": "text/plain; charset=utf-8"}

@app.get("/favicon.ico")
def favicon():
    return "", 204
