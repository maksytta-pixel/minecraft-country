import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from jinja2 import DictLoader
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.environ.get("DATABASE_PATH") or os.path.join(BASE_DIR, "gosuslugi_minecraft.db")
MSK = timezone(timedelta(hours=3))
KIND_LABELS = {"doctor": "Врач", "police": "Полицейский", "other": "Другая"}
USERNAME_RE = re.compile(r"[A-Za-zА-Яа-яЁё0-9_\-]{3,32}")


def _load_secret_key():
    key = os.environ.get("SECRET_KEY", "").strip()
    if key:
        return key
    path = os.path.join(BASE_DIR, ".secret_key")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            stored = fh.read().strip()
        if stored:
            return stored
    except OSError:
        pass
    generated = secrets.token_hex(32)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(generated)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return generated
    except OSError:
        return secrets.token_hex(32)


app = Flask(__name__)
app.config.update(
    SECRET_KEY=_load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS professions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    schedule TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'other' CHECK (kind IN ('doctor', 'police', 'other')),
    created_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'citizen' CHECK (role IN ('president', 'citizen')),
    profession_id INTEGER REFERENCES professions(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS laws (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    author_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    author_name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS appointments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    doctor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    date_time TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'записан' CHECK (status IN ('записан', 'принят', 'отменён')),
    complaint TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS police_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'вызов принят' CHECK (status IN ('вызов принят', 'выехал', 'закрыт')),
    officer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    result TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    issuer_name TEXT NOT NULL DEFAULT '',
    law_id INTEGER REFERENCES laws(id) ON DELETE SET NULL,
    law TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'не погашен' CHECK (status IN ('не погашен', 'погашен')),
    created_at TEXT NOT NULL,
    paid_at TEXT
);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_appointments_patient ON appointments(patient_id);
CREATE INDEX IF NOT EXISTS idx_appointments_doctor ON appointments(doctor_id);
CREATE INDEX IF NOT EXISTS idx_calls_caller ON police_calls(caller_id);
CREATE INDEX IF NOT EXISTS idx_calls_officer ON police_calls(officer_id);
CREATE INDEX IF NOT EXISTS idx_fines_user ON fines(user_id);
CREATE INDEX IF NOT EXISTS idx_actions_user ON actions(user_id);
"""

REQUIRED_COLUMNS = {
    "professions": {"id", "name", "description", "schedule", "kind", "created_at"},
    "users": {"id", "username", "password_hash", "role", "profession_id", "created_at"},
    "laws": {"id", "title", "body", "author_id", "author_name", "created_at"},
    "appointments": {"id", "patient_id", "doctor_id", "date_time", "status", "complaint", "result", "created_at"},
    "police_calls": {"id", "caller_id", "address", "reason", "status", "officer_id", "result", "created_at"},
    "fines": {"id", "user_id", "issuer_id", "issuer_name", "law_id", "law", "description", "status", "created_at", "paid_at"},
    "actions": {"id", "user_id", "actor_id", "actor_name", "action", "details", "created_at"},
}


def _table_columns(conn, table):
    rows = conn.execute('PRAGMA table_info("' + table.replace('"', '""') + '")').fetchall()
    return {row["name"] for row in rows}


def _prepare_legacy_schema(conn):
    """Убирает таблицы и колонки старой версии приложения, несовместимые с новой схемой."""
    users_cols = _table_columns(conn, "users")
    if users_cols:
        if not {"id", "username", "password_hash"}.issubset(users_cols):
            conn.execute('DROP TABLE "users"')
        else:
            additions = (
                ("role", "TEXT NOT NULL DEFAULT 'citizen'"),
                ("profession_id", "INTEGER REFERENCES professions(id) ON DELETE SET NULL"),
                ("created_at", "TEXT NOT NULL DEFAULT ''"),
            )
            for col, ddl in additions:
                if col not in users_cols:
                    conn.execute("ALTER TABLE users ADD COLUMN " + col + " " + ddl)
    known = set(REQUIRED_COLUMNS)
    for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall():
        table = row["name"]
        if table in known:
            continue
        safe = table.replace('"', '""')
        conn.execute('DROP TABLE IF EXISTS "' + safe + '"')
    for table in ("professions", "laws", "appointments", "police_calls", "fines", "actions"):
        cols = _table_columns(conn, table)
        if cols and not REQUIRED_COLUMNS[table].issubset(cols):
            conn.execute('DROP TABLE "' + table + '"')
    conn.executescript(SCHEMA)
    extra_user_cols = _table_columns(conn, "users") - REQUIRED_COLUMNS["users"]
    for col in extra_user_cols:
        safe = col.replace('"', '""')
        try:
            conn.execute('ALTER TABLE users DROP COLUMN "' + safe + '"')
        except sqlite3.OperationalError:
            pass
    if conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]:
        conn.execute(
            "UPDATE users SET role = 'president' WHERE id = (SELECT MIN(id) FROM users) "
            "AND NOT EXISTS (SELECT 1 FROM users WHERE role = 'president')"
        )


def init_db():
    conn = sqlite3.connect(DATABASE, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError:
            pass
        _prepare_legacy_schema(conn)
        conn.commit()
    finally:
        conn.close()


def now_msk():
    return datetime.now(timezone.utc).astimezone(MSK).strftime("%Y-%m-%d %H:%M:%S")


def to_int(value, default=None):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def parse_dt_local(raw):
    if not raw:
        return None
    s = str(raw).strip().replace("T", " ")
    if len(s) > 16:
        s = s[:16]
    try:
        dt = datetime.strptime(s, "%Y-%m-%d %H:%M")
    except ValueError:
        return None
    return dt.strftime("%Y-%m-%d %H:%M")


def safe_next(target):
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DATABASE, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def q(sql, args=(), one=False):
    rows = get_db().execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def ex(sql, args=()):
    return get_db().execute(sql, args)


USER_SELECT = (
    "SELECT u.*, p.name AS profession_name, p.kind AS profession_kind, "
    "p.schedule AS profession_schedule, p.description AS profession_description "
    "FROM users u LEFT JOIN professions p ON p.id = u.profession_id"
)


def get_user(user_id):
    if user_id is None:
        return None
    return q(USER_SELECT + " WHERE u.id = ?", (user_id,), one=True)


def find_user_by_username(username):
    if not username:
        return None
    target = username.casefold()
    for row in q(USER_SELECT):
        if row["username"].casefold() == target:
            return row
    return None


def profession_name_taken(name, exclude_id=None):
    target = name.casefold()
    for row in q("SELECT id, name FROM professions"):
        if row["name"].casefold() == target and row["id"] != exclude_id:
            return True
    return False


def is_president(user):
    return user is not None and user["role"] == "president"


def is_doctor(user):
    return user is not None and user["profession_kind"] == "doctor"


def is_police(user):
    return user is not None and user["profession_kind"] == "police"


def is_official(user):
    return user is not None and user["profession_id"] is not None


def log_action(actor, action, details="", subject_id=None):
    ex(
        "INSERT INTO actions (user_id, actor_id, actor_name, action, details, created_at) VALUES (?,?,?,?,?,?)",
        (
            subject_id if subject_id is not None else (actor["id"] if actor else None),
            actor["id"] if actor else None,
            actor["username"] if actor else "Система",
            action,
            str(details)[:500],
            now_msk(),
        ),
    )


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Сначала войдите в аккаунт.", "error")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def president_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Сначала войдите в аккаунт.", "error")
            return redirect(url_for("login", next=request.path))
        if not is_president(g.user):
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.before_request
def before_request():
    g.user = None
    uid = session.get("user_id")
    if uid is not None:
        g.user = get_user(uid)
        if g.user is None:
            session.clear()
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not sent or not hmac.compare_digest(expected, sent):
            abort(400, description="Неверный или отсутствующий CSRF-токен. Обновите страницу и попробуйте снова.")


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:",
    )
    return response


@app.template_filter("fmt_dt")
def fmt_dt(value):
    if not value:
        return "—"
    s = str(value).replace("T", " ").strip()
    if len(s) >= 19:
        s = s[:19]
    elif len(s) >= 16:
        s = s[:16]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(s, fmt).strftime("%d.%m.%Y %H:%M")
        except ValueError:
            continue
    return str(value)


@app.template_filter("status_class")
def status_class(value):
    return {
        "записан": "badge-accent",
        "принят": "badge-green",
        "отменён": "badge-red",
        "вызов принят": "badge-accent",
        "выехал": "badge-yellow",
        "закрыт": "badge-green",
        "не погашен": "badge-red",
        "погашен": "badge-green",
    }.get(str(value), "")


@app.context_processor
def inject_globals():
    user = g.get("user")
    return {
        "current_user": user,
        "csrf_token": csrf_token,
        "is_president": is_president(user),
        "is_doctor": is_doctor(user),
        "is_police": is_police(user),
        "is_official": is_official(user),
        "now_input": now_msk()[:16].replace(" ", "T"),
        "kind_labels": KIND_LABELS,
    }


# ---------------------------------------------------------------- auth


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("index"))
    username = ""
    first_user = q("SELECT COUNT(*) AS c FROM users", one=True)["c"] == 0
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        password2 = request.form.get("password2") or ""
        errors = []
        if not USERNAME_RE.fullmatch(username):
            errors.append("Имя игрока: 3–32 символа, буквы, цифры, «_» или «-».")
        if len(password) < 6:
            errors.append("Пароль должен быть не короче 6 символов.")
        if len(password) > 128:
            errors.append("Пароль слишком длинный.")
        if password != password2:
            errors.append("Пароли не совпадают.")
        if not errors:
            conn = get_db()
            new_id = None
            role = "citizen"
            try:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute("SELECT username FROM users").fetchall()
                if any(row["username"].casefold() == username.casefold() for row in existing):
                    conn.execute("ROLLBACK")
                    errors.append("Это имя уже занято.")
                else:
                    count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
                    role = "president" if count == 0 else "citizen"
                    cur = conn.execute(
                        "INSERT INTO users (username, password_hash, role, profession_id, created_at) VALUES (?,?,?,NULL,?)",
                        (username, generate_password_hash(password), role, now_msk()),
                    )
                    new_id = cur.lastrowid
                    conn.execute("COMMIT")
            except sqlite3.Error:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                errors.append("Не удалось завершить регистрацию. Попробуйте ещё раз.")
        if errors:
            for err in errors:
                flash(err, "error")
        else:
            actor = get_user(new_id)
            log_action(actor, "Регистрация в реестре", "Роль: Президент" if role == "president" else "Роль: Игрок")
            session.clear()
            session.permanent = True
            session["user_id"] = new_id
            session["csrf_token"] = secrets.token_urlsafe(32)
            if role == "president":
                flash("Вы первый зарегистрированный игрок — вам присвоена роль Президента.", "success")
            else:
                flash(f"Добро пожаловать, {username}!", "success")
            return redirect(url_for("index"))
    return render_template("register.html", username=username, first_user=first_user)


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("index"))
    next_url = request.values.get("next") or ""
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user = find_user_by_username(username)
        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Неверное имя игрока или пароль.", "error")
        else:
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            flash(f"С возвращением, {user['username']}!", "success")
            return redirect(safe_next(next_url) or url_for("index"))
    return render_template("login.html", next_url=next_url)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    session["csrf_token"] = secrets.token_urlsafe(32)
    flash("Вы вышли из аккаунта.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------- dashboard


@app.route("/")
@login_required
def index():
    u = g.user
    now = now_msk()
    cards = [
        {
            "label": "Мои записи к врачу",
            "value": q("SELECT COUNT(*) AS c FROM appointments WHERE patient_id = ? AND status = 'записан' AND date_time >= ?", (u["id"], now[:16]), one=True)["c"],
            "hint": "ожидают приёма",
            "url": url_for("doctors"),
        },
        {
            "label": "Мои вызовы полиции",
            "value": q("SELECT COUNT(*) AS c FROM police_calls WHERE caller_id = ? AND status != 'закрыт'", (u["id"],), one=True)["c"],
            "hint": "в работе",
            "url": url_for("police"),
        },
        {
            "label": "Не погашенные штрафы",
            "value": q("SELECT COUNT(*) AS c FROM fines WHERE user_id = ? AND status = 'не погашен'", (u["id"],), one=True)["c"],
            "hint": "в личном деле",
            "url": url_for("fines"),
        },
    ]
    if is_doctor(u):
        cards.append({
            "label": "Записей ко мне",
            "value": q("SELECT COUNT(*) AS c FROM appointments WHERE doctor_id = ? AND status = 'записан'", (u["id"],), one=True)["c"],
            "hint": "ждут приёма",
            "url": url_for("doctor"),
        })
    if is_police(u):
        cards.append({
            "label": "Открытых вызовов",
            "value": q("SELECT COUNT(*) AS c FROM police_calls WHERE status != 'закрыт'", one=True)["c"],
            "hint": "в очереди и в работе",
            "url": url_for("police") + "#queue",
        })
    if is_president(u):
        cards.insert(0, {
            "label": "Граждан в реестре",
            "value": q("SELECT COUNT(*) AS c FROM users", one=True)["c"],
            "hint": "всего аккаунтов",
            "url": url_for("cabinet") + "#users",
        })
        cards.append({
            "label": "Госслужащих",
            "value": q("SELECT COUNT(*) AS c FROM users WHERE profession_id IS NOT NULL", one=True)["c"],
            "hint": "с профессией",
            "url": url_for("cabinet") + "#professions",
        })
        cards.append({
            "label": "Законов",
            "value": q("SELECT COUNT(*) AS c FROM laws", one=True)["c"],
            "hint": "действующих",
            "url": url_for("laws"),
        })
        cards.append({
            "label": "Не погашенных штрафов",
            "value": q("SELECT COUNT(*) AS c FROM fines WHERE status = 'не погашен'", one=True)["c"],
            "hint": "по всему серверу",
            "url": url_for("fines"),
        })
    recent_laws = q("SELECT * FROM laws ORDER BY id DESC LIMIT 4")
    laws_total = q("SELECT COUNT(*) AS c FROM laws", one=True)["c"]
    return render_template("index.html", cards=cards, recent_laws=recent_laws, laws_total=laws_total)


# ---------------------------------------------------------------- personal file


def render_citizen(citizen_row):
    cid = citizen_row["id"]
    own = g.user is not None and g.user["id"] == cid
    fines = q("SELECT * FROM fines WHERE user_id = ? ORDER BY id DESC", (cid,))
    appointments = q(
        "SELECT a.*, d.username AS doctor_name FROM appointments a JOIN users d ON d.id = a.doctor_id "
        "WHERE a.patient_id = ? ORDER BY a.id DESC",
        (cid,),
    )
    calls = q(
        "SELECT c.*, o.username AS officer_name FROM police_calls c LEFT JOIN users o ON o.id = c.officer_id "
        "WHERE c.caller_id = ? ORDER BY c.id DESC",
        (cid,),
    )
    work_appointments = []
    if citizen_row["profession_kind"] == "doctor":
        work_appointments = q(
            "SELECT a.*, u.username AS patient_name FROM appointments a JOIN users u ON u.id = a.patient_id "
            "WHERE a.doctor_id = ? ORDER BY a.id DESC LIMIT 100",
            (cid,),
        )
    work_calls = []
    if citizen_row["profession_kind"] == "police":
        work_calls = q(
            "SELECT c.*, u.username AS caller_name FROM police_calls c JOIN users u ON u.id = c.caller_id "
            "WHERE c.officer_id = ? ORDER BY c.id DESC LIMIT 100",
            (cid,),
        )
    history = q(
        "SELECT * FROM actions WHERE user_id = ? OR actor_id = ? ORDER BY id DESC LIMIT 60",
        (cid, cid),
    )
    unpaid = sum(1 for f in fines if f["status"] == "не погашен")
    return render_template(
        "citizen.html",
        citizen=citizen_row,
        own=own,
        fines=fines,
        appointments=appointments,
        calls=calls,
        work_appointments=work_appointments,
        work_calls=work_calls,
        history=history,
        unpaid_fines=unpaid,
    )


@app.route("/profile")
@login_required
def profile():
    return render_citizen(g.user)


@app.route("/citizen/<int:user_id>")
@login_required
def citizen(user_id):
    if not (is_president(g.user) or is_official(g.user)):
        abort(403)
    row = get_user(user_id)
    if row is None:
        abort(404)
    return render_citizen(row)


# ---------------------------------------------------------------- doctors


@app.route("/doctors")
@login_required
def doctors():
    docs = q(
        "SELECT u.id, u.username, p.name AS profession_name, p.schedule, p.description "
        "FROM users u JOIN professions p ON p.id = u.profession_id "
        "WHERE p.kind = 'doctor' AND u.id != ? ORDER BY u.username",
        (g.user["id"],),
    )
    my_appts = q(
        "SELECT a.*, d.username AS doctor_name FROM appointments a JOIN users d ON d.id = a.doctor_id "
        "WHERE a.patient_id = ? ORDER BY a.id DESC",
        (g.user["id"],),
    )
    return render_template("doctors.html", doctors=docs, appointments=my_appts)


@app.route("/appointments/create", methods=["POST"])
@login_required
def appointment_create():
    doctor_id = to_int(request.form.get("doctor_id"))
    date_raw = (request.form.get("date_time") or "").strip()
    complaint = (request.form.get("complaint") or "").strip()
    doctor = get_user(doctor_id) if doctor_id else None
    errors = []
    if doctor is None or not is_doctor(doctor):
        errors.append("Выбранный врач не найден.")
    elif doctor["id"] == g.user["id"]:
        errors.append("Нельзя записаться к самому себе.")
    dt = parse_dt_local(date_raw)
    if dt is None:
        errors.append("Укажите корректные дату и время приёма.")
    elif dt <= now_msk()[:16]:
        errors.append("Дата и время приёма должны быть в будущем.")
    if not complaint:
        errors.append("Опишите жалобу.")
    elif len(complaint) > 1000:
        errors.append("Жалоба слишком длинная (до 1000 символов).")
    if errors:
        for err in errors:
            flash(err, "error")
        return redirect(url_for("doctors"))
    cur = ex(
        "INSERT INTO appointments (patient_id, doctor_id, date_time, status, complaint, result, created_at) "
        "VALUES (?,?,?,'записан',?,'',?)",
        (g.user["id"], doctor["id"], dt, complaint, now_msk()),
    )
    log_action(
        g.user,
        "Запись к врачу",
        f"Запись №{cur.lastrowid}: к {doctor['username']} на {dt}",
    )
    flash(f"Вы записаны к врачу {doctor['username']} на {dt}.", "success")
    return redirect(url_for("doctors"))


@app.route("/appointments/<int:appt_id>/cancel", methods=["POST"])
@login_required
def appointment_cancel(appt_id):
    a = q("SELECT * FROM appointments WHERE id = ?", (appt_id,), one=True)
    if a is None:
        abort(404)
    is_patient = a["patient_id"] == g.user["id"]
    is_assigned_doctor = a["doctor_id"] == g.user["id"] and is_doctor(g.user)
    if not (is_patient or is_assigned_doctor):
        abort(403)
    if a["status"] != "записан":
        flash("Отменить можно только запись в статусе «записан».", "error")
    else:
        cur = ex("UPDATE appointments SET status = 'отменён' WHERE id = ? AND status = 'записан'", (appt_id,))
        if cur.rowcount == 1:
            log_action(
                g.user,
                "Отмена записи к врачу",
                f"Запись №{appt_id} (врач {a['doctor_id']}, пациент {a['patient_id']})",
                subject_id=a["patient_id"],
            )
            flash(f"Запись №{appt_id} отменена.", "success")
        else:
            flash("Запись уже нельзя отменить.", "error")
    return redirect(url_for("doctors") if is_patient else url_for("doctor"))


@app.route("/doctor")
@login_required
def doctor():
    if not is_doctor(g.user):
        abort(403)
    pending = q(
        "SELECT a.*, u.username AS patient_name FROM appointments a JOIN users u ON u.id = a.patient_id "
        "WHERE a.doctor_id = ? AND a.status = 'записан' ORDER BY a.date_time ASC, a.id ASC",
        (g.user["id"],),
    )
    history = q(
        "SELECT a.*, u.username AS patient_name FROM appointments a JOIN users u ON u.id = a.patient_id "
        "WHERE a.doctor_id = ? AND a.status != 'записан' ORDER BY a.date_time DESC, a.id DESC LIMIT 100",
        (g.user["id"],),
    )
    return render_template("doctor.html", pending=pending, history=history)


@app.route("/doctor/appointments/<int:appt_id>/accept", methods=["POST"])
@login_required
def appointment_accept(appt_id):
    if not is_doctor(g.user):
        abort(403)
    a = q("SELECT * FROM appointments WHERE id = ?", (appt_id,), one=True)
    if a is None:
        abort(404)
    if a["doctor_id"] != g.user["id"]:
        abort(403)
    result = (request.form.get("result") or "").strip()
    if not result:
        flash("Напишите итог приёма.", "error")
        return redirect(url_for("doctor"))
    if len(result) > 2000:
        flash("Итог приёма слишком длинный (до 2000 символов).", "error")
        return redirect(url_for("doctor"))
    if a["status"] not in ("записан", "принят"):
        flash("Нельзя принять отменённую запись.", "error")
        return redirect(url_for("doctor"))
    cur = ex(
        "UPDATE appointments SET status = 'принят', result = ? WHERE id = ? AND doctor_id = ? AND status IN ('записан', 'принят')",
        (result, appt_id, g.user["id"]),
    )
    if cur.rowcount == 1:
        log_action(
            g.user,
            "Приём проведён",
            f"Запись №{appt_id}: итог — {result}",
            subject_id=a["patient_id"],
        )
        flash(f"Приём по записи №{appt_id} отмечен, итог сохранён.", "success")
    else:
        flash("Не удалось сохранить приём.", "error")
    return redirect(url_for("doctor"))


# ---------------------------------------------------------------- police


@app.route("/police")
@login_required
def police():
    my_calls = q(
        "SELECT c.*, o.username AS officer_name FROM police_calls c LEFT JOIN users o ON o.id = c.officer_id "
        "WHERE c.caller_id = ? ORDER BY c.id DESC",
        (g.user["id"],),
    )
    queue, mine, closed = [], [], []
    if is_police(g.user):
        queue = q(
            "SELECT c.*, u.username AS caller_name FROM police_calls c JOIN users u ON u.id = c.caller_id "
            "WHERE c.status != 'закрыт' AND c.officer_id IS NULL ORDER BY c.id ASC LIMIT 100"
        )
        mine = q(
            "SELECT c.*, u.username AS caller_name FROM police_calls c JOIN users u ON u.id = c.caller_id "
            "WHERE c.officer_id = ? AND c.status != 'закрыт' ORDER BY c.id ASC",
            (g.user["id"],),
        )
        closed = q(
            "SELECT c.*, u.username AS caller_name FROM police_calls c JOIN users u ON u.id = c.caller_id "
            "WHERE c.officer_id = ? AND c.status = 'закрыт' ORDER BY c.id DESC LIMIT 30",
            (g.user["id"],),
        )
    return render_template("police.html", my_calls=my_calls, queue=queue, mine=mine, closed=closed)


@app.route("/police/call", methods=["POST"])
@login_required
def police_call_create():
    address = (request.form.get("address") or "").strip()
    reason = (request.form.get("reason") or "").strip()
    errors = []
    if not (2 <= len(address) <= 200):
        errors.append("Укажите адрес или координаты (от 2 до 200 символов).")
    if not (3 <= len(reason) <= 1000):
        errors.append("Опишите причину вызова (от 3 до 1000 символов).")
    if errors:
        for err in errors:
            flash(err, "error")
        return redirect(url_for("police"))
    cur = ex(
        "INSERT INTO police_calls (caller_id, address, reason, status, created_at) VALUES (?,?,?,'вызов принят',?)",
        (g.user["id"], address, reason, now_msk()),
    )
    log_action(g.user, "Вызов полиции", f"Вызов №{cur.lastrowid}: {address} — {reason}")
    flash("Вызов принят в очередь. Дежурный полицейский возьмёт его в работу.", "success")
    return redirect(url_for("police"))


@app.route("/police/calls/<int:call_id>/take", methods=["POST"])
@login_required
def police_call_take(call_id):
    if not is_police(g.user):
        abort(403)
    c = q("SELECT * FROM police_calls WHERE id = ?", (call_id,), one=True)
    if c is None:
        abort(404)
    if c["status"] == "закрыт":
        flash("Вызов уже закрыт.", "error")
    else:
        cur = ex(
            "UPDATE police_calls SET officer_id = ? WHERE id = ? AND officer_id IS NULL AND status != 'закрыт'",
            (g.user["id"], call_id),
        )
        if cur.rowcount == 1:
            log_action(g.user, "Взят вызов", f"Вызов №{call_id}: {c['address']}", subject_id=c["caller_id"])
            flash(f"Вызов №{call_id} закреплён за вами.", "success")
        else:
            flash("Этот вызов уже взят другим сотрудником.", "error")
    return redirect(url_for("police") + "#queue")


@app.route("/police/calls/<int:call_id>/dispatch", methods=["POST"])
@login_required
def police_call_dispatch(call_id):
    if not is_police(g.user):
        abort(403)
    c = q("SELECT * FROM police_calls WHERE id = ?", (call_id,), one=True)
    if c is None:
        abort(404)
    cur = ex(
        "UPDATE police_calls SET status = 'выехал' WHERE id = ? AND officer_id = ? AND status = 'вызов принят'",
        (call_id, g.user["id"]),
    )
    if cur.rowcount == 1:
        log_action(g.user, "Выезд на вызов", f"Вызов №{call_id}: {c['address']}", subject_id=c["caller_id"])
        flash("Отмечено: вы выехали на вызов.", "success")
    else:
        flash("Не удалось изменить статус: вызов не ваш или статус уже изменился.", "error")
    return redirect(url_for("police"))


@app.route("/police/calls/<int:call_id>/close", methods=["POST"])
@login_required
def police_call_close(call_id):
    if not is_police(g.user):
        abort(403)
    c = q("SELECT * FROM police_calls WHERE id = ?", (call_id,), one=True)
    if c is None:
        abort(404)
    result = (request.form.get("result") or "").strip()
    if not result:
        flash("Напишите итог вызова.", "error")
        return redirect(url_for("police"))
    if len(result) > 2000:
        flash("Итог вызова слишком длинный (до 2000 символов).", "error")
        return redirect(url_for("police"))
    cur = ex(
        "UPDATE police_calls SET status = 'закрыт', result = ? WHERE id = ? AND officer_id = ? AND status IN ('вызов принят', 'выехал')",
        (result, call_id, g.user["id"]),
    )
    if cur.rowcount == 1:
        log_action(g.user, "Вызов закрыт", f"Вызов №{call_id}: итог — {result}", subject_id=c["caller_id"])
        flash(f"Вызов №{call_id} закрыт.", "success")
    else:
        flash("Не удалось закрыть вызов: он не ваш или уже закрыт.", "error")
    return redirect(url_for("police"))


# ---------------------------------------------------------------- fines


@app.route("/fines")
@login_required
def fines():
    can_issue = is_police(g.user) or is_president(g.user)
    if can_issue:
        all_fines = q(
            "SELECT f.*, u.username AS user_name FROM fines f JOIN users u ON u.id = f.user_id ORDER BY f.id DESC"
        )
        users = q("SELECT id, username FROM users WHERE id != ? ORDER BY username", (g.user["id"],))
        laws = q("SELECT id, title FROM laws ORDER BY id DESC")
        unpaid = sum(1 for f in all_fines if f["status"] == "не погашен")
        return render_template(
            "fines.html", can_issue=True, fines=all_fines, users=users, laws=laws,
            unpaid_count=unpaid, paid_count=len(all_fines) - unpaid,
        )
    my = q("SELECT * FROM fines WHERE user_id = ? ORDER BY id DESC", (g.user["id"],))
    unpaid = sum(1 for f in my if f["status"] == "не погашен")
    return render_template(
        "fines.html", can_issue=False, fines=my, users=[], laws=[],
        unpaid_count=unpaid, paid_count=len(my) - unpaid,
    )


@app.route("/fines/create", methods=["POST"])
@login_required
def fine_create():
    if not (is_police(g.user) or is_president(g.user)):
        abort(403)
    user_id = to_int(request.form.get("user_id"))
    law_id = to_int(request.form.get("law_id"))
    description = (request.form.get("description") or "").strip()
    target = get_user(user_id) if user_id else None
    law = q("SELECT * FROM laws WHERE id = ?", (law_id,), one=True) if law_id else None
    errors = []
    if target is None:
        errors.append("Игрок не найден.")
    elif target["id"] == g.user["id"]:
        errors.append("Нельзя выписать штраф самому себе.")
    if law is None:
        errors.append("Выберите закон из списка.")
    if not description:
        errors.append("Опишите нарушение.")
    elif len(description) > 1000:
        errors.append("Описание слишком длинное (до 1000 символов).")
    if errors:
        for err in errors:
            flash(err, "error")
        return redirect(url_for("fines"))
    cur = ex(
        "INSERT INTO fines (user_id, issuer_id, issuer_name, law_id, law, description, status, created_at) "
        "VALUES (?,?,?,?,?,?,'не погашен',?)",
        (target["id"], g.user["id"], g.user["username"], law["id"], law["title"], description, now_msk()),
    )
    log_action(
        g.user,
        "Выписан штраф",
        f"Штраф №{cur.lastrowid} игроку {target['username']}: {law['title']} — {description}",
        subject_id=target["id"],
    )
    flash(f"Штраф выписан игроку {target['username']}.", "success")
    return redirect(url_for("fines"))


@app.route("/fines/<int:fine_id>/pay", methods=["POST"])
@login_required
def fine_pay(fine_id):
    f = q("SELECT * FROM fines WHERE id = ?", (fine_id,), one=True)
    if f is None:
        abort(404)
    if f["user_id"] != g.user["id"]:
        abort(403)
    if f["status"] == "погашен":
        flash("Этот штраф уже погашен.", "info")
    else:
        cur = ex(
            "UPDATE fines SET status = 'погашен', paid_at = ? WHERE id = ? AND status = 'не погашен'",
            (now_msk(), fine_id),
        )
        if cur.rowcount == 1:
            log_action(g.user, "Штраф погашен", f"Штраф №{fine_id}: {f['law']}")
            flash("Штраф отмечен как погашенный.", "success")
    if request.form.get("back") == "profile":
        return redirect(url_for("profile"))
    return redirect(url_for("fines"))


# ---------------------------------------------------------------- laws


@app.route("/laws")
@login_required
def laws():
    rows = q("SELECT * FROM laws ORDER BY id DESC")
    return render_template("laws.html", laws=rows)


@app.route("/laws/create", methods=["POST"])
@president_required
def law_create():
    title = (request.form.get("title") or "").strip()
    body = (request.form.get("body") or "").strip()
    errors = []
    if not (3 <= len(title) <= 200):
        errors.append("Заголовок закона: от 3 до 200 символов.")
    if not (3 <= len(body) <= 10000):
        errors.append("Текст закона: от 3 до 10 000 символов.")
    if errors:
        for err in errors:
            flash(err, "error")
    else:
        cur = ex(
            "INSERT INTO laws (title, body, author_id, author_name, created_at) VALUES (?,?,?,?,?)",
            (title, body, g.user["id"], g.user["username"], now_msk()),
        )
        log_action(g.user, "Принят закон", f"Закон №{cur.lastrowid}: {title}")
        flash("Закон опубликован.", "success")
    return redirect(request.form.get("back") == "cabinet" and url_for("cabinet") + "#laws" or url_for("laws"))


@app.route("/laws/<int:law_id>/delete", methods=["POST"])
@president_required
def law_delete(law_id):
    law = q("SELECT * FROM laws WHERE id = ?", (law_id,), one=True)
    if law is None:
        abort(404)
    ex("DELETE FROM laws WHERE id = ?", (law_id,))
    log_action(g.user, "Закон отменён", f"Закон №{law_id}: {law['title']}")
    flash(f"Закон №{law_id} удалён. Выписанные ранее штрафы сохраняют ссылку на его название.", "success")
    return redirect(request.form.get("back") == "cabinet" and url_for("cabinet") + "#laws" or url_for("laws"))


# ---------------------------------------------------------------- president cabinet


def _validate_profession_form():
    name = (request.form.get("name") or "").strip()
    kind = (request.form.get("kind") or "other").strip()
    schedule = (request.form.get("schedule") or "").strip()
    description = (request.form.get("description") or "").strip()
    errors = []
    if not (2 <= len(name) <= 60):
        errors.append("Название профессии: от 2 до 60 символов.")
    if kind not in KIND_LABELS:
        kind = "other"
    if len(schedule) > 200:
        errors.append("График работы слишком длинный (до 200 символов).")
    if len(description) > 500:
        errors.append("Описание слишком длинное (до 500 символов).")
    return name, kind, schedule, description, errors


@app.route("/cabinet")
@president_required
def cabinet():
    professions = q(
        "SELECT p.*, (SELECT COUNT(*) FROM users u WHERE u.profession_id = p.id) AS user_count "
        "FROM professions p ORDER BY p.id"
    )
    users = q(USER_SELECT + " ORDER BY u.id")
    fines = q(
        "SELECT f.*, u.username AS user_name FROM fines f JOIN users u ON u.id = f.user_id ORDER BY f.id DESC LIMIT 100"
    )
    appointments = q(
        "SELECT a.*, p.username AS patient_name, d.username AS doctor_name FROM appointments a "
        "JOIN users p ON p.id = a.patient_id JOIN users d ON d.id = a.doctor_id ORDER BY a.id DESC LIMIT 100"
    )
    calls = q(
        "SELECT c.*, u.username AS caller_name, o.username AS officer_name FROM police_calls c "
        "JOIN users u ON u.id = c.caller_id LEFT JOIN users o ON o.id = c.officer_id ORDER BY c.id DESC LIMIT 100"
    )
    log = q("SELECT * FROM actions ORDER BY id DESC LIMIT 100")
    laws = q("SELECT * FROM laws ORDER BY id DESC")
    stats = {
        "users": q("SELECT COUNT(*) AS c FROM users", one=True)["c"],
        "officials": q("SELECT COUNT(*) AS c FROM users WHERE profession_id IS NOT NULL", one=True)["c"],
        "professions": len(professions),
        "laws": len(laws),
        "appointments": q("SELECT COUNT(*) AS c FROM appointments", one=True)["c"],
        "calls_open": q("SELECT COUNT(*) AS c FROM police_calls WHERE status != 'закрыт'", one=True)["c"],
        "fines_unpaid": q("SELECT COUNT(*) AS c FROM fines WHERE status = 'не погашен'", one=True)["c"],
    }
    return render_template(
        "cabinet.html", professions=professions, users=users, fines=fines,
        appointments=appointments, calls=calls, log=log, stats=stats, laws=laws,
    )


@app.route("/cabinet/professions/create", methods=["POST"])
@president_required
def cabinet_profession_create():
    name, kind, schedule, description, errors = _validate_profession_form()
    if not errors and profession_name_taken(name):
        errors.append("Профессия с таким названием уже существует.")
    if errors:
        for err in errors:
            flash(err, "error")
    else:
        cur = ex(
            "INSERT INTO professions (name, description, schedule, kind, created_at) VALUES (?,?,?,?,?)",
            (name, description, schedule, kind, now_msk()),
        )
        log_action(g.user, "Создана профессия", f"«{name}» ({KIND_LABELS.get(kind, kind)})")
        flash(f"Профессия «{name}» создана.", "success")
    return redirect(url_for("cabinet") + "#professions")


@app.route("/cabinet/professions/<int:prof_id>/edit", methods=["POST"])
@president_required
def cabinet_profession_edit(prof_id):
    prof = q("SELECT * FROM professions WHERE id = ?", (prof_id,), one=True)
    if prof is None:
        abort(404)
    name, kind, schedule, description, errors = _validate_profession_form()
    if not errors and profession_name_taken(name, exclude_id=prof_id):
        errors.append("Профессия с таким названием уже существует.")
    if errors:
        for err in errors:
            flash(err, "error")
    else:
        ex(
            "UPDATE professions SET name = ?, description = ?, schedule = ?, kind = ? WHERE id = ?",
            (name, description, schedule, kind, prof_id),
        )
        log_action(g.user, "Изменена профессия", f"Профессия №{prof_id}: «{name}» ({KIND_LABELS.get(kind, kind)})")
        flash(f"Профессия «{name}» обновлена.", "success")
    return redirect(url_for("cabinet") + "#professions")


@app.route("/cabinet/professions/<int:prof_id>/delete", methods=["POST"])
@president_required
def cabinet_profession_delete(prof_id):
    prof = q("SELECT * FROM professions WHERE id = ?", (prof_id,), one=True)
    if prof is None:
        abort(404)
    ex("UPDATE users SET profession_id = NULL WHERE profession_id = ?", (prof_id,))
    ex("DELETE FROM professions WHERE id = ?", (prof_id,))
    log_action(g.user, "Удалена профессия", f"Профессия «{prof['name']}»")
    flash(f"Профессия «{prof['name']}» удалена, её сотрудники стали игроками.", "success")
    return redirect(url_for("cabinet") + "#professions")


@app.route("/cabinet/users/<int:user_id>/profession", methods=["POST"])
@president_required
def cabinet_user_profession(user_id):
    target = get_user(user_id)
    if target is None:
        abort(404)
    raw = (request.form.get("profession_id") or "").strip()
    new_pid = None
    prof_name = "без профессии"
    if raw:
        pid = to_int(raw)
        prof = q("SELECT * FROM professions WHERE id = ?", (pid,), one=True) if pid else None
        if prof is None:
            flash("Профессия не найдена.", "error")
            return redirect(url_for("cabinet") + "#users")
        new_pid = prof["id"]
        prof_name = f"«{prof['name']}»"
    ex("UPDATE users SET profession_id = ? WHERE id = ?", (new_pid, user_id))
    log_action(g.user, "Назначение профессии", f"Игроку {target['username']} назначено: {prof_name}", subject_id=user_id)
    flash(f"Игроку {target['username']} назначено: {prof_name}.", "success")
    return redirect(url_for("cabinet") + "#users")


# ---------------------------------------------------------------- errors


def _error_handler(code, default_message, use_description=False):
    def handler(error):
        message = default_message
        if use_description:
            desc = getattr(error, "description", None)
            if desc and re.search(r"[А-Яа-яЁё]", str(desc)):
                message = str(desc)
        return render_template("error.html", code=code, message=message), code
    return handler


@app.errorhandler(400)
def handle_400(error):
    return _error_handler(400, "Некорректный запрос.", use_description=True)(error)


@app.errorhandler(403)
def handle_403(error):
    return render_template("error.html", code=403, message="Недостаточно прав для этого действия."), 403


@app.errorhandler(404)
def handle_404(error):
    return render_template("error.html", code=404, message="Страница или запись не найдена."), 404


@app.errorhandler(405)
def handle_405(error):
    return render_template("error.html", code=405, message="Метод запроса не поддерживается."), 405


@app.errorhandler(413)
def handle_413(error):
    return render_template("error.html", code=413, message="Слишком большой запрос."), 413


@app.errorhandler(500)
def handle_500(error):
    return render_template("error.html", code=500, message="Внутренняя ошибка сервера. Попробуйте позже."), 500


# ---------------------------------------------------------------- templates

TEMPLATES = {}

TEMPLATES["base.html"] = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}Госуслуги Minecraft{% endblock %}</title>
<style>
:root{
  --bg:#0d1117; --card:#161b22; --card-2:#1c2128; --border:#30363d; --border-soft:#21262d;
  --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --green:#3fb950; --red:#f85149; --yellow:#d29922; --radius:12px;
}
*,*::before,*::after{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--text);
  font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
h1,h2,h3{line-height:1.25;margin:0 0 .5rem}
h1{font-size:1.6rem}
h2{font-size:1.15rem;margin-bottom:.75rem}
p{margin:.35rem 0}
.muted{color:var(--muted)}
.small{font-size:.85rem}
.center{text-align:center}
.nowrap{white-space:nowrap}
.topbar{position:sticky;top:0;z-index:20;background:rgba(13,17,23,.94);backdrop-filter:blur(8px);border-bottom:1px solid var(--border)}
.topbar-inner{max-width:1180px;margin:0 auto;padding:.6rem 1rem;display:flex;align-items:center;gap:1rem;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:.5rem;font-weight:700;font-size:1.05rem;color:var(--text);white-space:nowrap}
.brand:hover{text-decoration:none}
.brand-accent{color:var(--green)}
.logo-mark{width:22px;height:22px;border-radius:5px;background:linear-gradient(135deg,var(--green),var(--accent));box-shadow:inset 0 0 0 3px rgba(13,17,23,.35);flex:none}
.nav{display:flex;flex-wrap:wrap;gap:.25rem;flex:1;min-width:0}
.nav a{color:var(--muted);padding:.35rem .65rem;border-radius:8px;font-size:.92rem;white-space:nowrap}
.nav a:hover{color:var(--text);background:var(--card);text-decoration:none}
.nav a.active{color:var(--text);background:var(--card);box-shadow:inset 0 0 0 1px var(--border)}
.userbox{display:flex;align-items:center;gap:.5rem;margin-left:auto}
.userbox .uname{font-weight:600;font-size:.92rem}
.container{width:100%;max-width:1180px;margin:0 auto;padding:1.25rem 1rem 2.5rem;flex:1}
.footer{border-top:1px solid var(--border-soft);color:var(--muted);font-size:.82rem;text-align:center;padding:1rem}
.page-head{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap;margin-bottom:1rem}
.head-badges{display:flex;gap:.4rem;flex-wrap:wrap}
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:1.1rem 1.2rem;margin-bottom:1rem}
.card h2{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
.card-title-note{color:var(--muted);font-weight:400;font-size:.85rem}
.grid-2{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:1rem;align-items:start}
.grid-2 .card{margin-bottom:0}
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:.75rem;margin-bottom:1rem}
.stat{display:block;background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:.9rem 1rem;color:var(--text)}
.stat:hover{border-color:var(--accent);text-decoration:none}
.stat-value{font-size:1.7rem;font-weight:700;line-height:1.1}
.stat-label{font-size:.88rem;margin-top:.15rem}
.stat-hint{font-size:.78rem;color:var(--muted)}
.badge{display:inline-flex;align-items:center;gap:.3rem;padding:.12rem .55rem;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--border);background:var(--card-2);color:var(--muted);white-space:nowrap}
.badge-accent{color:var(--accent);border-color:rgba(88,166,255,.4);background:rgba(88,166,255,.1)}
.badge-green{color:var(--green);border-color:rgba(63,185,80,.4);background:rgba(63,185,80,.1)}
.badge-red{color:var(--red);border-color:rgba(248,81,73,.4);background:rgba(248,81,73,.1)}
.badge-yellow{color:var(--yellow);border-color:rgba(210,153,34,.4);background:rgba(210,153,34,.1)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:.4rem;padding:.5rem .95rem;border-radius:8px;border:1px solid var(--border);background:var(--card-2);color:var(--text);font:inherit;font-weight:600;font-size:.9rem;cursor:pointer;line-height:1.2;text-decoration:none;white-space:nowrap}
.btn:hover{text-decoration:none;border-color:var(--muted)}
.btn-primary{background:var(--accent);border-color:var(--accent);color:#0d1117}
.btn-primary:hover{filter:brightness(1.08);border-color:var(--accent)}
.btn-green{background:var(--green);border-color:var(--green);color:#0d1117}
.btn-green:hover{filter:brightness(1.08);border-color:var(--green)}
.btn-red{background:transparent;border-color:rgba(248,81,73,.5);color:var(--red)}
.btn-red:hover{background:rgba(248,81,73,.12);border-color:var(--red)}
.btn-ghost{background:transparent}
.btn-sm{padding:.3rem .65rem;font-size:.82rem}
.btn-block{width:100%}
.btn-row{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center}
.form{display:flex;flex-direction:column;gap:.8rem}
.form-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:.8rem}
label{display:flex;flex-direction:column;gap:.3rem;font-size:.88rem;color:var(--muted);font-weight:600}
input[type=text],input[type=password],input[type=datetime-local],select,textarea{width:100%;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:.55rem .7rem;font:inherit;font-size:.95rem;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(88,166,255,.15)}
textarea{min-height:84px;resize:vertical}
select option{background:var(--card);color:var(--text)}
.hint{font-size:.8rem;color:var(--muted);font-weight:400}
.inline-form{display:inline}
.flashes{display:flex;flex-direction:column;gap:.5rem;margin-bottom:1rem}
.flash{padding:.65rem .9rem;border-radius:8px;border:1px solid var(--border);font-size:.92rem}
.flash-success{border-color:rgba(63,185,80,.5);background:rgba(63,185,80,.1);color:#7ee787}
.flash-error{border-color:rgba(248,81,73,.5);background:rgba(248,81,73,.1);color:#ffa198}
.flash-info{border-color:rgba(88,166,255,.5);background:rgba(88,166,255,.1);color:#a5d6ff}
.table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch;margin:0 -1.2rem;padding:0 1.2rem}
table{width:100%;border-collapse:collapse;font-size:.9rem;min-width:560px}
th{text-align:left;color:var(--muted);font-weight:600;font-size:.8rem;text-transform:uppercase;letter-spacing:.03em;padding:.45rem .6rem;border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:.55rem .6rem;border-bottom:1px solid var(--border-soft);vertical-align:top}
tr:last-child td{border-bottom:none}
td.actions{white-space:nowrap}
.item{display:block;padding:.8rem 0;border-bottom:1px solid var(--border-soft)}
.item:last-child{border-bottom:none}
.item-head{display:flex;justify-content:space-between;gap:.75rem;flex-wrap:wrap;align-items:center;margin-bottom:.3rem}
.item-title{font-weight:600}
.item-body{white-space:pre-wrap;color:#c9d1d9;font-size:.93rem}
.item-meta{color:var(--muted);font-size:.8rem;margin-top:.35rem}
.quick-links{display:flex;flex-wrap:wrap;gap:.5rem}
.quick-links .btn{flex:1 1 auto}
.empty{padding:1.1rem;border:1px dashed var(--border);border-radius:10px;color:var(--muted);text-align:center;font-size:.92rem}
.note{background:rgba(88,166,255,.08);border:1px solid rgba(88,166,255,.3);border-radius:8px;padding:.6rem .8rem;font-size:.88rem;color:#a5d6ff}
details.box{border:1px solid var(--border-soft);border-radius:8px;padding:.55rem .75rem;background:var(--card-2)}
details.box summary{cursor:pointer;font-weight:600;font-size:.9rem}
details.box[open]{padding-bottom:.75rem}
.tabs{display:flex;flex-wrap:wrap;gap:.4rem;margin-bottom:1rem}
.tabs a{padding:.3rem .7rem;border-radius:999px;border:1px solid var(--border);color:var(--muted);font-size:.85rem;font-weight:600}
.tabs a:hover{color:var(--text);text-decoration:none;border-color:var(--accent)}
.auth-wrap{max-width:430px;margin:2.5rem auto}
.auth-card h1{font-size:1.45rem}
.profile-head{display:flex;gap:1rem;align-items:center;flex-wrap:wrap}
.avatar{width:56px;height:56px;border-radius:10px;background:linear-gradient(135deg,var(--green),var(--accent));display:flex;align-items:center;justify-content:center;font-weight:800;font-size:1.4rem;color:#0d1117;flex:none}
.profile-meta{display:flex;flex-wrap:wrap;gap:.4rem 1.2rem;color:var(--muted);font-size:.88rem;margin-top:.25rem}
@media (max-width:640px){
  .container{padding:1rem .75rem 2rem}
  .topbar-inner{padding:.5rem .75rem;gap:.5rem}
  .nav{order:3;flex-basis:100%;flex-wrap:nowrap;overflow-x:auto;padding-bottom:.2rem}
  .userbox{margin-left:auto}
  h1{font-size:1.35rem}
  .card{padding:.95rem 1rem}
  .table-wrap{margin:0 -1rem;padding:0 1rem}
}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <a class="brand" href="{{ url_for('index') if current_user else url_for('login') }}">
      <span class="logo-mark" aria-hidden="true"></span>
      Госуслуги <span class="brand-accent">Minecraft</span>
    </a>
    {% if current_user %}
    <nav class="nav">
      <a href="{{ url_for('index') }}" class="{{ 'active' if request.endpoint == 'index' }}">Главная</a>
      <a href="{{ url_for('profile') }}" class="{{ 'active' if request.endpoint in ('profile', 'citizen') }}">Личное дело</a>
      <a href="{{ url_for('doctors') }}" class="{{ 'active' if request.endpoint == 'doctors' }}">Записаться к врачу</a>
      <a href="{{ url_for('police') }}" class="{{ 'active' if request.endpoint == 'police' }}">Вызвать полицию</a>
      <a href="{{ url_for('fines') }}" class="{{ 'active' if request.endpoint == 'fines' }}">Штрафы</a>
      <a href="{{ url_for('laws') }}" class="{{ 'active' if request.endpoint == 'laws' }}">Законы</a>
      {% if is_doctor %}<a href="{{ url_for('doctor') }}" class="{{ 'active' if request.endpoint == 'doctor' }}">Мои приёмы</a>{% endif %}
      {% if is_president %}<a href="{{ url_for('cabinet') }}" class="{{ 'active' if request.endpoint == 'cabinet' }}">Кабинет президента</a>{% endif %}
    </nav>
    <div class="userbox">
      <span class="uname">{{ current_user.username }}</span>
      <form method="post" action="{{ url_for('logout') }}" class="inline-form">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-sm btn-ghost" type="submit">Выйти</button>
      </form>
    </div>
    {% endif %}
  </div>
</header>
<main class="container">
  {% with messages = get_flashed_messages(with_categories=true) %}
    {% if messages %}
      <div class="flashes">
        {% for category, message in messages %}
          <div class="flash flash-{{ category }}">{{ message }}</div>
        {% endfor %}
      </div>
    {% endif %}
  {% endwith %}
  {% block content %}{% endblock %}
</main>
<footer class="footer">Госуслуги Minecraft — реестр государственных услуг и нарушений: только записи, отметки и статусы.</footer>
</body>
</html>
"""

TEMPLATES["login.html"] = """{% extends "base.html" %}
{% block title %}Вход — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="auth-wrap">
  <div class="card auth-card">
    <h1>Вход в реестр</h1>
    <p class="muted">Госуслуги Minecraft — реестр услуг и нарушений для вашего сервера.</p>
    <form method="post" action="{{ url_for('login') }}" class="form">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <input type="hidden" name="next" value="{{ next_url }}">
      <label>Имя игрока
        <input type="text" name="username" value="{{ request.form.get('username', '') }}" required maxlength="32" autocomplete="username" autofocus>
      </label>
      <label>Пароль
        <input type="password" name="password" required maxlength="128" autocomplete="current-password">
      </label>
      <button class="btn btn-primary btn-block" type="submit">Войти</button>
    </form>
    <p class="muted center" style="margin-top:.9rem">Нет аккаунта? <a href="{{ url_for('register') }}">Зарегистрироваться</a></p>
  </div>
</div>
{% endblock %}
"""

TEMPLATES["register.html"] = """{% extends "base.html" %}
{% block title %}Регистрация — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="auth-wrap">
  <div class="card auth-card">
    <h1>Регистрация</h1>
    {% if first_user %}
    <div class="note" style="margin-bottom:.9rem">Вы первый зарегистрированный игрок — после регистрации получите роль <strong>Президента</strong>.</div>
    {% endif %}
    <form method="post" action="{{ url_for('register') }}" class="form">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label>Имя игрока
        <input type="text" name="username" value="{{ username }}" required minlength="3" maxlength="32" autocomplete="username" autofocus placeholder="Например, Steve">
        <span class="hint">3–32 символа: буквы, цифры, «_» или «-».</span>
      </label>
      <label>Пароль
        <input type="password" name="password" required minlength="6" maxlength="128" autocomplete="new-password">
      </label>
      <label>Повторите пароль
        <input type="password" name="password2" required minlength="6" maxlength="128" autocomplete="new-password">
      </label>
      <button class="btn btn-primary btn-block" type="submit">Создать аккаунт</button>
    </form>
    <p class="muted center" style="margin-top:.9rem">Уже есть аккаунт? <a href="{{ url_for('login') }}">Войти</a></p>
  </div>
</div>
{% endblock %}
"""

TEMPLATES["index.html"] = """{% extends "base.html" %}
{% block title %}Главная — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="page-head">
  <div>
    <h1>Госуслуги Minecraft</h1>
    <p class="muted">Реестр услуг и нарушений. Здравствуйте, {{ current_user.username }}!</p>
  </div>
  <div class="head-badges">
    {% if is_president %}<span class="badge badge-accent">Президент</span>
    {% elif current_user.profession_id %}<span class="badge badge-green">Госслужащий · {{ current_user.profession_name }}</span>
    {% else %}<span class="badge">Игрок</span>{% endif %}
    {% if current_user.profession_schedule %}<span class="badge">График: {{ current_user.profession_schedule }}</span>{% endif %}
  </div>
</div>

<div class="stats">
  {% for c in cards %}
  <a class="stat" href="{{ c.url }}">
    <div class="stat-value">{{ c.value }}</div>
    <div class="stat-label">{{ c.label }}</div>
    <div class="stat-hint">{{ c.hint }}</div>
  </a>
  {% endfor %}
</div>

<div class="grid-2">
  <section class="card">
    <h2>Быстрые действия</h2>
    <div class="quick-links">
      <a class="btn btn-primary" href="{{ url_for('doctors') }}">Записаться к врачу</a>
      <a class="btn" href="{{ url_for('police') }}">Вызвать полицию</a>
      <a class="btn" href="{{ url_for('profile') }}">Личное дело</a>
      <a class="btn" href="{{ url_for('fines') }}">Штрафы</a>
      <a class="btn" href="{{ url_for('laws') }}">Законы</a>
      {% if is_doctor %}<a class="btn" href="{{ url_for('doctor') }}">Мои приёмы</a>{% endif %}
      {% if is_police %}<a class="btn" href="{{ url_for('police') }}#queue">Очередь вызовов</a>{% endif %}
      {% if is_president %}<a class="btn" href="{{ url_for('cabinet') }}">Кабинет президента</a>{% endif %}
    </div>
  </section>
  <section class="card">
    <h2>Последние законы <span class="card-title-note">всего: {{ laws_total }}</span></h2>
    {% if recent_laws %}
      {% for law in recent_laws %}
      <div class="item">
        <div class="item-head">
          <span class="item-title">Закон №{{ law.id }}. {{ law.title }}</span>
        </div>
        <div class="item-body">{{ law.body[:220] }}{% if law.body|length > 220 %}…{% endif %}</div>
        <div class="item-meta">{{ law.author_name }} · {{ law.created_at|fmt_dt }}</div>
      </div>
      {% endfor %}
      <p><a href="{{ url_for('laws') }}">Все законы →</a></p>
    {% else %}
      <div class="empty">Законов пока нет.</div>
    {% endif %}
  </section>
</div>
{% endblock %}
"""

TEMPLATES["citizen.html"] = """{% extends "base.html" %}
{% block title %}{{ citizen.username }} — личное дело{% endblock %}
{% block content %}
<div class="page-head">
  <div>
    <h1>Личное дело</h1>
    <p class="muted">{% if own %}Ваша карточка в реестре{% else %}Карточка гражданина{% endif %}</p>
  </div>
  {% if not own %}<a class="btn btn-sm" href="{{ url_for('index') }}">На главную</a>{% endif %}
</div>

<section class="card">
  <div class="profile-head">
    <div class="avatar">{{ citizen.username[:1]|upper }}</div>
    <div>
      <h2 style="margin-bottom:.2rem">{{ citizen.username }}</h2>
      <div class="head-badges">
        {% if citizen.role == 'president' %}<span class="badge badge-accent">Президент</span>
        {% elif citizen.profession_id %}<span class="badge badge-green">Госслужащий · {{ citizen.profession_name }}</span>
        {% else %}<span class="badge">Игрок</span>{% endif %}
        {% if citizen.profession_schedule %}<span class="badge">График: {{ citizen.profession_schedule }}</span>{% endif %}
      </div>
      <div class="profile-meta">
        <span>ID: {{ citizen.id }}</span>
        <span>В реестре с {{ citizen.created_at|fmt_dt }}</span>
      </div>
      {% if citizen.profession_description %}<p class="muted small" style="margin-top:.35rem">{{ citizen.profession_description }}</p>{% endif %}
    </div>
  </div>
</section>

<section class="card">
  <h2>Штрафы <span class="card-title-note">всего: {{ fines|length }}, не погашено: {{ unpaid_fines }}</span></h2>
  {% if fines %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Закон</th><th>Описание</th><th>Кто выписал</th><th>Статус</th><th>Выписан</th><th>Погашен</th>{% if own %}<th></th>{% endif %}</tr></thead>
      <tbody>
      {% for f in fines %}
        <tr>
          <td>{{ f.id }}</td>
          <td>{{ f.law }}</td>
          <td>{{ f.description }}</td>
          <td>{{ f.issuer_name }}</td>
          <td><span class="badge {{ f.status|status_class }}">{{ f.status }}</span></td>
          <td class="nowrap">{{ f.created_at|fmt_dt }}</td>
          <td class="nowrap">{{ f.paid_at|fmt_dt }}</td>
          {% if own %}
          <td class="actions">
            {% if f.status == 'не погашен' %}
            <form method="post" action="{{ url_for('fine_pay', fine_id=f.id) }}" class="inline-form">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <input type="hidden" name="back" value="profile">
              <button class="btn btn-sm btn-green" type="submit">Погасить</button>
            </form>
            {% endif %}
          </td>
          {% endif %}
        </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}
  <div class="empty">Штрафов нет.</div>
  {% endif %}
</section>

<section class="card">
  <h2>Записи к врачу <span class="card-title-note">{{ appointments|length }}</span></h2>
  {% if appointments %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Врач</th><th>Дата и время</th><th>Жалоба</th><th>Статус</th><th>Итог приёма</th></tr></thead>
      <tbody>
      {% for a in appointments %}
      <tr>
        <td>{{ a.id }}</td>
        <td>{{ a.doctor_name }}</td>
        <td class="nowrap">{{ a.date_time|fmt_dt }}</td>
        <td>{{ a.complaint }}</td>
        <td><span class="badge {{ a.status|status_class }}">{{ a.status }}</span></td>
        <td>{{ a.result or '—' }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}<div class="empty">Записей к врачу нет.</div>{% endif %}
</section>

<section class="card">
  <h2>Вызовы полиции <span class="card-title-note">{{ calls|length }}</span></h2>
  {% if calls %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Адрес</th><th>Причина</th><th>Статус</th><th>Сотрудник</th><th>Итог</th><th>Создан</th></tr></thead>
      <tbody>
      {% for c in calls %}
      <tr>
        <td>{{ c.id }}</td>
        <td>{{ c.address }}</td>
        <td>{{ c.reason }}</td>
        <td><span class="badge {{ c.status|status_class }}">{{ c.status }}</span></td>
        <td>{{ c.officer_name or '—' }}</td>
        <td>{{ c.result or '—' }}</td>
        <td class="nowrap">{{ c.created_at|fmt_dt }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}<div class="empty">Вызовов полиции нет.</div>{% endif %}
</section>

{% if work_appointments %}
<section class="card">
  <h2>Приёмы, которые проводит врач <span class="card-title-note">{{ work_appointments|length }}</span></h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Пациент</th><th>Дата и время</th><th>Жалоба</th><th>Статус</th><th>Итог</th></tr></thead>
      <tbody>
      {% for a in work_appointments %}
      <tr>
        <td>{{ a.id }}</td>
        <td>{{ a.patient_name }}</td>
        <td class="nowrap">{{ a.date_time|fmt_dt }}</td>
        <td>{{ a.complaint }}</td>
        <td><span class="badge {{ a.status|status_class }}">{{ a.status }}</span></td>
        <td>{{ a.result or '—' }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</section>
{% endif %}

{% if work_calls %}
<section class="card">
  <h2>Выезды полицейского <span class="card-title-note">{{ work_calls|length }}</span></h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Заявитель</th><th>Адрес</th><th>Причина</th><th>Статус</th><th>Итог</th></tr></thead>
      <tbody>
      {% for c in work_calls %}
      <tr>
        <td>{{ c.id }}</td>
        <td>{{ c.caller_name }}</td>
        <td>{{ c.address }}</td>
        <td>{{ c.reason }}</td>
        <td><span class="badge {{ c.status|status_class }}">{{ c.status }}</span></td>
        <td>{{ c.result or '—' }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
</section>
{% endif %}

<section class="card">
  <h2>История действий <span class="card-title-note">последние {{ history|length }}</span></h2>
  {% if history %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>Когда</th><th>Кто</th><th>Действие</th><th>Подробности</th></tr></thead>
      <tbody>
      {% for h in history %}
      <tr>
        <td class="nowrap">{{ h.created_at|fmt_dt }}</td>
        <td>{{ h.actor_name }}</td>
        <td>{{ h.action }}</td>
        <td>{{ h.details }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}<div class="empty">Записей в истории пока нет.</div>{% endif %}
</section>
{% endblock %}
"""

TEMPLATES["error.html"] = """{% extends "base.html" %}
{% block title %}Ошибка {{ code }} — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="auth-wrap">
  <div class="card auth-card center">
    <h1 style="font-size:2.6rem;margin-bottom:.2rem">{{ code }}</h1>
    <p class="muted">{{ message }}</p>
    <p style="margin-top:1rem"><a class="btn btn-primary" href="{{ url_for('index') if current_user else url_for('login') }}">На главную</a></p>
  </div>
</div>
{% endblock %}
"""

TEMPLATES["doctors.html"] = """{% extends "base.html" %}
{% block title %}Записаться к врачу — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="page-head">
  <div>
    <h1>Записаться к врачу</h1>
    <p class="muted">Выберите врача, дату и время приёма и опишите жалобу.</p>
  </div>
  {% if is_doctor %}<a class="btn" href="{{ url_for('doctor') }}">Мои приёмы как врача</a>{% endif %}
</div>

<div class="grid-2">
  <section class="card">
    <h2>Новая запись</h2>
    {% if doctors %}
    <form method="post" action="{{ url_for('appointment_create') }}" class="form">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label>Врач
        <select name="doctor_id" required>
          <option value="" disabled selected>Выберите врача</option>
          {% for d in doctors %}
          <option value="{{ d.id }}">{{ d.username }} — {{ d.profession_name }}{% if d.schedule %} ({{ d.schedule }}){% endif %}</option>
          {% endfor %}
        </select>
      </label>
      <label>Дата и время приёма
        <input type="datetime-local" name="date_time" required min="{{ now_input }}">
        <span class="hint">Указывайте время по Москве.</span>
      </label>
      <label>Жалоба
        <textarea name="complaint" required maxlength="1000" placeholder="Что беспокоит?"></textarea>
      </label>
      <button class="btn btn-primary" type="submit">Записаться</button>
    </form>
    {% else %}
    <div class="empty">Врачей пока нет. Президент может назначить врача в кабинете.</div>
    {% endif %}
  </section>

  <section class="card">
    <h2>Врачи и график работы</h2>
    {% if doctors %}
      {% for d in doctors %}
      <div class="item">
        <div class="item-head">
          <span class="item-title">{{ d.username }}</span>
          <span class="badge badge-green">{{ d.profession_name }}</span>
        </div>
        <div class="item-meta">График: {{ d.schedule or 'не указан' }}</div>
        {% if d.description %}<div class="item-body">{{ d.description }}</div>{% endif %}
      </div>
      {% endfor %}
    {% else %}
      <div class="empty">Список врачей пуст.</div>
    {% endif %}
  </section>
</div>

<section class="card" style="margin-top:1rem">
  <h2>Мои записи <span class="card-title-note">{{ appointments|length }}</span></h2>
  {% if appointments %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Врач</th><th>Дата и время</th><th>Жалоба</th><th>Статус</th><th>Итог</th><th></th></tr></thead>
      <tbody>
      {% for a in appointments %}
      <tr>
        <td>{{ a.id }}</td>
        <td>{{ a.doctor_name }}</td>
        <td class="nowrap">{{ a.date_time|fmt_dt }}</td>
        <td>{{ a.complaint }}</td>
        <td><span class="badge {{ a.status|status_class }}">{{ a.status }}</span></td>
        <td>{{ a.result or '—' }}</td>
        <td class="actions">
          {% if a.status == 'записан' %}
          <form method="post" action="{{ url_for('appointment_cancel', appt_id=a.id) }}" class="inline-form" onsubmit="return confirm('Отменить запись?')">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button class="btn btn-sm btn-red" type="submit">Отменить</button>
          </form>
          {% endif %}
        </td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}<div class="empty">Вы ещё не записывались к врачу.</div>{% endif %}
</section>
{% endblock %}
"""

TEMPLATES["doctor.html"] = """{% extends "base.html" %}
{% block title %}Мои приёмы — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="page-head">
  <div>
    <h1>Кабинет врача</h1>
    <p class="muted">{{ current_user.profession_name }} · график: {{ current_user.profession_schedule or 'не указан' }}</p>
  </div>
  <a class="btn" href="{{ url_for('doctors') }}">Страница записи</a>
</div>

<section class="card">
  <h2>Ожидают приёма <span class="card-title-note">{{ pending|length }}</span></h2>
  {% if pending %}
    {% for a in pending %}
    <div class="item">
      <div class="item-head">
        <span class="item-title">№{{ a.id }} · {{ a.patient_name }}</span>
        <span class="badge badge-accent">{{ a.date_time|fmt_dt }}</span>
      </div>
      <div class="item-body">{{ a.complaint }}</div>
      <div class="item-meta">Записан: {{ a.created_at|fmt_dt }}</div>
      <form method="post" action="{{ url_for('appointment_accept', appt_id=a.id) }}" class="form" style="margin-top:.6rem">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label>Итог приёма
          <textarea name="result" required maxlength="2000" placeholder="Диагноз, лечение, рекомендации"></textarea>
        </label>
        <div class="btn-row">
          <button class="btn btn-green" type="submit">Отметить «принят»</button>
        </div>
      </form>
      <form method="post" action="{{ url_for('appointment_cancel', appt_id=a.id) }}" class="inline-form" onsubmit="return confirm('Отменить запись пациента?')" style="margin-top:.5rem">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-sm btn-red" type="submit">Отменить запись</button>
      </form>
    </div>
    {% endfor %}
  {% else %}
    <div class="empty">Нет записей, ожидающих приёма.</div>
  {% endif %}
</section>

<section class="card">
  <h2>История приёмов <span class="card-title-note">{{ history|length }}</span></h2>
  {% if history %}
    {% for a in history %}
    <div class="item">
      <div class="item-head">
        <span class="item-title">№{{ a.id }} · {{ a.patient_name }}</span>
        <span class="badge {{ a.status|status_class }}">{{ a.status }}</span>
      </div>
      <div class="item-meta">{{ a.date_time|fmt_dt }} · записан {{ a.created_at|fmt_dt }}</div>
      <div class="item-body">{{ a.complaint }}</div>
      {% if a.status == 'принят' %}
      <form method="post" action="{{ url_for('appointment_accept', appt_id=a.id) }}" class="form" style="margin-top:.5rem">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label>Итог приёма
          <textarea name="result" required maxlength="2000">{{ a.result }}</textarea>
        </label>
        <div class="btn-row"><button class="btn btn-sm" type="submit">Сохранить итог</button></div>
      </form>
      {% elif a.result %}
      <div class="item-body"><strong>Итог:</strong> {{ a.result }}</div>
      {% endif %}
    </div>
    {% endfor %}
  {% else %}
    <div class="empty">История приёмов пуста.</div>
  {% endif %}
</section>
{% endblock %}
"""

TEMPLATES["police.html"] = """{% extends "base.html" %}
{% block title %}Полиция — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="page-head">
  <div>
    <h1>Вызов полиции</h1>
    <p class="muted">Опишите, где и что случилось. Дежурный полицейский возьмёт вызов в работу.</p>
  </div>
  {% if is_police %}<span class="badge badge-green">Полицейский · {{ current_user.profession_name }}</span>{% endif %}
</div>

<div class="grid-2">
  <section class="card">
    <h2>Новый вызов</h2>
    <form method="post" action="{{ url_for('police_call_create') }}" class="form">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label>Адрес или координаты
        <input type="text" name="address" required maxlength="200" placeholder="Например: x 120, y 64, z -340, у ратуши">
      </label>
      <label>Причина вызова
        <textarea name="reason" required maxlength="1000" placeholder="Что произошло?"></textarea>
      </label>
      <button class="btn btn-primary" type="submit">Вызвать полицию</button>
    </form>
  </section>

  <section class="card">
    <h2>Мои вызовы <span class="card-title-note">{{ my_calls|length }}</span></h2>
    {% if my_calls %}
      {% for c in my_calls %}
      <div class="item">
        <div class="item-head">
          <span class="item-title">№{{ c.id }} · {{ c.address }}</span>
          <span class="badge {{ c.status|status_class }}">{{ c.status }}</span>
        </div>
        <div class="item-body">{{ c.reason }}</div>
        {% if c.officer_name %}<div class="item-meta">Сотрудник: {{ c.officer_name }}</div>{% endif %}
        {% if c.result %}<div class="item-body"><strong>Итог:</strong> {{ c.result }}</div>{% endif %}
        <div class="item-meta">Создан: {{ c.created_at|fmt_dt }}</div>
      </div>
      {% endfor %}
    {% else %}
      <div class="empty">Вы ещё не вызывали полицию.</div>
    {% endif %}
  </section>
</div>

{% if is_police %}
<section class="card" id="queue" style="margin-top:1rem">
  <h2>Свободные вызовы <span class="card-title-note">{{ queue|length }}</span></h2>
  {% if queue %}
    {% for c in queue %}
    <div class="item">
      <div class="item-head">
        <span class="item-title">№{{ c.id }} · {{ c.caller_name }} · {{ c.address }}</span>
        <span class="badge badge-accent">{{ c.created_at|fmt_dt }}</span>
      </div>
      <div class="item-body">{{ c.reason }}</div>
      <form method="post" action="{{ url_for('police_call_take', call_id=c.id) }}" style="margin-top:.5rem">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-sm btn-primary" type="submit">Взять вызов</button>
      </form>
    </div>
    {% endfor %}
  {% else %}
    <div class="empty">Свободных вызовов нет.</div>
  {% endif %}
</section>

<section class="card">
  <h2>Мои активные вызовы <span class="card-title-note">{{ mine|length }}</span></h2>
  {% if mine %}
    {% for c in mine %}
    <div class="item">
      <div class="item-head">
        <span class="item-title">№{{ c.id }} · {{ c.caller_name }} · {{ c.address }}</span>
        <span class="badge {{ c.status|status_class }}">{{ c.status }}</span>
      </div>
      <div class="item-body">{{ c.reason }}</div>
      <div class="item-meta">Создан: {{ c.created_at|fmt_dt }}</div>
      {% if c.status == 'вызов принят' %}
      <form method="post" action="{{ url_for('police_call_dispatch', call_id=c.id) }}" style="margin-top:.5rem">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-sm btn-primary" type="submit">Выехал</button>
      </form>
      {% endif %}
      <form method="post" action="{{ url_for('police_call_close', call_id=c.id) }}" class="form" style="margin-top:.6rem">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label>Итог вызова
          <textarea name="result" required maxlength="2000" placeholder="Что сделано на месте"></textarea>
        </label>
        <div class="btn-row"><button class="btn btn-sm btn-green" type="submit">Закрыть вызов</button></div>
      </form>
    </div>
    {% endfor %}
  {% else %}
    <div class="empty">У вас нет активных вызовов.</div>
  {% endif %}
</section>

<section class="card">
  <h2>Закрытые мной вызовы <span class="card-title-note">{{ closed|length }}</span></h2>
  {% if closed %}
    {% for c in closed %}
    <div class="item">
      <div class="item-head">
        <span class="item-title">№{{ c.id }} · {{ c.caller_name }} · {{ c.address }}</span>
        <span class="badge badge-green">закрыт</span>
      </div>
      <div class="item-body">{{ c.reason }}</div>
      {% if c.result %}<div class="item-body"><strong>Итог:</strong> {{ c.result }}</div>{% endif %}
      <div class="item-meta">Создан: {{ c.created_at|fmt_dt }}</div>
    </div>
    {% endfor %}
  {% else %}
    <div class="empty">Закрытых вызовов пока нет.</div>
  {% endif %}
</section>
{% endif %}
{% endblock %}
"""

TEMPLATES["fines.html"] = """{% extends "base.html" %}
{% block title %}Штрафы — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="page-head">
  <div>
    <h1>Штрафы</h1>
    <p class="muted">{% if can_issue %}Выпишите штраф нарушителю или посмотрите все записи.{% else %}Ваши штрафы и их статус.{% endif %}</p>
  </div>
  <div class="head-badges">
    <span class="badge badge-red">Не погашено: {{ unpaid_count }}</span>
    <span class="badge badge-green">Погашено: {{ paid_count }}</span>
  </div>
</div>

{% if can_issue %}
<section class="card">
  <h2>Выписать штраф</h2>
  {% if users and laws %}
  <form method="post" action="{{ url_for('fine_create') }}" class="form">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <div class="form-row">
      <label>Кому (игрок)
        <select name="user_id" required>
          <option value="" disabled selected>Выберите игрока</option>
          {% for u in users %}<option value="{{ u.id }}">{{ u.username }}</option>{% endfor %}
        </select>
      </label>
      <label>Закон
        <select name="law_id" required>
          <option value="" disabled selected>Выберите закон</option>
          {% for l in laws %}<option value="{{ l.id }}">№{{ l.id }}. {{ l.title }}</option>{% endfor %}
        </select>
      </label>
    </div>
    <label>Описание нарушения
      <textarea name="description" required maxlength="1000" placeholder="Что именно нарушено"></textarea>
    </label>
    <div class="btn-row"><button class="btn btn-red" type="submit">Выписать штраф</button></div>
  </form>
  {% elif not laws %}
  <div class="note">Законов пока нет — попросите президента создать законы, чтобы было на что ссылаться при штрафе.</div>
  {% else %}
  <div class="empty">Нет других игроков, которым можно выписать штраф.</div>
  {% endif %}
</section>
{% endif %}

<section class="card">
  <h2>{% if can_issue %}Все штрафы{% else %}Мои штрафы{% endif %} <span class="card-title-note">{{ fines|length }}</span></h2>
  {% if fines %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th>{% if can_issue %}<th>Игрок</th>{% endif %}<th>Закон</th><th>Описание</th><th>Кто выписал</th><th>Статус</th><th>Выписан</th><th>Погашен</th>{% if not can_issue %}<th></th>{% endif %}</tr></thead>
      <tbody>
      {% for f in fines %}
      <tr>
        <td>{{ f.id }}</td>
        {% if can_issue %}<td>{{ f.user_name }}</td>{% endif %}
        <td>{{ f.law }}</td>
        <td>{{ f.description }}</td>
        <td>{{ f.issuer_name }}</td>
        <td><span class="badge {{ f.status|status_class }}">{{ f.status }}</span></td>
        <td class="nowrap">{{ f.created_at|fmt_dt }}</td>
        <td class="nowrap">{{ f.paid_at|fmt_dt }}</td>
        {% if not can_issue %}
        <td class="actions">
          {% if f.status == 'не погашен' %}
          <form method="post" action="{{ url_for('fine_pay', fine_id=f.id) }}" class="inline-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button class="btn btn-sm btn-green" type="submit">Погасить</button>
          </form>
          {% endif %}
        </td>
        {% endif %}
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}
  <div class="empty">{% if can_issue %}Штрафов пока нет.{% else %}У вас нет штрафов. Соблюдайте законы!{% endif %}</div>
  {% endif %}
</section>
{% endblock %}
"""

TEMPLATES["laws.html"] = """{% extends "base.html" %}
{% block title %}Законы — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="page-head">
  <div><h1>Законы</h1><p class="muted">Действующие правила сервера.</p></div>
  <span class="badge">Всего: {{ laws|length }}</span>
</div>

{% if is_president %}
<section class="card">
  <h2>Принять новый закон</h2>
  <form method="post" action="{{ url_for('law_create') }}" class="form">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <label>Заголовок<input type="text" name="title" required maxlength="200" placeholder="Например: О запрете гриферства"></label>
    <label>Текст закона<textarea name="body" required maxlength="10000" rows="5" placeholder="Полный текст закона"></textarea></label>
    <button class="btn btn-primary" type="submit">Опубликовать закон</button>
  </form>
</section>
{% endif %}

<section class="card">
  <h2>Список законов</h2>
  {% if laws %}
    {% for law in laws %}
    <div class="item">
      <div class="item-head">
        <span class="item-title">Закон №{{ law.id }}. {{ law.title }}</span>
        <span class="badge">от {{ law.created_at|fmt_dt }}</span>
      </div>
      <div class="item-body">{{ law.body }}</div>
      <div class="item-meta">Автор: {{ law.author_name }}</div>
      {% if is_president %}
      <form method="post" action="{{ url_for('law_delete', law_id=law.id) }}" class="inline-form" onsubmit="return confirm('Удалить этот закон?')" style="margin-top:.4rem">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-sm btn-red" type="submit">Удалить</button>
      </form>
      {% endif %}
    </div>
    {% endfor %}
  {% else %}
    <div class="empty">Законов пока нет.{% if is_president %} Опубликуйте первый закон в форме выше.{% endif %}</div>
  {% endif %}
</section>
{% endblock %}
"""

TEMPLATES["cabinet.html"] = """{% extends "base.html" %}
{% block title %}Кабинет президента — Госуслуги Minecraft{% endblock %}
{% block content %}
<div class="page-head">
  <div><h1>Кабинет президента</h1><p class="muted">Профессии, назначения, законы и все записи реестра.</p></div>
  <span class="badge badge-accent">Президент · {{ current_user.username }}</span>
</div>

<div class="stats">
  <div class="stat"><div class="stat-value">{{ stats.users }}</div><div class="stat-label">Граждан</div></div>
  <div class="stat"><div class="stat-value">{{ stats.officials }}</div><div class="stat-label">Госслужащих</div></div>
  <div class="stat"><div class="stat-value">{{ stats.professions }}</div><div class="stat-label">Профессий</div></div>
  <div class="stat"><div class="stat-value">{{ stats.laws }}</div><div class="stat-label">Законов</div></div>
  <div class="stat"><div class="stat-value">{{ stats.appointments }}</div><div class="stat-label">Записей к врачу</div></div>
  <div class="stat"><div class="stat-value">{{ stats.calls_open }}</div><div class="stat-label">Открытых вызовов</div></div>
  <div class="stat"><div class="stat-value">{{ stats.fines_unpaid }}</div><div class="stat-label">Не погашено штрафов</div></div>
</div>

<div class="tabs">
  <a href="#professions">Профессии</a>
  <a href="#users">Граждане и роли</a>
  <a href="#laws">Законы</a>
  <a href="#appointments">Записи к врачу</a>
  <a href="#calls">Вызовы полиции</a>
  <a href="#fines">Штрафы</a>
  <a href="#log">Журнал действий</a>
</div>

<section class="card" id="professions">
  <h2>Профессии <span class="card-title-note">{{ professions|length }}</span></h2>
  <details class="box" style="margin-bottom:.9rem">
    <summary>Добавить профессию</summary>
    <form method="post" action="{{ url_for('cabinet_profession_create') }}" class="form" style="margin-top:.7rem">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <div class="form-row">
        <label>Название<input type="text" name="name" required maxlength="60" placeholder="Врач"></label>
        <label>Тип
          <select name="kind" required>
            <option value="doctor">Врач — принимает записи на приём</option>
            <option value="police">Полицейский — берёт вызовы и выписывает штрафы</option>
            <option value="other" selected>Другая профессия</option>
          </select>
        </label>
        <label>График работы<input type="text" name="schedule" maxlength="200" placeholder="Пн-Пт 10:00-18:00"></label>
      </div>
      <label>Описание<textarea name="description" maxlength="500" placeholder="Чем занимается профессия"></textarea></label>
      <div class="btn-row"><button class="btn btn-primary" type="submit">Создать профессию</button></div>
    </form>
  </details>

  {% if professions %}
  {% for p in professions %}
  <div class="item">
    <div class="item-head">
      <span class="item-title">{{ p.name }} <span class="badge {{ 'badge-green' if p.kind == 'doctor' else 'badge-accent' if p.kind == 'police' else '' }}">{{ kind_labels.get(p.kind, p.kind) }}</span></span>
      <span class="badge">{{ p.user_count }} чел.</span>
    </div>
    <div class="item-meta">График: {{ p.schedule or 'не указан' }}</div>
    {% if p.description %}<div class="item-body">{{ p.description }}</div>{% endif %}
    <div class="btn-row" style="margin-top:.5rem">
      <details class="box" style="flex:1 1 100%">
        <summary>Редактировать</summary>
        <form method="post" action="{{ url_for('cabinet_profession_edit', prof_id=p.id) }}" class="form" style="margin-top:.7rem">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <div class="form-row">
            <label>Название<input type="text" name="name" required maxlength="60" value="{{ p.name }}"></label>
            <label>Тип
              <select name="kind" required>
                <option value="doctor" {{ 'selected' if p.kind == 'doctor' }}>Врач — принимает записи на приём</option>
                <option value="police" {{ 'selected' if p.kind == 'police' }}>Полицейский — берёт вызовы и выписывает штрафы</option>
                <option value="other" {{ 'selected' if p.kind == 'other' }}>Другая профессия</option>
              </select>
            </label>
            <label>График работы<input type="text" name="schedule" maxlength="200" value="{{ p.schedule }}"></label>
          </div>
          <label>Описание<textarea name="description" maxlength="500">{{ p.description }}</textarea></label>
          <div class="btn-row"><button class="btn btn-sm btn-primary" type="submit">Сохранить</button></div>
        </form>
      </details>
      <form method="post" action="{{ url_for('cabinet_profession_delete', prof_id=p.id) }}" class="inline-form" onsubmit="return confirm('Удалить профессию? Все сотрудники с ней станут игроками.')">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn btn-sm btn-red" type="submit">Удалить профессию</button>
      </form>
    </div>
  </div>
  {% endfor %}
  {% else %}
  <div class="empty">Профессий пока нет. Создайте первую — например, «Врач» или «Полицейский».</div>
  {% endif %}
</section>

<section class="card" id="users">
  <h2>Граждане и назначение профессий <span class="card-title-note">{{ users|length }}</span></h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>ID</th><th>Игрок</th><th>Роль</th><th>Профессия</th><th>Назначить профессию</th><th></th></tr></thead>
      <tbody>
      {% for u in users %}
      <tr>
        <td>{{ u.id }}</td>
        <td><strong>{{ u.username }}</strong></td>
        <td>
          {% if u.role == 'president' %}<span class="badge badge-accent">Президент</span>
          {% elif u.profession_id %}<span class="badge badge-green">Госслужащий</span>
          {% else %}<span class="badge">Игрок</span>{% endif %}
        </td>
        <td>{{ u.profession_name or '—' }}</td>
        <td>
          <form method="post" action="{{ url_for('cabinet_user_profession', user_id=u.id) }}" class="btn-row" style="gap:.35rem">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <select name="profession_id" style="min-width:150px">
              <option value="">Без профессии</option>
              {% for p in professions %}<option value="{{ p.id }}" {{ 'selected' if u.profession_id == p.id }}>{{ p.name }}</option>{% endfor %}
            </select>
            <button class="btn btn-sm" type="submit">Назначить</button>
          </form>
        </td>
        <td class="actions"><a class="btn btn-sm btn-ghost" href="{{ url_for('citizen', user_id=u.id) }}">Дело</a></td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  <p class="hint" style="margin-top:.6rem">Роль определяется профессией: врач принимает записи на приём, полицейский берёт вызовы и выписывает штрафы. «Без профессии» — обычный игрок.</p>
</section>

<section class="card" id="laws">
  <h2>Законы <span class="card-title-note">{{ laws|length }}</span></h2>
  <details class="box" style="margin-bottom:.9rem">
    <summary>Принять новый закон</summary>
    <form method="post" action="{{ url_for('law_create') }}" class="form" style="margin-top:.7rem">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <input type="hidden" name="back" value="cabinet">
      <label>Заголовок<input type="text" name="title" required maxlength="200" placeholder="Например: О запрете гриферства"></label>
      <label>Текст закона<textarea name="body" required maxlength="10000" rows="4" placeholder="Полный текст закона"></textarea></label>
      <div class="btn-row"><button class="btn btn-primary" type="submit">Опубликовать закон</button></div>
    </form>
  </details>
  {% if laws %}
    {% for law in laws %}
    <div class="item">
      <div class="item-head">
        <span class="item-title">Закон №{{ law.id }}. {{ law.title }}</span>
        <span class="badge">{{ law.created_at|fmt_dt }}</span>
      </div>
      <div class="item-body">{{ law.body }}</div>
      <div class="item-meta">Автор: {{ law.author_name }}</div>
      <form method="post" action="{{ url_for('law_delete', law_id=law.id) }}" class="inline-form" onsubmit="return confirm('Удалить этот закон?')" style="margin-top:.4rem">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <input type="hidden" name="back" value="cabinet">
        <button class="btn btn-sm btn-red" type="submit">Удалить</button>
      </form>
    </div>
    {% endfor %}
  {% else %}<div class="empty">Законов пока нет.</div>{% endif %}
</section>

<section class="card" id="appointments">
  <h2>Все записи к врачу <span class="card-title-note">последние {{ appointments|length }}</span></h2>
  {% if appointments %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Пациент</th><th>Врач</th><th>Дата и время</th><th>Статус</th><th>Жалоба</th><th>Итог</th></tr></thead>
      <tbody>
      {% for a in appointments %}
      <tr>
        <td>{{ a.id }}</td>
        <td>{{ a.patient_name }}</td>
        <td>{{ a.doctor_name }}</td>
        <td class="nowrap">{{ a.date_time|fmt_dt }}</td>
        <td><span class="badge {{ a.status|status_class }}">{{ a.status }}</span></td>
        <td>{{ a.complaint }}</td>
        <td>{{ a.result or '—' }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}<div class="empty">Записей к врачу пока нет.</div>{% endif %}
</section>

<section class="card" id="calls">
  <h2>Все вызовы полиции <span class="card-title-note">последние {{ calls|length }}</span></h2>
  {% if calls %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Заявитель</th><th>Адрес</th><th>Причина</th><th>Статус</th><th>Сотрудник</th><th>Итог</th></tr></thead>
      <tbody>
      {% for c in calls %}
      <tr>
        <td>{{ c.id }}</td>
        <td>{{ c.caller_name }}</td>
        <td>{{ c.address }}</td>
        <td>{{ c.reason }}</td>
        <td><span class="badge {{ c.status|status_class }}">{{ c.status }}</span></td>
        <td>{{ c.officer_name or '—' }}</td>
        <td>{{ c.result or '—' }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}<div class="empty">Вызовов пока нет.</div>{% endif %}
</section>

<section class="card" id="fines">
  <h2>Все штрафы <span class="card-title-note">последние {{ fines|length }}</span></h2>
  {% if fines %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>№</th><th>Игрок</th><th>Закон</th><th>Описание</th><th>Кто выписал</th><th>Статус</th><th>Выписан</th><th>Погашен</th></tr></thead>
      <tbody>
      {% for f in fines %}
      <tr>
        <td>{{ f.id }}</td>
        <td>{{ f.user_name }}</td>
        <td>{{ f.law }}</td>
        <td>{{ f.description }}</td>
        <td>{{ f.issuer_name }}</td>
        <td><span class="badge {{ f.status|status_class }}">{{ f.status }}</span></td>
        <td class="nowrap">{{ f.created_at|fmt_dt }}</td>
        <td class="nowrap">{{ f.paid_at|fmt_dt }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}<div class="empty">Штрафов пока нет.</div>{% endif %}
</section>

<section class="card" id="log">
  <h2>Журнал действий <span class="card-title-note">последние {{ log|length }}</span></h2>
  {% if log %}
  <div class="table-wrap">
    <table>
      <thead><tr><th>Когда</th><th>Кто</th><th>Действие</th><th>Подробности</th></tr></thead>
      <tbody>
      {% for h in log %}
      <tr>
        <td class="nowrap">{{ h.created_at|fmt_dt }}</td>
        <td>{{ h.actor_name }}</td>
        <td>{{ h.action }}</td>
        <td>{{ h.details }}</td>
      </tr>
      {% endfor %}
      </tbody>
    </table>
  </div>
  {% else %}<div class="empty">Журнал пока пуст.</div>{% endif %}
</section>
{% endblock %}
"""

app.jinja_env.loader = DictLoader(TEMPLATES)

init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=os.environ.get("FLASK_DEBUG") == "1")
