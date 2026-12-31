import os
import hmac
import secrets
import sqlite3
from datetime import datetime
from functools import wraps

from flask import Flask, g, request, session, redirect, url_for, abort, flash, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "gosuslugi.db"))
TAX_RATE = 0.13
PAYMENT_KINDS = ["зарплата", "премия", "компенсация", "возврат"]
ROLE_NAMES = {"president": "Президент", "official": "Госслужащий", "player": "Игрок"}
STATUS_CLASSES = {
    "погашен": "green", "не погашен": "red",
    "оплачен": "green", "не оплачен": "orange",
    "принят": "green", "отменён": "red", "записан": "blue",
    "закрыт": "green", "выехал": "orange", "вызов принят": "blue",
    "выплачено": "green",
}

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "gosuslugi-minecraft-secret-key")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def fmt_dt(value):
    if not value:
        return "—"
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(str(value), fmt).strftime("%d.%m.%Y %H:%M")
        except ValueError:
            pass
    return str(value)


def fmt_money(value):
    try:
        return "{:,}".format(int(value)).replace(",", " ")
    except (TypeError, ValueError):
        return str(value)


def parse_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def parse_dt_local(value):
    for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime((value or "").strip(), fmt).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    return None


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=20)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS professions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    schedule TEXT NOT NULL DEFAULT '',
    salary INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'player',
    profession_id INTEGER REFERENCES professions(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS appointments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    doctor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    date_time TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'записан',
    complaint TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS police_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'вызов принят',
    officer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    result TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    law TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'не погашен',
    created_at TEXT NOT NULL,
    paid_at TEXT
);
CREATE TABLE IF NOT EXISTS laws (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    author_name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS taxes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    amount INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'не оплачен',
    created_at TEXT NOT NULL,
    paid_at TEXT
);
CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    amount INTEGER NOT NULL,
    tax INTEGER NOT NULL,
    net INTEGER NOT NULL,
    comment TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""


def init_db():
    db = sqlite3.connect(DB_PATH, timeout=20)
    try:
        db.executescript(SCHEMA)
        db.commit()
    finally:
        db.close()


init_db()

app.jinja_env.filters["fmt_dt"] = fmt_dt
app.jinja_env.filters["money"] = fmt_money


@app.template_filter("role_ru")
def role_ru(role):
    return ROLE_NAMES.get(role, role)


@app.template_filter("status_class")
def status_class(status):
    return STATUS_CLASSES.get(status, "")


def csrf_token():
    token = session.get("_csrf")
    if not token:
        token = secrets.token_hex(16)
        session["_csrf"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token

BASE_TEMPLATE = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Госуслуги Minecraft</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#c9d1d9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;line-height:1.5}
a{color:#58a6ff;text-decoration:none}a:hover{text-decoration:underline}
.header{background:#161b22;border-bottom:1px solid #30363d;padding:10px 14px;position:sticky;top:0;z-index:10}
.hin{max-width:1100px;margin:0 auto;display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between}
.brand{font-weight:700;font-size:18px;color:#58a6ff}
.userbox{display:flex;gap:8px;align-items:center;font-size:14px;flex-wrap:wrap}
.nav{max-width:1100px;margin:0 auto;display:flex;flex-wrap:wrap;gap:6px;padding-top:8px}
.nav a{padding:5px 9px;border-radius:8px;border:1px solid transparent;color:#c9d1d9;font-size:14px}
.nav a:hover{background:#21262d;text-decoration:none}
.nav a.active{background:#1f6feb33;border-color:#58a6ff;color:#58a6ff}
.container{max-width:1100px;margin:0 auto;padding:14px}
h1{font-size:23px;margin:6px 0 14px}
h2{font-size:19px;margin:22px 0 10px}
h3{font-size:16px;margin:0 0 6px}
.card{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:14px;margin-bottom:12px}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}
.stat{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:12px 14px}
.num{font-size:25px;font-weight:700;color:#58a6ff}.label{font-size:13px;color:#8b949e}
.muted{color:#8b949e;font-size:13px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;border:1px solid #30363d;background:#21262d;color:#c9d1d9}
.badge.green{color:#3fb950;border-color:#3fb95066;background:#3fb9501a}
.badge.red{color:#f85149;border-color:#f8514966;background:#f851491a}
.badge.orange{color:#d29922;border-color:#d2992266;background:#d299221a}
.badge.blue{color:#58a6ff;border-color:#58a6ff66;background:#58a6ff1a}
.btn{display:inline-block;padding:7px 13px;border-radius:8px;border:1px solid #30363d;background:#21262d;color:#c9d1d9;cursor:pointer;font-size:14px}
.btn:hover{border-color:#58a6ff;text-decoration:none}
.btn.primary{background:#1f6feb;border-color:#1f6feb;color:#fff}
.btn.green{background:#238636;border-color:#238636;color:#fff}
.btn.red{background:#da3633;border-color:#da3633;color:#fff}
.btn.small{padding:4px 9px;font-size:13px}
label{display:block;font-size:13px;color:#8b949e;margin:9px 0 3px}
input[type=text],input[type=password],input[type=number],input[type=datetime-local],select,textarea{width:100%;background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:8px;padding:8px 9px;font-size:14px;font-family:inherit}
textarea{min-height:64px;resize:vertical}
input:focus,select:focus,textarea:focus{outline:none;border-color:#58a6ff}
.form-row{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #30363d;vertical-align:top}
th{color:#8b949e;font-size:13px}
.flash{padding:9px 13px;border-radius:8px;margin-bottom:10px;border:1px solid #30363d;background:#161b22}
.flash.error{border-color:#f85149;color:#f85149}
.flash.success{border-color:#3fb950;color:#3fb950}
.feed-item{border-left:3px solid #30363d;padding:9px 13px;margin-bottom:9px;background:#161b22;border-radius:0 10px 10px 0}
.feed-item.fine{border-left-color:#f85149}
.feed-item.tax{border-left-color:#d29922}
.feed-item.payment{border-left-color:#3fb950}
.feed-item.appointment{border-left-color:#58a6ff}
.feed-item.call{border-left-color:#a371f7}
.inline-form{display:inline}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:9px}
.row-between{display:flex;flex-wrap:wrap;gap:8px;justify-content:space-between;align-items:center}
@media(max-width:640px){h1{font-size:20px}.container{padding:11px}.card{padding:11px}.nav a{font-size:13px;padding:4px 7px}}
</style>
</head>
<body>
<header class="header">
<div class="hin">
<a class="brand" href="{{ url_for('index') }}">Госуслуги Minecraft</a>
<div class="userbox">
{% if user %}
<span>{{ user.username }}</span>
<span class="badge {{ 'blue' if user.role == 'president' else ('orange' if user.role == 'official' else '') }}">{{ user.role|role_ru }}</span>
<form class="inline-form" method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn small" type="submit">Выйти</button></form>
{% else %}
<a class="btn small primary" href="{{ url_for('login') }}">Войти</a>
<a class="btn small" href="{{ url_for('register') }}">Регистрация</a>
{% endif %}
</div>
</div>
<nav class="nav">
<a href="{{ url_for('index') }}" class="{{ 'active' if endpoint == 'index' else '' }}">Главная</a>
{% if user %}
<a href="{{ url_for('profile') }}" class="{{ 'active' if endpoint == 'profile' else '' }}">Личное дело</a>
<a href="{{ url_for('doctor') }}" class="{{ 'active' if endpoint == 'doctor' else '' }}">Записаться к врачу</a>
<a href="{{ url_for('police') }}" class="{{ 'active' if endpoint == 'police' else '' }}">Вызвать полицию</a>
<a href="{{ url_for('fines') }}" class="{{ 'active' if endpoint == 'fines' else '' }}">Штрафы</a>
<a href="{{ url_for('taxes') }}" class="{{ 'active' if endpoint == 'taxes' else '' }}">Налоги</a>
<a href="{{ url_for('payments') }}" class="{{ 'active' if endpoint == 'payments' else '' }}">Выплаты</a>
{% endif %}
<a href="{{ url_for('laws') }}" class="{{ 'active' if endpoint == 'laws' else '' }}">Законы</a>
{% if user and user.role == 'president' %}
<a href="{{ url_for('president') }}" class="{{ 'active' if endpoint == 'president' else '' }}">Кабинет президента</a>
{% endif %}
</nav>
</header>
<main class="container">
{% with messages = get_flashed_messages(with_categories=true) %}
{% for category, message in messages %}<div class="flash {{ category }}">{{ message }}</div>{% endfor %}
{% endwith %}
{{ content|safe }}
</main>
</body>
</html>"""


def render_page(template_str, **kwargs):
    ctx = {
        "user": getattr(g, "user", None),
        "endpoint": request.endpoint,
        "tax_rate": TAX_RATE,
    }
    ctx.update(kwargs)
    content = render_template_string(template_str, **ctx)
    return render_template_string(BASE_TEMPLATE, content=content, **ctx)


# --- TEMPLATES ---
INDEX_TEMPLATE = """
<div class="card">
<h1 style="margin-top:0">Госуслуги Minecraft</h1>
<p>Единый реестр государственных услуг, законов и нарушений. Только записи, отметки и статусы — без валюты, балансов и переводов.</p>
{% if president %}<p class="muted">Президент: {{ president.username }}</p>{% endif %}
{% if not user %}
<p class="muted">Первый зарегистрированный игрок автоматически становится Президентом.</p>
<div class="actions"><a class="btn primary" href="{{ url_for('register') }}">Регистрация</a><a class="btn" href="{{ url_for('login') }}">Вход</a></div>
{% endif %}
</div>
<div class="grid">
<div class="stat"><div class="num">{{ stats.users }}</div><div class="label">Граждан</div></div>
<div class="stat"><div class="num">{{ stats.laws }}</div><div class="label">Законов</div></div>
<div class="stat"><div class="num">{{ stats.fines_unpaid }}</div><div class="label">Не погашено штрафов</div></div>
<div class="stat"><div class="num">{{ stats.taxes_unpaid }}</div><div class="label">Не оплачено налогов</div></div>
<div class="stat"><div class="num">{{ stats.payments }}</div><div class="label">Выплат</div></div>
<div class="stat"><div class="num">{{ stats.calls_open }}</div><div class="label">Открытых вызовов</div></div>
<div class="stat"><div class="num">{{ stats.appointments }}</div><div class="label">Записей к врачу</div></div>
</div>
{% if user %}
<h2>Быстрый доступ</h2>
<div class="grid">
<div class="card"><h3>Личное дело</h3><p class="muted">Все штрафы, налоги, выплаты, записи и вызовы.</p><a class="btn small" href="{{ url_for('profile') }}">Открыть</a></div>
<div class="card"><h3>Записаться к врачу</h3><p class="muted">Выберите врача и время приёма.</p><a class="btn small" href="{{ url_for('doctor') }}">Перейти</a></div>
<div class="card"><h3>Вызвать полицию</h3><p class="muted">Сообщите о нарушении.</p><a class="btn small" href="{{ url_for('police') }}">Перейти</a></div>
</div>
{% endif %}
<h2>Последние законы</h2>
{% if laws %}
{% for law in laws %}
<div class="card"><h3>{{ law.title }}</h3><div class="muted">{{ law.author_name }} · {{ law.created_at|fmt_dt }}</div><p style="white-space:pre-wrap;margin:8px 0 0">{{ law.body }}</p></div>
{% endfor %}
{% else %}<div class="card muted">Законов пока нет.</div>{% endif %}
"""

PROFILE_TEMPLATE = """
{% if viewed_by_president %}<p><a class="btn small" href="{{ url_for('president') }}">← Назад в кабинет</a></p>{% endif %}
<h1>Личное дело{% if viewed_by_president %} — {{ target.username }}{% endif %}</h1>
<div class="card">
<h3>{{ target.username }}</h3>
<p><span class="badge {{ 'blue' if target.role == 'president' else ('orange' if target.role == 'official' else '') }}">{{ target.role|role_ru }}</span>
{% if target.profession_name %}<span class="badge">{{ target.profession_name }}</span>{% endif %}</p>
{% if target.profession_name %}
<p class="muted">График работы: {{ target.profession_schedule or 'не указан' }}</p>
<p>Сумма: <b>{{ salary|money }}</b>, налог 13%: <b>{{ salary_tax|money }}</b>, на руки: <b style="color:#3fb950">{{ salary_net|money }}</b></p>
{% else %}<p class="muted">Профессия не назначена.</p>{% endif %}
<p class="muted">Дата регистрации: {{ target.created_at|fmt_dt }}</p>
</div>
<h2>Лента событий</h2>
{% if feed %}
{% for item in feed %}
<div class="feed-item {{ item.cls }}">
<div class="row-between"><div><span class="badge">{{ item.badge }}</span> <b>{{ item.title }}</b></div><div class="muted">{{ item.date|fmt_dt }}</div></div>
{% if item.status %}<div style="margin-top:5px"><span class="badge {{ item.status|status_class }}">{{ item.status }}</span></div>{% endif %}
{% for line in item.lines %}<div style="margin-top:3px">{{ line }}</div>{% endfor %}
</div>
{% endfor %}
{% else %}<div class="card muted">Записей пока нет.</div>{% endif %}
"""

REGISTER_TEMPLATE = """
<div class="card" style="max-width:460px;margin:24px auto">
<h1 style="margin-top:0">Регистрация</h1>
{% if first_user %}<p class="muted">Вы первый — после регистрации станете Президентом сервера.</p>{% endif %}
<form method="post">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<label>Имя игрока</label>
<input type="text" name="username" value="{{ username or '' }}" required minlength="3" maxlength="32" autocomplete="username">
<label>Пароль</label>
<input type="password" name="password" required minlength="4" autocomplete="new-password">
<div class="actions"><button class="btn primary" type="submit">Зарегистрироваться</button></div>
</form>
<p class="muted">Уже есть аккаунт? <a href="{{ url_for('login') }}">Войти</a></p>
</div>
"""

LOGIN_TEMPLATE = """
<div class="card" style="max-width:460px;margin:24px auto">
<h1 style="margin-top:0">Вход</h1>
<form method="post">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<label>Имя игрока</label>
<input type="text" name="username" value="{{ username or '' }}" required autocomplete="username">
<label>Пароль</label>
<input type="password" name="password" required autocomplete="current-password">
<div class="actions"><button class="btn primary" type="submit">Войти</button></div>
</form>
<p class="muted">Нет аккаунта? <a href="{{ url_for('register') }}">Регистрация</a></p>
</div>
"""

ERROR_TEMPLATE = """
<div class="card">
<h1 style="margin-top:0">Ошибка {{ code }}</h1>
<p>{{ message }}</p>
<a class="btn primary" href="{{ url_for('index') }}">На главную</a>
</div>
"""

DOCTOR_TEMPLATE = """
<h1>Записаться к врачу</h1>
{% if is_doc %}
<h2>Мои приёмы (врач)</h2>
{% if doc_appointments %}
{% for a in doc_appointments %}
<div class="card">
<div class="row-between"><div><b>{{ a.patient_name }}</b> <span class="muted">— приём {{ a.date_time|fmt_dt }}</span></div><span class="badge {{ a.status|status_class }}">{{ a.status }}</span></div>
{% if a.complaint %}<p style="margin:7px 0 0"><span class="muted">Жалоба:</span> {{ a.complaint }}</p>{% endif %}
{% if a.result %}<p style="margin:5px 0 0"><span class="muted">Итог:</span> {{ a.result }}</p>{% endif %}
<div class="actions">
{% if a.status == 'записан' %}
<form method="post" action="{{ url_for('appointment_accept', aid=a.id) }}" style="flex:1;min-width:220px">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<label>Итог приёма (можно заполнить сразу)</label>
<textarea name="result" placeholder="Диагноз, лечение, рекомендации">{{ a.result }}</textarea>
<div class="actions"><button class="btn green" type="submit">Отметить «принят»</button></div>
</form>
{% elif a.status == 'принят' %}
<form method="post" action="{{ url_for('appointment_result', aid=a.id) }}" style="flex:1;min-width:220px">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<label>Итог приёма</label>
<textarea name="result" placeholder="Диагноз, лечение, рекомендации">{{ a.result }}</textarea>
<div class="actions"><button class="btn primary" type="submit">Сохранить итог</button></div>
</form>
{% endif %}
</div>
</div>
{% endfor %}
{% else %}<div class="card muted">Приёмов пока нет.</div>{% endif %}
{% endif %}
<h2>Врачи</h2>
{% if doctors %}
{% for d in doctors %}
<div class="card"><h3>{{ d.username }}</h3><p class="muted" style="margin:0">График работы: {{ d.schedule or 'не указан' }}</p><p class="muted" style="margin:4px 0 0">Зарплата: до налога {{ d.salary|money }}, налог 13%: {{ (d.salary * tax_rate)|int|money }}, на руки: {{ (d.salary - (d.salary * tax_rate)|int)|money }}</p></div>
{% endfor %}
<div class="card">
<h3>Новая запись</h3>
<form method="post" action="{{ url_for('doctor_book') }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<div class="form-row">
<div><label>Врач</label><select name="doctor_id" required><option value="">— выберите врача —</option>{% for d in doctors %}<option value="{{ d.id }}">{{ d.username }} ({{ d.schedule or 'график не указан' }})</option>{% endfor %}</select></div>
<div><label>Дата и время</label><input type="datetime-local" name="date_time" required></div>
</div>
<label>Жалоба</label><textarea name="complaint" placeholder="Что беспокоит?" required></textarea>
<div class="actions"><button class="btn primary" type="submit">Записаться</button></div>
</form>
</div>
{% else %}<div class="card muted">Врачей пока нет — президент ещё не назначил никому профессию «Врач».</div>{% endif %}
<h2>Мои записи</h2>
{% if my_appointments %}
{% for a in my_appointments %}
<div class="card">
<div class="row-between"><div><b>{{ a.doctor_name or 'Врач удалён' }}</b> <span class="muted">— {{ a.date_time|fmt_dt }}</span></div><span class="badge {{ a.status|status_class }}">{{ a.status }}</span></div>
{% if a.complaint %}<p style="margin:7px 0 0"><span class="muted">Жалоба:</span> {{ a.complaint }}</p>{% endif %}
{% if a.result %}<p style="margin:5px 0 0"><span class="muted">Итог:</span> {{ a.result }}</p>{% endif %}
{% if a.status == 'записан' %}
<div class="actions"><form class="inline-form" method="post" action="{{ url_for('appointment_cancel', aid=a.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn red small" type="submit">Отменить запись</button></form></div>
{% endif %}
</div>
{% endfor %}
{% else %}<div class="card muted">Вы ещё не записывались к врачу.</div>{% endif %}
"""

POLICE_TEMPLATE = """
<h1>Вызвать полицию</h1>
<div class="card">
<h3>Новый вызов</h3>
<form method="post" action="{{ url_for('police_call_create') }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<label>Адрес</label><input type="text" name="address" placeholder="Например: дом 12, координаты -120 64 340" required>
<label>Причина вызова</label><textarea name="reason" placeholder="Что случилось?" required></textarea>
<div class="actions"><button class="btn primary" type="submit">Вызвать полицию</button></div>
</form>
</div>
{% if can_serve %}
<h2>Вызовы на службе</h2>
{% if all_calls %}
{% for c in all_calls %}
<div class="card">
<div class="row-between"><div><b>{{ c.caller_name }}</b> <span class="muted">→ {{ c.address }}</span></div><span class="badge {{ c.status|status_class }}">{{ c.status }}</span></div>
<p style="margin:7px 0 0"><span class="muted">Причина:</span> {{ c.reason }}</p>
<p class="muted" style="margin:5px 0 0">Создан: {{ c.created_at|fmt_dt }}{% if c.officer_name %} · Ведёт: {{ c.officer_name }}{% endif %}</p>
{% if c.result %}<p style="margin:5px 0 0"><span class="muted">Итог:</span> {{ c.result }}</p>{% endif %}
{% if c.status != 'закрыт' %}
<div class="actions">
{% if not c.officer_id %}
<form class="inline-form" method="post" action="{{ url_for('police_call_action', cid=c.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="action" value="take"><button class="btn primary small" type="submit">Взять вызов</button></form>
{% endif %}
{% if c.officer_id == user.id %}
{% if c.status == 'вызов принят' %}
<form class="inline-form" method="post" action="{{ url_for('police_call_action', cid=c.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="action" value="onway"><button class="btn small" type="submit">Выехал</button></form>
{% endif %}
<form method="post" action="{{ url_for('police_call_action', cid=c.id) }}" style="flex:1;min-width:220px">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="action" value="close">
<label>Итог вызова</label><textarea name="result" placeholder="Что сделано, чем закончилось">{{ c.result }}</textarea>
<div class="actions"><button class="btn green small" type="submit">Закрыть вызов</button></div>
</form>
{% endif %}
</div>
{% endif %}
</div>
{% endfor %}
{% else %}<div class="card muted">Вызовов пока нет.</div>{% endif %}
{% endif %}
<h2>Мои вызовы</h2>
{% if my_calls %}
{% for c in my_calls %}
<div class="card">
<div class="row-between"><div><b>{{ c.address }}</b></div><span class="badge {{ c.status|status_class }}">{{ c.status }}</span></div>
<p style="margin:7px 0 0"><span class="muted">Причина:</span> {{ c.reason }}</p>
<p class="muted" style="margin:5px 0 0">{{ c.created_at|fmt_dt }}{% if c.officer_name %} · Ведёт: {{ c.officer_name }}{% endif %}</p>
{% if c.result %}<p style="margin:5px 0 0"><span class="muted">Итог:</span> {{ c.result }}</p>{% endif %}
</div>
{% endfor %}
{% else %}<div class="card muted">Вы ещё не вызывали полицию.</div>{% endif %}
"""

# --- TEMPLATES-2 ---
FINES_TEMPLATE = """
<h1>Штрафы</h1>
{% if can_issue %}
<div class="card">
<h3>Выписать штраф</h3>
<form method="post" action="{{ url_for('fine_create') }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<div class="form-row">
<div><label>Игрок</label><select name="user_id" required><option value="">— выберите игрока —</option>{% for u in users %}<option value="{{ u.id }}">{{ u.username }}</option>{% endfor %}</select></div>
<div><label>Закон</label><input type="text" name="law" list="laws-list" placeholder="Название закона" required><datalist id="laws-list">{% for l in laws %}<option value="{{ l.title }}"></option>{% endfor %}</datalist></div>
</div>
<label>Описание нарушения</label><textarea name="description" placeholder="Что нарушено и при каких обстоятельствах"></textarea>
<div class="actions"><button class="btn red" type="submit">Выписать штраф</button></div>
</form>
</div>
{% endif %}
<h2>Мои штрафы</h2>
{% if my_fines %}
{% for f in my_fines %}
<div class="card">
<div class="row-between"><div><b>{{ f.law }}</b></div><span class="badge {{ f.status|status_class }}">{{ f.status }}</span></div>
{% if f.description %}<p style="margin:7px 0 0">{{ f.description }}</p>{% endif %}
<p class="muted" style="margin:5px 0 0">Выписал: {{ f.issuer_name or '—' }} · {{ f.created_at|fmt_dt }}{% if f.paid_at %} · Погашен: {{ f.paid_at|fmt_dt }}{% endif %}</p>
{% if f.status == 'не погашен' %}
<div class="actions"><form class="inline-form" method="post" action="{{ url_for('fine_pay', fid=f.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn green small" type="submit">Погасить</button></form></div>
{% endif %}
</div>
{% endfor %}
{% else %}<div class="card muted">У вас нет штрафов.</div>{% endif %}
{% if can_issue and issued_fines %}
<h2>Выписанные мной</h2>
{% for f in issued_fines %}
<div class="card">
<div class="row-between"><div><b>{{ f.user_name }}</b> — {{ f.law }}</div><span class="badge {{ f.status|status_class }}">{{ f.status }}</span></div>
{% if f.description %}<p style="margin:7px 0 0">{{ f.description }}</p>{% endif %}
<p class="muted" style="margin:5px 0 0">{{ f.created_at|fmt_dt }}</p>
</div>
{% endfor %}
{% endif %}
{% if is_president %}
<h2>Все штрафы</h2>
{% if all_fines %}
<div class="card table-wrap"><table>
<thead><tr><th>Игрок</th><th>Закон</th><th>Описание</th><th>Выписал</th><th>Статус</th><th>Создан</th></tr></thead>
<tbody>{% for f in all_fines %}<tr><td>{{ f.user_name }}</td><td>{{ f.law }}</td><td>{{ f.description }}</td><td>{{ f.issuer_name }}</td><td><span class="badge {{ f.status|status_class }}">{{ f.status }}</span></td><td class="muted">{{ f.created_at|fmt_dt }}</td></tr>{% endfor %}</tbody>
</table></div>
{% else %}<div class="card muted">Штрафов нет.</div>{% endif %}
{% endif %}
"""

TAXES_TEMPLATE = """
<h1>Налоги</h1>
{% if is_president %}
<div class="card">
<h3>Создать налог</h3>
<form method="post" action="{{ url_for('tax_create') }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<div class="form-row">
<div><label>Игрок</label><select name="user_id" required><option value="">— выберите игрока —</option>{% for u in users %}<option value="{{ u.id }}">{{ u.username }}</option>{% endfor %}</select></div>
<div><label>На что налог</label><input type="text" name="title" list="tax-titles" placeholder="Дом / Машина / Участок" required><datalist id="tax-titles"><option value="Дом"></option><option value="Машина"></option><option value="Участок"></option></datalist></div>
<div><label>Сумма</label><input type="number" name="amount" min="1" step="1" placeholder="1000" required></div>
</div>
<div class="actions"><button class="btn primary" type="submit">Создать налог</button></div>
</form>
</div>
{% endif %}
<h2>Мои налоги</h2>
{% if my_taxes %}
{% for t in my_taxes %}
<div class="card">
<div class="row-between"><div><b>{{ t.title }}</b> <span class="muted">— {{ t.amount|money }}</span></div><span class="badge {{ t.status|status_class }}">{{ t.status }}</span></div>
<p class="muted" style="margin:5px 0 0">Создан: {{ t.created_at|fmt_dt }}{% if t.paid_at %} · Оплачен: {{ t.paid_at|fmt_dt }}{% endif %}</p>
{% if t.status == 'не оплачен' %}
<div class="actions"><form class="inline-form" method="post" action="{{ url_for('tax_pay', tid=t.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn green small" type="submit">Оплатить</button></form></div>
{% endif %}
</div>
{% endfor %}
{% else %}<div class="card muted">У вас нет налогов.</div>{% endif %}
{% if is_president %}
<h2>Все налоги</h2>
{% if all_taxes %}
<div class="card table-wrap"><table>
<thead><tr><th>Игрок</th><th>На что</th><th>Сумма</th><th>Статус</th><th>Создан</th><th></th></tr></thead>
<tbody>{% for t in all_taxes %}<tr><td>{{ t.user_name }}</td><td>{{ t.title }}</td><td>{{ t.amount|money }}</td><td><span class="badge {{ t.status|status_class }}">{{ t.status }}</span></td><td class="muted">{{ t.created_at|fmt_dt }}</td><td>{% if t.status == 'не оплачен' %}<form class="inline-form" method="post" action="{{ url_for('tax_pay', tid=t.id) }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn green small" type="submit">Оплатить</button></form>{% endif %}</td></tr>{% endfor %}</tbody>
</table></div>
{% else %}<div class="card muted">Налогов нет.</div>{% endif %}
{% endif %}
"""

PAYMENTS_TEMPLATE = """
<h1>Выплаты</h1>
{% if is_president %}
<div class="card">
<h3>Создать выплату</h3>
<p class="muted">Налог 13% удерживается автоматически. Указывайте сумму до налога.</p>
<form method="post" action="{{ url_for('payment_create') }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<div class="form-row">
<div><label>Игрок</label><select name="user_id" required><option value="">— выберите игрока —</option>{% for u in users %}<option value="{{ u.id }}">{{ u.username }}</option>{% endfor %}</select></div>
<div><label>Тип выплаты</label><select name="kind" required>{% for k in kinds %}<option value="{{ k }}">{{ k }}</option>{% endfor %}</select></div>
<div><label>Сумма до налога</label><input type="number" name="amount" min="1" step="1" placeholder="80000" required></div>
</div>
<label>Комментарий</label><input type="text" name="comment" placeholder="Например: зарплата за неделю">
<div class="actions"><button class="btn primary" type="submit">Создать выплату</button></div>
</form>
</div>
{% endif %}
<h2>Мои выплаты</h2>
{% if my_payments %}
{% for p in my_payments %}
<div class="card">
<div class="row-between"><div><b>{{ p.kind|capitalize }}</b> <span class="muted">{{ p.created_at|fmt_dt }}</span></div><span class="badge green">выплачено</span></div>
<p style="margin:7px 0 0">Сумма: <b>{{ p.amount|money }}</b>, налог 13%: <b>{{ p.tax|money }}</b>, на руки: <b style="color:#3fb950">{{ p.net|money }}</b></p>
{% if p.comment %}<p class="muted" style="margin:5px 0 0">{{ p.comment }}</p>{% endif %}
</div>
{% endfor %}
{% else %}<div class="card muted">Выплат пока нет.</div>{% endif %}
{% if is_president %}
<h2>Все выплаты</h2>
{% if all_payments %}
<div class="card table-wrap"><table>
<thead><tr><th>Игрок</th><th>Тип</th><th>Сумма</th><th>Налог 13%</th><th>На руки</th><th>Комментарий</th><th>Дата</th></tr></thead>
<tbody>{% for p in all_payments %}<tr><td>{{ p.user_name }}</td><td>{{ p.kind }}</td><td>{{ p.amount|money }}</td><td>{{ p.tax|money }}</td><td style="color:#3fb950">{{ p.net|money }}</td><td>{{ p.comment }}</td><td class="muted">{{ p.created_at|fmt_dt }}</td></tr>{% endfor %}</tbody>
</table></div>
{% else %}<div class="card muted">Выплат нет.</div>{% endif %}
{% endif %}
"""

LAWS_TEMPLATE = """
<h1>Законы</h1>
{% if user and user.role == 'president' %}
<div class="card">
<h3>Принять закон</h3>
<form method="post" action="{{ url_for('law_create') }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<label>Заголовок</label><input type="text" name="title" placeholder="Например: Закон о запрете гриферства" required>
<label>Текст закона</label><textarea name="body" rows="5" placeholder="Полный текст закона" required></textarea>
<div class="actions"><button class="btn primary" type="submit">Принять закон</button></div>
</form>
</div>
{% endif %}
{% if laws %}
{% for law in laws %}
<div class="card"><h3>{{ law.title }}</h3><div class="muted">{{ law.author_name }} · {{ law.created_at|fmt_dt }}</div><p style="white-space:pre-wrap;margin:9px 0 0">{{ law.body }}</p></div>
{% endfor %}
{% else %}<div class="card muted">Законов пока нет.</div>{% endif %}
"""

PRESIDENT_TEMPLATE = """
<h1>Кабинет президента</h1>
<h2>Граждане</h2>
<div class="card table-wrap"><table>
<thead><tr><th>Игрок</th><th>Роль</th><th>Профессия</th><th>Назначить</th><th>Дело</th></tr></thead>
<tbody>
{% for u in users_list %}
<tr>
<td><b>{{ u.username }}</b><div class="muted">{{ u.created_at|fmt_dt }}</div></td>
<td><span class="badge {{ 'blue' if u.role == 'president' else ('orange' if u.role == 'official' else '') }}">{{ u.role|role_ru }}</span></td>
<td>{% if u.profession_name %}{{ u.profession_name }}{% else %}<span class="muted">—</span>{% endif %}</td>
<td><form method="post" action="{{ url_for('president_user_update', uid=u.id) }}" style="display:flex;flex-wrap:wrap;gap:6px;align-items:center">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<select name="role" style="width:auto;min-width:130px"><option value="player" {% if u.role == 'player' %}selected{% endif %}>Игрок</option><option value="official" {% if u.role == 'official' %}selected{% endif %}>Госслужащий</option><option value="president" {% if u.role == 'president' %}selected{% endif %}>Президент</option></select>
<select name="profession_id" style="width:auto;min-width:150px"><option value="">— без профессии —</option>{% for p in professions %}<option value="{{ p.id }}" {% if u.profession_id == p.id %}selected{% endif %}>{{ p.name }}</option>{% endfor %}</select>
<button class="btn small primary" type="submit">Сохранить</button>
</form></td>
<td><a class="btn small" href="{{ url_for('president_user_profile', uid=u.id) }}">Открыть</a></td>
</tr>
{% endfor %}
</tbody>
</table></div>
<h2>Профессии</h2>
<div class="card">
<h3>Новая профессия</h3>
<form method="post" action="{{ url_for('profession_create') }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<div class="form-row">
<div><label>Название</label><input type="text" name="name" placeholder="Врач" required></div>
<div><label>График работы</label><input type="text" name="schedule" placeholder="Пн–Пт, 09:00–18:00"></div>
<div><label>Зарплата до налога</label><input type="number" name="salary" min="0" step="1" placeholder="80000"></div>
</div>
<label>Описание</label><textarea name="description" placeholder="Чем занимается профессия"></textarea>
<p class="muted">Налог 13% удерживается при выплате: на руки сотрудник получает сумму за вычетом 13%.</p>
<div class="actions"><button class="btn primary" type="submit">Создать профессию</button></div>
</form>
</div>
{% if professions %}
{% for p in professions %}
<div class="card">
<form method="post" action="{{ url_for('profession_update', pid=p.id) }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<div class="form-row">
<div><label>Название</label><input type="text" name="name" value="{{ p.name }}" required></div>
<div><label>График работы</label><input type="text" name="schedule" value="{{ p.schedule }}"></div>
<div><label>Зарплата до налога</label><input type="number" name="salary" min="0" step="1" value="{{ p.salary }}"></div>
</div>
<label>Описание</label><textarea name="description">{{ p.description }}</textarea>
<p class="muted">Сумма: {{ p.salary|money }}, налог 13%: {{ (p.salary * tax_rate)|int|money }}, на руки: {{ (p.salary - (p.salary * tax_rate)|int)|money }}</p>
<div class="actions"><button class="btn primary small" type="submit">Сохранить</button></div>
</form>
<form method="post" action="{{ url_for('profession_delete', pid=p.id) }}" onsubmit="return confirm('Удалить профессию?');" style="margin-top:8px">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<button class="btn red small" type="submit">Удалить профессию</button>
</form>
</div>
{% endfor %}
{% else %}<div class="card muted">Профессий пока нет. Создайте «Врач» и «Полицейский», чтобы назначать госслужащих.</div>{% endif %}
<h2>Быстрые действия</h2>
<div class="grid">
<div class="card"><h3>Законы</h3><p class="muted">Принятие и список законов.</p><a class="btn small" href="{{ url_for('laws') }}">Перейти</a></div>
<div class="card"><h3>Налоги</h3><p class="muted">Создание налогов для игроков.</p><a class="btn small" href="{{ url_for('taxes') }}">Перейти</a></div>
<div class="card"><h3>Выплаты</h3><p class="muted">Зарплаты, премии, компенсации, возвраты.</p><a class="btn small" href="{{ url_for('payments') }}">Перейти</a></div>
<div class="card"><h3>Штрафы</h3><p class="muted">Выписка штрафов и все штрафы.</p><a class="btn small" href="{{ url_for('fines') }}">Перейти</a></div>
</div>
"""

# --- LOGIC ---
def user_has_profession(uid, name):
    row = get_db().execute(
        "SELECT p.name FROM users u JOIN professions p ON p.id = u.profession_id WHERE u.id = ?",
        (uid,),
    ).fetchone()
    return bool(row) and (row["name"] or "").strip().lower() == name.strip().lower()


def users_with_profession(name):
    rows = get_db().execute(
        "SELECT u.id, u.username, p.name AS profession_name, p.schedule, p.salary "
        "FROM users u JOIN professions p ON p.id = u.profession_id ORDER BY u.username"
    ).fetchall()
    key = name.strip().lower()
    return [r for r in rows if (r["profession_name"] or "").strip().lower() == key]


def is_police(uid):
    return user_has_profession(uid, "Полицейский")


@app.before_request
def load_user():
    g.user = None
    uid = session.get("user_id")
    if uid is not None:
        row = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if row:
            g.user = dict(row)
        else:
            session.pop("user_id", None)


@app.before_request
def csrf_protect():
    if request.method == "POST":
        token = request.form.get("csrf_token") or ""
        expected = session.get("_csrf") or ""
        if not token or not expected or not hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
            abort(400)


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if g.user is None:
            flash("Сначала войдите в систему", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def president_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if g.user is None:
            flash("Сначала войдите в систему", "error")
            return redirect(url_for("login"))
        if g.user["role"] != "president":
            abort(403)
        return f(*args, **kwargs)
    return wrapper


def build_feed(uid):
    db = get_db()
    items = []
    for f in db.execute(
        "SELECT f.*, issuer.username AS issuer_name FROM fines f "
        "LEFT JOIN users issuer ON issuer.id = f.issuer_id WHERE f.user_id = ? ORDER BY f.id DESC",
        (uid,),
    ).fetchall():
        lines = [f"Закон: {f['law']}"]
        if f["description"]:
            lines.append(f"Описание: {f['description']}")
        lines.append(f"Выписал: {f['issuer_name'] or '—'}")
        if f["paid_at"]:
            lines.append(f"Погашен: {fmt_dt(f['paid_at'])}")
        items.append({"cls": "fine", "badge": "Штраф", "title": f["law"], "date": f["created_at"], "status": f["status"], "lines": lines})
    for a in db.execute(
        "SELECT a.*, d.username AS doctor_name FROM appointments a "
        "LEFT JOIN users d ON d.id = a.doctor_id WHERE a.patient_id = ? ORDER BY a.id DESC",
        (uid,),
    ).fetchall():
        lines = [f"Врач: {a['doctor_name'] or '—'}", f"Дата приёма: {fmt_dt(a['date_time'])}"]
        if a["complaint"]:
            lines.append(f"Жалоба: {a['complaint']}")
        if a["result"]:
            lines.append(f"Итог: {a['result']}")
        items.append({"cls": "appointment", "badge": "Запись к врачу", "title": a["doctor_name"] or "Приём", "date": a["created_at"], "status": a["status"], "lines": lines})
    for a in db.execute(
        "SELECT a.*, p.username AS patient_name FROM appointments a "
        "LEFT JOIN users p ON p.id = a.patient_id WHERE a.doctor_id = ? AND a.patient_id != ? ORDER BY a.id DESC",
        (uid, uid),
    ).fetchall():
        lines = [f"Пациент: {a['patient_name'] or '—'}", f"Дата приёма: {fmt_dt(a['date_time'])}"]
        if a["complaint"]:
            lines.append(f"Жалоба: {a['complaint']}")
        if a["result"]:
            lines.append(f"Итог: {a['result']}")
        items.append({"cls": "appointment", "badge": "Приём (врач)", "title": a["patient_name"] or "Пациент", "date": a["created_at"], "status": a["status"], "lines": lines})
    for c in db.execute(
        "SELECT c.*, o.username AS officer_name FROM police_calls c "
        "LEFT JOIN users o ON o.id = c.officer_id WHERE c.caller_id = ? ORDER BY c.id DESC",
        (uid,),
    ).fetchall():
        lines = [f"Адрес: {c['address']}", f"Причина: {c['reason']}"]
        if c["officer_name"]:
            lines.append(f"Ведёт: {c['officer_name']}")
        if c["result"]:
            lines.append(f"Итог: {c['result']}")
        items.append({"cls": "call", "badge": "Вызов полиции", "title": c["address"], "date": c["created_at"], "status": c["status"], "lines": lines})
    for c in db.execute(
        "SELECT c.*, caller.username AS caller_name FROM police_calls c "
        "LEFT JOIN users caller ON caller.id = c.caller_id WHERE c.officer_id = ? AND c.caller_id != ? ORDER BY c.id DESC",
        (uid, uid),
    ).fetchall():
        lines = [f"Вызывающий: {c['caller_name'] or '—'}", f"Адрес: {c['address']}", f"Причина: {c['reason']}"]
        if c["result"]:
            lines.append(f"Итог: {c['result']}")
        items.append({"cls": "call", "badge": "Выезд по вызову", "title": c["address"], "date": c["created_at"], "status": c["status"], "lines": lines})
    for t in db.execute("SELECT * FROM taxes WHERE user_id = ? ORDER BY id DESC", (uid,)).fetchall():
        lines = [f"Сумма: {fmt_money(t['amount'])}"]
        if t["paid_at"]:
            lines.append(f"Оплачен: {fmt_dt(t['paid_at'])}")
        items.append({"cls": "tax", "badge": "Налог", "title": t["title"], "date": t["created_at"], "status": t["status"], "lines": lines})
    for p in db.execute("SELECT * FROM payments WHERE user_id = ? ORDER BY id DESC", (uid,)).fetchall():
        lines = [f"Сумма: {fmt_money(p['amount'])}, налог 13%: {fmt_money(p['tax'])}, на руки: {fmt_money(p['net'])}"]
        if p["comment"]:
            lines.append(f"Комментарий: {p['comment']}")
        items.append({"cls": "payment", "badge": "Выплата", "title": str(p["kind"]).capitalize(), "date": p["created_at"], "status": "выплачено", "lines": lines})
    items.sort(key=lambda x: x["date"] or "", reverse=True)
    return items


def render_profile(target_id, viewed_by_president=False):
    db = get_db()
    target = db.execute(
        "SELECT u.*, p.name AS profession_name, p.schedule AS profession_schedule, p.salary AS profession_salary "
        "FROM users u LEFT JOIN professions p ON p.id = u.profession_id WHERE u.id = ?",
        (target_id,),
    ).fetchone()
    if not target:
        abort(404)
    salary = target["profession_salary"] or 0
    salary_tax = int(salary * TAX_RATE)
    return render_page(
        PROFILE_TEMPLATE,
        target=target,
        salary=salary,
        salary_tax=salary_tax,
        salary_net=salary - salary_tax,
        feed=build_feed(target_id),
        viewed_by_president=viewed_by_president,
    )


@app.route("/")
def index():
    db = get_db()
    stats = {
        "users": db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"],
        "laws": db.execute("SELECT COUNT(*) AS c FROM laws").fetchone()["c"],
        "fines_unpaid": db.execute("SELECT COUNT(*) AS c FROM fines WHERE status = 'не погашен'").fetchone()["c"],
        "taxes_unpaid": db.execute("SELECT COUNT(*) AS c FROM taxes WHERE status = 'не оплачен'").fetchone()["c"],
        "payments": db.execute("SELECT COUNT(*) AS c FROM payments").fetchone()["c"],
        "calls_open": db.execute("SELECT COUNT(*) AS c FROM police_calls WHERE status != 'закрыт'").fetchone()["c"],
        "appointments": db.execute("SELECT COUNT(*) AS c FROM appointments").fetchone()["c"],
    }
    laws = db.execute("SELECT * FROM laws ORDER BY id DESC LIMIT 5").fetchall()
    president = db.execute("SELECT username FROM users WHERE role = 'president' ORDER BY id LIMIT 1").fetchone()
    return render_page(INDEX_TEMPLATE, stats=stats, laws=laws, president=president)


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("index"))
    db = get_db()
    first_user = db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"] == 0
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if len(username) < 3 or len(username) > 32:
            flash("Имя игрока — от 3 до 32 символов", "error")
            return render_page(REGISTER_TEMPLATE, first_user=first_user, username=username)
        if len(password) < 4:
            flash("Пароль — не короче 4 символов", "error")
            return render_page(REGISTER_TEMPLATE, first_user=first_user, username=username)
        if db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
            flash("Такое имя уже занято", "error")
            return render_page(REGISTER_TEMPLATE, first_user=first_user, username=username)
        role = "president" if first_user else "player"
        db.execute(
            "INSERT INTO users (username, password_hash, role, profession_id, created_at) VALUES (?,?,?,?,?)",
            (username, generate_password_hash(password), role, None, now_str()),
        )
        db.commit()
        row = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        session.clear()
        session["user_id"] = row["id"]
        flash("Вы первый зарегистрированный игрок и стали Президентом!" if role == "president" else "Регистрация завершена", "success")
        return redirect(url_for("index"))
    return render_page(REGISTER_TEMPLATE, first_user=first_user, username="")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        row = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            flash("Неверное имя или пароль", "error")
            return render_page(LOGIN_TEMPLATE, username=username)
        session.clear()
        session["user_id"] = row["id"]
        flash("Вы вошли в систему", "success")
        return redirect(url_for("index"))
    return render_page(LOGIN_TEMPLATE, username="")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Вы вышли из системы", "success")
    return redirect(url_for("index"))


@app.route("/profile")
@login_required
def profile():
    return render_profile(g.user["id"])


# --- LOGIC-2 ---
@app.route("/doctor")
@login_required
def doctor():
    db = get_db()
    uid = g.user["id"]
    doctors = users_with_profession("Врач")
    my_appointments = db.execute(
        "SELECT a.*, d.username AS doctor_name FROM appointments a "
        "LEFT JOIN users d ON d.id = a.doctor_id WHERE a.patient_id = ? ORDER BY a.created_at DESC, a.id DESC",
        (uid,),
    ).fetchall()
    is_doc = user_has_profession(uid, "Врач")
    doc_appointments = []
    if is_doc:
        doc_appointments = db.execute(
            "SELECT a.*, p.username AS patient_name FROM appointments a "
            "LEFT JOIN users p ON p.id = a.patient_id WHERE a.doctor_id = ? ORDER BY a.date_time ASC, a.id DESC",
            (uid,),
        ).fetchall()
    return render_page(DOCTOR_TEMPLATE, doctors=doctors, my_appointments=my_appointments, is_doc=is_doc, doc_appointments=doc_appointments)


@app.route("/doctor/book", methods=["POST"])
@login_required
def doctor_book():
    db = get_db()
    uid = g.user["id"]
    doctor_id = parse_int(request.form.get("doctor_id"))
    date_time = parse_dt_local(request.form.get("date_time"))
    complaint = (request.form.get("complaint") or "").strip()
    if not doctor_id or not db.execute("SELECT id FROM users WHERE id = ?", (doctor_id,)).fetchone() or not user_has_profession(doctor_id, "Врач"):
        flash("Выберите врача", "error")
        return redirect(url_for("doctor"))
    if doctor_id == uid:
        flash("Нельзя записаться к самому себе", "error")
        return redirect(url_for("doctor"))
    if not date_time:
        flash("Укажите дату и время", "error")
        return redirect(url_for("doctor"))
    db.execute(
        "INSERT INTO appointments (patient_id, doctor_id, date_time, status, complaint, result, created_at) VALUES (?,?,?,?,?,?,?)",
        (uid, doctor_id, date_time, "записан", complaint, "", now_str()),
    )
    db.commit()
    flash("Вы записаны к врачу", "success")
    return redirect(url_for("doctor"))


@app.route("/doctor/appointment/<int:aid>/accept", methods=["POST"])
@login_required
def appointment_accept(aid):
    db = get_db()
    a = db.execute("SELECT * FROM appointments WHERE id = ?", (aid,)).fetchone()
    if not a or a["doctor_id"] != g.user["id"]:
        abort(403)
    if a["status"] != "записан":
        flash("Эту запись уже нельзя принять", "error")
        return redirect(url_for("doctor"))
    result = (request.form.get("result") or "").strip()
    db.execute("UPDATE appointments SET status = 'принят', result = ? WHERE id = ?", (result or a["result"], aid))
    db.commit()
    flash("Запись отмечена как «принят»", "success")
    return redirect(url_for("doctor"))


@app.route("/doctor/appointment/<int:aid>/result", methods=["POST"])
@login_required
def appointment_result(aid):
    db = get_db()
    a = db.execute("SELECT * FROM appointments WHERE id = ?", (aid,)).fetchone()
    if not a or a["doctor_id"] != g.user["id"]:
        abort(403)
    result = (request.form.get("result") or "").strip()
    db.execute("UPDATE appointments SET result = ? WHERE id = ?", (result, aid))
    db.commit()
    flash("Итог сохранён", "success")
    return redirect(url_for("doctor"))


@app.route("/doctor/appointment/<int:aid>/cancel", methods=["POST"])
@login_required
def appointment_cancel(aid):
    db = get_db()
    a = db.execute("SELECT * FROM appointments WHERE id = ?", (aid,)).fetchone()
    if not a or (a["patient_id"] != g.user["id"] and a["doctor_id"] != g.user["id"]):
        abort(403)
    if a["status"] != "записан":
        flash("Отменить можно только запись со статусом «записан»", "error")
        return redirect(url_for("doctor"))
    db.execute("UPDATE appointments SET status = 'отменён' WHERE id = ?", (aid,))
    db.commit()
    flash("Запись отменена", "success")
    return redirect(url_for("doctor"))


@app.route("/police")
@login_required
def police():
    db = get_db()
    uid = g.user["id"]
    my_calls = db.execute(
        "SELECT c.*, o.username AS officer_name FROM police_calls c "
        "LEFT JOIN users o ON o.id = c.officer_id WHERE c.caller_id = ? ORDER BY c.created_at DESC, c.id DESC",
        (uid,),
    ).fetchall()
    can_serve = is_police(uid) or g.user["role"] == "president"
    all_calls = []
    if can_serve:
        all_calls = db.execute(
            "SELECT c.*, caller.username AS caller_name, o.username AS officer_name FROM police_calls c "
            "LEFT JOIN users caller ON caller.id = c.caller_id LEFT JOIN users o ON o.id = c.officer_id "
            "ORDER BY CASE c.status WHEN 'вызов принят' THEN 0 WHEN 'выехал' THEN 1 ELSE 2 END, c.id DESC"
        ).fetchall()
    return render_page(POLICE_TEMPLATE, my_calls=my_calls, can_serve=can_serve, all_calls=all_calls)


@app.route("/police/call", methods=["POST"])
@login_required
def police_call_create():
    address = (request.form.get("address") or "").strip()
    reason = (request.form.get("reason") or "").strip()
    if not address or not reason:
        flash("Укажите адрес и причину вызова", "error")
        return redirect(url_for("police"))
    db = get_db()
    db.execute(
        "INSERT INTO police_calls (caller_id, address, reason, status, officer_id, result, created_at) VALUES (?,?,?,?,?,?,?)",
        (g.user["id"], address, reason, "вызов принят", None, "", now_str()),
    )
    db.commit()
    flash("Вызов принят диспетчером", "success")
    return redirect(url_for("police"))


@app.route("/police/call/<int:cid>/action", methods=["POST"])
@login_required
def police_call_action(cid):
    db = get_db()
    call = db.execute("SELECT * FROM police_calls WHERE id = ?", (cid,)).fetchone()
    if not call:
        abort(404)
    uid = g.user["id"]
    if not (is_police(uid) or g.user["role"] == "president"):
        abort(403)
    action = request.form.get("action", "")
    if action == "take":
        if call["status"] == "закрыт":
            flash("Вызов уже закрыт", "error")
        elif call["officer_id"] and call["officer_id"] != uid:
            flash("Вызов уже ведёт другой сотрудник", "error")
        else:
            db.execute("UPDATE police_calls SET officer_id = ? WHERE id = ?", (uid, cid))
            db.commit()
            flash("Вызов взят в работу", "success")
    elif action in ("onway", "close"):
        if call["officer_id"] != uid:
            flash("Сначала возьмите вызов", "error")
        elif call["status"] == "закрыт":
            flash("Вызов уже закрыт", "error")
        elif action == "onway":
            db.execute("UPDATE police_calls SET status = 'выехал' WHERE id = ?", (cid,))
            db.commit()
            flash("Отмечен выезд", "success")
        else:
            result = (request.form.get("result") or "").strip()
            if not result:
                flash("Напишите итог перед закрытием вызова", "error")
            else:
                db.execute("UPDATE police_calls SET status = 'закрыт', result = ? WHERE id = ?", (result, cid))
                db.commit()
                flash("Вызов закрыт", "success")
    return redirect(url_for("police"))


# --- LOGIC-3 ---
@app.route("/fines")
@login_required
def fines():
    db = get_db()
    uid = g.user["id"]
    my_fines = db.execute(
        "SELECT f.*, issuer.username AS issuer_name FROM fines f "
        "LEFT JOIN users issuer ON issuer.id = f.issuer_id WHERE f.user_id = ? ORDER BY f.created_at DESC, f.id DESC",
        (uid,),
    ).fetchall()
    can_issue = g.user["role"] == "president" or is_police(uid)
    issued_fines = []
    users = []
    laws = []
    all_fines = []
    if can_issue:
        users = db.execute("SELECT id, username FROM users ORDER BY username").fetchall()
        laws = db.execute("SELECT title FROM laws ORDER BY id DESC").fetchall()
        issued_fines = db.execute(
            "SELECT f.*, u.username AS user_name FROM fines f LEFT JOIN users u ON u.id = f.user_id "
            "WHERE f.issuer_id = ? ORDER BY f.created_at DESC, f.id DESC",
            (uid,),
        ).fetchall()
    if g.user["role"] == "president":
        all_fines = db.execute(
            "SELECT f.*, u.username AS user_name, issuer.username AS issuer_name FROM fines f "
            "LEFT JOIN users u ON u.id = f.user_id LEFT JOIN users issuer ON issuer.id = f.issuer_id "
            "ORDER BY f.created_at DESC, f.id DESC"
        ).fetchall()
    return render_page(
        FINES_TEMPLATE,
        my_fines=my_fines,
        can_issue=can_issue,
        issued_fines=issued_fines,
        users=users,
        laws=laws,
        all_fines=all_fines,
        is_president=g.user["role"] == "president",
    )


@app.route("/fines/create", methods=["POST"])
@login_required
def fine_create():
    if not (g.user["role"] == "president" or is_police(g.user["id"])):
        abort(403)
    db = get_db()
    user_id = parse_int(request.form.get("user_id"))
    law = (request.form.get("law") or "").strip()
    description = (request.form.get("description") or "").strip()
    if not user_id or not db.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone() or not law:
        flash("Выберите игрока и укажите закон", "error")
        return redirect(url_for("fines"))
    db.execute(
        "INSERT INTO fines (user_id, issuer_id, law, description, status, created_at) VALUES (?,?,?,?,?,?)",
        (user_id, g.user["id"], law, description, "не погашен", now_str()),
    )
    db.commit()
    flash("Штраф выписан", "success")
    return redirect(url_for("fines"))


@app.route("/fines/<int:fid>/pay", methods=["POST"])
@login_required
def fine_pay(fid):
    db = get_db()
    fine = db.execute("SELECT * FROM fines WHERE id = ?", (fid,)).fetchone()
    if not fine:
        abort(404)
    if fine["user_id"] != g.user["id"]:
        abort(403)
    if fine["status"] == "погашен":
        flash("Штраф уже погашен", "error")
    else:
        db.execute("UPDATE fines SET status = 'погашен', paid_at = ? WHERE id = ?", (now_str(), fid))
        db.commit()
        flash("Штраф погашен", "success")
    return redirect(url_for("fines"))


@app.route("/taxes")
@login_required
def taxes():
    db = get_db()
    uid = g.user["id"]
    is_president = g.user["role"] == "president"
    my_taxes = db.execute(
        "SELECT * FROM taxes WHERE user_id = ? ORDER BY created_at DESC, id DESC", (uid,)
    ).fetchall()
    users = db.execute("SELECT id, username FROM users ORDER BY username").fetchall() if is_president else []
    all_taxes = []
    if is_president:
        all_taxes = db.execute(
            "SELECT t.*, u.username AS user_name FROM taxes t LEFT JOIN users u ON u.id = t.user_id "
            "ORDER BY t.created_at DESC, t.id DESC"
        ).fetchall()
    return render_page(TAXES_TEMPLATE, is_president=is_president, my_taxes=my_taxes, users=users, all_taxes=all_taxes)


@app.route("/taxes/create", methods=["POST"])
@president_required
def tax_create():
    db = get_db()
    user_id = parse_int(request.form.get("user_id"))
    title = (request.form.get("title") or "").strip()
    amount = parse_int(request.form.get("amount"))
    if not user_id or not db.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone() or not title or amount is None or amount <= 0:
        flash("Выберите игрока, укажите назначение и положительную сумму", "error")
        return redirect(url_for("taxes"))
    db.execute(
        "INSERT INTO taxes (user_id, title, amount, status, created_at) VALUES (?,?,?,?,?)",
        (user_id, title, amount, "не оплачен", now_str()),
    )
    db.commit()
    flash("Налог создан", "success")
    return redirect(url_for("taxes"))


@app.route("/taxes/<int:tid>/pay", methods=["POST"])
@login_required
def tax_pay(tid):
    db = get_db()
    tax = db.execute("SELECT * FROM taxes WHERE id = ?", (tid,)).fetchone()
    if not tax:
        abort(404)
    if tax["user_id"] != g.user["id"] and g.user["role"] != "president":
        abort(403)
    if tax["status"] == "оплачен":
        flash("Налог уже оплачен", "error")
    else:
        db.execute("UPDATE taxes SET status = 'оплачен', paid_at = ? WHERE id = ?", (now_str(), tid))
        db.commit()
        flash("Налог оплачен", "success")
    return redirect(url_for("taxes"))


# --- LOGIC-4 ---
@app.route("/payments")
@login_required
def payments():
    db = get_db()
    uid = g.user["id"]
    is_president = g.user["role"] == "president"
    my_payments = db.execute(
        "SELECT * FROM payments WHERE user_id = ? ORDER BY created_at DESC, id DESC", (uid,)
    ).fetchall()
    users = db.execute("SELECT id, username FROM users ORDER BY username").fetchall() if is_president else []
    all_payments = []
    if is_president:
        all_payments = db.execute(
            "SELECT p.*, u.username AS user_name FROM payments p LEFT JOIN users u ON u.id = p.user_id "
            "ORDER BY p.created_at DESC, p.id DESC"
        ).fetchall()
    return render_page(
        PAYMENTS_TEMPLATE,
        is_president=is_president,
        my_payments=my_payments,
        users=users,
        kinds=PAYMENT_KINDS,
        all_payments=all_payments,
    )


@app.route("/payments/create", methods=["POST"])
@president_required
def payment_create():
    db = get_db()
    user_id = parse_int(request.form.get("user_id"))
    kind = (request.form.get("kind") or "").strip().lower()
    amount = parse_int(request.form.get("amount"))
    comment = (request.form.get("comment") or "").strip()
    if not user_id or not db.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone() or kind not in PAYMENT_KINDS or amount is None or amount <= 0:
        flash("Выберите игрока, тип выплаты и положительную сумму", "error")
        return redirect(url_for("payments"))
    tax = int(amount * TAX_RATE)
    net = amount - tax
    db.execute(
        "INSERT INTO payments (user_id, kind, amount, tax, net, comment, created_at) VALUES (?,?,?,?,?,?,?)",
        (user_id, kind, amount, tax, net, comment, now_str()),
    )
    db.commit()
    flash(f"Выплата создана: сумма {fmt_money(amount)}, налог 13%: {fmt_money(tax)}, на руки: {fmt_money(net)}", "success")
    return redirect(url_for("payments"))


@app.route("/laws")
def laws():
    laws_list = get_db().execute("SELECT * FROM laws ORDER BY created_at DESC, id DESC").fetchall()
    return render_page(LAWS_TEMPLATE, laws=laws_list)


@app.route("/laws/create", methods=["POST"])
@president_required
def law_create():
    title = (request.form.get("title") or "").strip()
    body = (request.form.get("body") or "").strip()
    if not title or not body:
        flash("Укажите заголовок и текст закона", "error")
        return redirect(url_for("laws"))
    db = get_db()
    db.execute(
        "INSERT INTO laws (title, body, author_name, created_at) VALUES (?,?,?,?)",
        (title, body, g.user["username"], now_str()),
    )
    db.commit()
    flash("Закон принят", "success")
    return redirect(url_for("laws"))


# --- LOGIC-5 ---
@app.route("/president")
@president_required
def president():
    db = get_db()
    users_list = db.execute(
        "SELECT u.*, p.name AS profession_name FROM users u "
        "LEFT JOIN professions p ON p.id = u.profession_id ORDER BY u.id"
    ).fetchall()
    professions = db.execute("SELECT * FROM professions ORDER BY id").fetchall()
    return render_page(PRESIDENT_TEMPLATE, users_list=users_list, professions=professions)


@app.route("/president/user/<int:uid>")
@president_required
def president_user_profile(uid):
    return render_profile(uid, viewed_by_president=True)


@app.route("/president/users/<int:uid>/update", methods=["POST"])
@president_required
def president_user_update(uid):
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not target:
        abort(404)
    role = request.form.get("role", "player")
    if role not in ("player", "official", "president"):
        role = "player"
    prof_raw = (request.form.get("profession_id") or "").strip()
    profession_id = parse_int(prof_raw) if prof_raw else None
    if profession_id is not None and not db.execute("SELECT id FROM professions WHERE id = ?", (profession_id,)).fetchone():
        profession_id = None
    if uid == g.user["id"] and role != "president":
        flash("Нельзя снять роль Президента с самого себя", "error")
        return redirect(url_for("president"))
    if profession_id is not None and role == "player":
        role = "official"
    if profession_id is None and role == "official":
        role = "player"
    db.execute("UPDATE users SET role = ?, profession_id = ? WHERE id = ?", (role, profession_id, uid))
    db.commit()
    flash("Данные игрока обновлены", "success")
    return redirect(url_for("president"))


@app.route("/president/professions/create", methods=["POST"])
@president_required
def profession_create():
    name = (request.form.get("name") or "").strip()
    description = (request.form.get("description") or "").strip()
    schedule = (request.form.get("schedule") or "").strip()
    salary = parse_int(request.form.get("salary"))
    if not name:
        flash("Укажите название профессии", "error")
        return redirect(url_for("president"))
    if salary is None or salary < 0:
        salary = 0
    db = get_db()
    db.execute(
        "INSERT INTO professions (name, description, schedule, salary) VALUES (?,?,?,?)",
        (name, description, schedule, salary),
    )
    db.commit()
    flash("Профессия создана", "success")
    return redirect(url_for("president"))


@app.route("/president/professions/<int:pid>/update", methods=["POST"])
@president_required
def profession_update(pid):
    db = get_db()
    if not db.execute("SELECT id FROM professions WHERE id = ?", (pid,)).fetchone():
        abort(404)
    name = (request.form.get("name") or "").strip()
    description = (request.form.get("description") or "").strip()
    schedule = (request.form.get("schedule") or "").strip()
    salary = parse_int(request.form.get("salary"))
    if not name:
        flash("Укажите название профессии", "error")
        return redirect(url_for("president"))
    if salary is None or salary < 0:
        salary = 0
    db.execute(
        "UPDATE professions SET name = ?, description = ?, schedule = ?, salary = ? WHERE id = ?",
        (name, description, schedule, salary, pid),
    )
    db.commit()
    flash("Профессия обновлена", "success")
    return redirect(url_for("president"))


@app.route("/president/professions/<int:pid>/delete", methods=["POST"])
@president_required
def profession_delete(pid):
    db = get_db()
    if not db.execute("SELECT id FROM professions WHERE id = ?", (pid,)).fetchone():
        abort(404)
    db.execute(
        "UPDATE users SET profession_id = NULL, role = CASE WHEN role = 'official' THEN 'player' ELSE role END WHERE profession_id = ?",
        (pid,),
    )
    db.execute("DELETE FROM professions WHERE id = ?", (pid,))
    db.commit()
    flash("Профессия удалена", "success")
    return redirect(url_for("president"))


@app.errorhandler(400)
def bad_request(e):
    return render_page(ERROR_TEMPLATE, code=400, message="Неверный запрос или истёкший CSRF-токен. Обновите страницу и попробуйте снова."), 400


@app.errorhandler(403)
def forbidden(e):
    return render_page(ERROR_TEMPLATE, code=403, message="Недостаточно прав для этого действия."), 403


@app.errorhandler(404)
def not_found(e):
    return render_page(ERROR_TEMPLATE, code=404, message="Страница не найдена."), 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
