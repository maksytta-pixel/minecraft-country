# -*- coding: utf-8 -*-
"""
Страна Minecraft — ролевая веб-игра про экономику и государство.
Один файл: маршруты, HTML-шаблоны и SQLite.
Локально: python app.py
На Render: gunicorn app:app (см. Procfile)
"""

import os
import re
import secrets
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (Flask, flash, g, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# ---------- Константы ----------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "state.db")

START_BALANCE = 1000        # стартовый капитал нового игрока
START_TREASURY = 100000     # стартовый запас казны
MAX_LOAN = 50000            # лимит одного кредита
MAX_AMOUNT = 1000000000     # защита от абсурдных сумм

ROLE_PLAYER = "player"
ROLE_OFFICIAL = "official"
ROLE_PRESIDENT = "president"

ROLE_TITLES = {
    ROLE_PLAYER: "Игрок",
    ROLE_OFFICIAL: "Чиновник",
    ROLE_PRESIDENT: "Президент",
}

KIND_TITLES = {
    "transfer": "Перевод",
    "fine": "Штраф",
    "loan": "Кредит",
    "repay": "Возврат кредита",
}

TREASURY_NAME = "Казна"
USERNAME_RE = re.compile(r"^[A-Za-zА-Яа-яЁё0-9_-]{3,20}$")

app = Flask(__name__)
# На Render задайте переменную окружения SECRET_KEY,
# иначе после перезапуска сессии сбросятся.
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))

# ---------- База данных ----------


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'player',
            balance INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS treasury (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            balance INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            actor_name TEXT NOT NULL DEFAULT '',
            from_name TEXT NOT NULL,
            to_name TEXT NOT NULL,
            amount INTEGER NOT NULL,
            comment TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS loans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            amount INTEGER NOT NULL,
            remaining INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS decrees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author_name TEXT NOT NULL,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    db.execute(
        "INSERT OR IGNORE INTO treasury (id, balance) VALUES (1, ?)",
        (START_TREASURY,),
    )
    db.commit()
    db.close()


# ---------- Вспомогательные функции ----------


def now_str():
    return datetime.now().strftime("%d.%m.%Y %H:%M")


def current_user():
    uid = session.get("user_id")
    if uid is None:
        return None
    if "user" not in g:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    return g.user


def get_csrf_token():
    token = session.get("_csrf")
    if not token:
        token = secrets.token_hex(16)
        session["_csrf"] = token
    return token


def csrf_protect():
    token = request.form.get("csrf_token", "")
    expected = session.get("_csrf", "")
    if not expected or not secrets.compare_digest(token, expected):
        flash("Форма устарела. Повторите действие.", "error")
        return False
    return True


def parse_amount(raw):
    raw = (raw or "").strip().replace(" ", "").replace("\u00a0", "")
    if not raw.isdigit():
        return None
    value = int(raw)
    if value <= 0 or value > MAX_AMOUNT:
        return None
    return value


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            flash("Сначала войдите в аккаунт", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                flash("Сначала войдите в аккаунт", "error")
                return redirect(url_for("login"))
            if user["role"] not in roles:
                flash("Недостаточно прав для этого действия", "error")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.template_filter("money")
def money_filter(value):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return value
    return f"{number:,}".replace(",", " ")


@app.context_processor
def inject_globals():
    return {
        "user": current_user(),
        "role_titles": ROLE_TITLES,
        "kind_titles": KIND_TITLES,
        "csrf_token": get_csrf_token(),
    }


def render_page(template, active="", page_title="Страна Minecraft", **ctx):
    body = render_template_string(template, active=active, **ctx)
    return render_template_string(
        BASE_TEMPLATE, body=body, active=active, page_title=page_title
    )


# ---------- Шаблоны ----------

BASE_TEMPLATE = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ page_title }} — Страна Minecraft</title>
<style>
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:#0d1117;color:#c9d1d9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:15px;line-height:1.5;min-height:100vh}
a{color:#58a6ff;text-decoration:none}
a:hover{text-decoration:underline}
.topbar{background:#161b22;border-bottom:1px solid #30363d;position:sticky;top:0;z-index:20}
.topbar-inner{max-width:1040px;margin:0 auto;padding:10px 16px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.brand{color:#e6edf3;font-weight:700;font-size:18px;white-space:nowrap}
.brand:hover{text-decoration:none;color:#ffffff}
.userbox{display:flex;align-items:center;gap:10px;flex-wrap:wrap;font-size:14px}
.uname{color:#e6edf3;font-weight:600}
.badge{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid #30363d;background:#21262d;color:#8b949e;white-space:nowrap}
.badge.role-president{color:#e3b341;border-color:#664d1b;background:#2d2410}
.badge.role-official{color:#58a6ff;border-color:#1f4a7a;background:#12263d}
.badge.role-player{color:#8b949e}
.linklike{background:none;border:none;padding:0;margin:0;color:#58a6ff;font:inherit;font-size:14px;cursor:pointer;text-decoration:none}
.linklike:hover{text-decoration:underline}
.nav{background:#0d1117;border-bottom:1px solid #30363d}
.nav-inner{max-width:1040px;margin:0 auto;padding:0 16px;display:flex;flex-wrap:wrap;gap:2px}
.nav-link{color:#8b949e;padding:10px 12px;border-bottom:2px solid transparent;font-size:14px;white-space:nowrap}
.nav-link:hover{color:#c9d1d9;text-decoration:none}
.nav-link.active{color:#e6edf3;border-bottom-color:#f78166}
.container{max-width:1040px;margin:0 auto;padding:18px 16px 48px}
.page-title{font-size:20px;font-weight:600;color:#e6edf3;margin:0 0 14px}
.panel{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;margin-bottom:16px}
.panel h2{font-size:15px;font-weight:600;color:#e6edf3;margin:0 0 12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin-bottom:16px}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 14px}
.card-label{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#8b949e;margin-bottom:4px}
.card-value{font-size:21px;font-weight:700;color:#e6edf3;word-break:break-word;line-height:1.25}
.card-value.green{color:#3fb950}
.card-value.red{color:#f85149}
.unit{font-size:12px;font-weight:400;color:#8b949e}
table{width:100%;border-collapse:collapse;font-size:14px}
th{color:#8b949e;font-weight:600;text-align:left;padding:8px 10px;border-bottom:1px solid #30363d;font-size:13px;white-space:nowrap}
td{padding:8px 10px;border-bottom:1px solid #30363d;vertical-align:middle}
tr:last-child td{border-bottom:none}
th.num,td.num{text-align:right;white-space:nowrap}
label{display:block;font-size:13px;color:#8b949e;margin-bottom:4px}
input[type=text],input[type=password],input[type=number],select,textarea{width:100%;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#c9d1d9;padding:8px 10px;font:inherit;font-size:14px}
input:focus,select:focus,textarea:focus{outline:none;border-color:#58a6ff;box-shadow:0 0 0 2px rgba(56,139,253,.25)}
textarea{resize:vertical;min-height:90px}
.field{margin-bottom:12px}
.form-row{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}
.form-row .field{flex:1 1 170px;margin-bottom:0}
.hint{font-size:12px;color:#8b949e;margin:8px 0 0}
.muted{color:#8b949e}
.empty{color:#8b949e;font-size:14px;margin:4px 0}
.btn{display:inline-block;border-radius:6px;border:1px solid #30363d;background:#21262d;color:#c9d1d9;padding:8px 14px;font:inherit;font-size:14px;font-weight:600;cursor:pointer;white-space:nowrap;text-decoration:none}
.btn:hover{background:#30363d;text-decoration:none}
.btn-primary{background:#238636;border-color:#2ea043;color:#ffffff}
.btn-primary:hover{background:#2ea043}
.btn-danger{color:#f85149}
.btn-danger:hover{background:#2d1114;border-color:#f85149}
.btn-small{padding:4px 10px;font-size:13px}
.inline-form{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.inline-form input[type=number]{width:110px}
.inline-form input[type=text]{width:150px}
.flashes{margin-bottom:14px;display:flex;flex-direction:column;gap:8px}
.flash{padding:10px 14px;border-radius:6px;border:1px solid #30363d;font-size:14px;background:#161b22}
.flash-success{border-color:#2ea043;background:#12261a;color:#7ee787}
.flash-error{border-color:#f85149;background:#2d1114;color:#ffa198}
.decree{border:1px solid #30363d;border-radius:8px;padding:12px 14px;margin-bottom:10px;background:#0d1117}
.decree:last-child{margin-bottom:0}
.decree-title{font-weight:700;color:#e6edf3;margin-bottom:2px}
.decree-meta{font-size:12px;color:#8b949e;margin-bottom:8px}
.decree-body{font-size:14px;white-space:pre-wrap;word-break:break-word;margin:0}
.auth-wrap{max-width:420px;margin:28px auto 0}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
@media (max-width:680px){
  .topbar-inner{padding:10px 12px}
  .container{padding:14px 12px 40px}
  .nav-inner{padding:0 8px}
  .card-value{font-size:19px}
  .page-title{font-size:18px}
  .panel{padding:14px 12px}
  .form-row .field{flex:1 1 100%}
  .btn{padding:8px 12px}
  input[type=text],input[type=password],input[type=number],select,textarea{font-size:16px}
  table.responsive,table.responsive thead,table.responsive tbody,table.responsive th,table.responsive td,table.responsive tr{display:block;width:100%}
  table.responsive thead{display:none}
  table.responsive tr{border:1px solid #30363d;border-radius:8px;padding:8px 12px;margin-bottom:10px;background:#0d1117}
  table.responsive tr:last-child{margin-bottom:0}
  table.responsive td{border:none;padding:4px 0;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;text-align:left}
  table.responsive td::before{content:attr(data-label);color:#8b949e;font-size:12px;font-weight:600;min-width:88px}
  table.responsive td[data-label=""]::before{display:none}
  table.responsive td.num{text-align:left}
  .inline-form{width:100%;justify-content:flex-start}
  .inline-form input[type=number]{width:110px;flex:0 0 auto}
  .inline-form input[type=text]{width:140px;flex:1 1 120px}
}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <a class="brand" href="{{ url_for('dashboard') if user else url_for('login') }}">🏛 Страна Minecraft</a>
    <div class="userbox">
      {% if user %}
        <span class="uname">{{ user.username }}</span>
        <span class="badge role-{{ user.role }}">{{ role_titles[user.role] }}</span>
        <form method="post" action="{{ url_for('logout') }}" class="inline-form">
          <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
          <button type="submit" class="linklike">выход</button>
        </form>
      {% else %}
        <a class="linklike" href="{{ url_for('login') }}">вход</a>
        <a class="linklike" href="{{ url_for('register') }}">регистрация</a>
      {% endif %}
    </div>
  </div>
</header>
{% if user %}
<nav class="nav">
  <div class="nav-inner">
    <a class="nav-link {{ 'active' if active == 'dashboard' else '' }}" href="{{ url_for('dashboard') }}">Главная</a>
    <a class="nav-link {{ 'active' if active == 'transfer' else '' }}" href="{{ url_for('transfer') }}">Перевод</a>
    <a class="nav-link {{ 'active' if active == 'loans' else '' }}" href="{{ url_for('loans') }}">Кредиты</a>
    {% if user.role in ['official', 'president'] %}
    <a class="nav-link {{ 'active' if active == 'fines' else '' }}" href="{{ url_for('fines') }}">Штрафы</a>
    {% endif %}
    {% if user.role == 'president' %}
    <a class="nav-link {{ 'active' if active == 'president' else '' }}" href="{{ url_for('president') }}">Президент</a>
    {% endif %}
    <a class="nav-link {{ 'active' if active == 'decrees' else '' }}" href="{{ url_for('decrees') }}">Законы</a>
    <a class="nav-link {{ 'active' if active == 'ledger' else '' }}" href="{{ url_for('ledger') }}">История</a>
  </div>
</nav>
{% endif %}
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
  {{ body|safe }}
</main>
</body>
</html>
"""

CARD = '<div class="card"><div class="card-label">%s</div><div class="card-value %s">%s</div></div>'

LOGIN_TEMPLATE = """
<div class="auth-wrap">
  <div class="panel">
    <h1 class="page-title">Вход в страну</h1>
    <form method="post" action="{{ url_for('login') }}">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <div class="field">
        <label for="username">Имя игрока</label>
        <input id="username" name="username" type="text" required maxlength="20" autocomplete="username" autofocus>
      </div>
      <div class="field">
        <label for="password">Пароль</label>
        <input id="password" name="password" type="password" required autocomplete="current-password">
      </div>
      <button class="btn btn-primary" type="submit">Войти</button>
    </form>
    <p class="hint">Нет аккаунта? <a href="{{ url_for('register') }}">Зарегистрироваться</a></p>
  </div>
</div>
"""

REGISTER_TEMPLATE = """
<div class="auth-wrap">
  <div class="panel">
    <h1 class="page-title">Регистрация</h1>
    <form method="post" action="{{ url_for('register') }}">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <div class="field">
        <label for="username">Имя игрока</label>
        <input id="username" name="username" type="text" required maxlength="20" autocomplete="username" placeholder="3–20 символов">
      </div>
      <div class="field">
        <label for="password">Пароль</label>
        <input id="password" name="password" type="password" required minlength="4" autocomplete="new-password">
      </div>
      <div class="field">
        <label for="password2">Пароль ещё раз</label>
        <input id="password2" name="password2" type="password" required minlength="4" autocomplete="new-password">
      </div>
      <button class="btn btn-primary" type="submit">Создать аккаунт</button>
    </form>
    <p class="hint">Первый зарегистрированный игрок становится президентом страны. Уже есть аккаунт? <a href="{{ url_for('login') }}">Войти</a></p>
  </div>
</div>
"""

DASHBOARD_TEMPLATE = """
<h1 class="page-title">Привет, {{ user.username }}!</h1>
<div class="cards">
  <div class="card"><div class="card-label">Баланс</div>
    <div class="card-value {{ 'green' if user.balance > 0 else ('red' if user.balance < 0 else '') }}">{{ user.balance|money }} <span class="unit">изумр.</span></div></div>
  <div class="card"><div class="card-label">Роль</div><div class="card-value">{{ role_titles[user.role] }}</div></div>
  <div class="card"><div class="card-label">Казна</div><div class="card-value">{{ treasury|money }} <span class="unit">изумр.</span></div></div>
  <div class="card"><div class="card-label">Долг по кредитам</div>
    <div class="card-value {{ 'red' if debt > 0 else '' }}">{{ debt|money }} <span class="unit">изумр.</span></div></div>
  <div class="card"><div class="card-label">Граждан в стране</div><div class="card-value">{{ citizens }}</div></div>
</div>
<div class="actions">
  <a class="btn btn-primary" href="{{ url_for('transfer') }}">Перевести изумруды</a>
  <a class="btn" href="{{ url_for('loans') }}">Кредиты</a>
  <a class="btn" href="{{ url_for('decrees') }}">Законы страны</a>
  {% if user.role in ['official', 'president'] %}<a class="btn" href="{{ url_for('fines') }}">Выписать штраф</a>{% endif %}
  {% if user.role == 'president' %}<a class="btn" href="{{ url_for('president') }}">Кабинет президента</a>{% endif %}
</div>
{% if loans %}
<div class="panel">
  <h2>Мои активные кредиты</h2>
  <table class="responsive">
    <thead><tr><th>Кредит</th><th>Взят</th><th class="num">Сумма</th><th class="num">Остаток</th></tr></thead>
    <tbody>
      {% for l in loans %}
      <tr>
        <td data-label="Кредит">№{{ l.id }}</td>
        <td data-label="Взят">{{ l.created_at }}</td>
        <td data-label="Сумма" class="num">{{ l.amount|money }}</td>
        <td data-label="Остаток" class="num">{{ l.remaining|money }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  <p class="hint">Погасить долг можно на странице <a href="{{ url_for('loans') }}">Кредиты</a>.</p>
</div>
{% endif %}
{% if decrees %}
<div class="panel">
  <h2>Последние указы президента</h2>
  {% for d in decrees %}
  <div class="decree">
    <div class="decree-title">{{ d.title }}</div>
    <div class="decree-meta">{{ d.author_name }} · {{ d.created_at }}</div>
    <p class="decree-body">{{ d.body }}</p>
  </div>
  {% endfor %}
  <p class="hint"><a href="{{ url_for('decrees') }}">Все указы</a></p>
</div>
{% endif %}
<div class="panel">
  <h2>Последние операции в стране</h2>
  {% if transactions %}
  <table class="responsive">
    <thead><tr><th>Дата</th><th>Тип</th><th>Откуда</th><th>Кому</th><th class="num">Сумма</th><th>Комментарий</th></tr></thead>
    <tbody>
      {% for t in transactions %}
      <tr>
        <td data-label="Дата">{{ t.created_at }}</td>
        <td data-label="Тип">{{ kind_titles.get(t.kind, t.kind) }}</td>
        <td data-label="Откуда">{{ t.from_name }}</td>
        <td data-label="Кому">{{ t.to_name }}</td>
        <td data-label="Сумма" class="num">{{ t.amount|money }}</td>
        <td data-label="Комментарий">{{ t.comment or '—' }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <p class="empty">Операций пока не было.</p>
  {% endif %}
  <p class="hint"><a href="{{ url_for('ledger') }}">Вся история операций</a></p>
</div>
"""

TRANSFER_TEMPLATE = """
<h1 class="page-title">Перевод изумрудов</h1>
<div class="panel">
  <form method="post" action="{{ url_for('transfer') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
    <div class="form-row">
      <div class="field"><label for="to">Кому</label><input id="to" name="to" type="text" required maxlength="20" list="players" placeholder="Имя игрока"></div>
      <div class="field"><label for="amount">Сумма</label><input id="amount" name="amount" type="number" min="1" step="1" required placeholder="0"></div>
      <div class="field"><label for="comment">Комментарий</label><input id="comment" name="comment" type="text" maxlength="200" placeholder="Необязательно"></div>
    </div>
    <div style="margin-top:12px"><button class="btn btn-primary" type="submit">Перевести</button></div>
    <p class="hint">На счету: {{ user.balance|money }} изумрудов. Перевести больше баланса нельзя.</p>
  </form>
  <datalist id="players">{% for p in players %}<option value="{{ p.username }}"></option>{% endfor %}</datalist>
</div>
{% if history %}
<div class="panel">
  <h2>Мои последние переводы</h2>
  <table class="responsive">
    <thead><tr><th>Дата</th><th>Откуда</th><th>Кому</th><th class="num">Сумма</th><th>Комментарий</th></tr></thead>
    <tbody>
      {% for t in history %}
      <tr>
        <td data-label="Дата">{{ t.created_at }}</td>
        <td data-label="Откуда">{{ t.from_name }}</td>
        <td data-label="Кому">{{ t.to_name }}</td>
        <td data-label="Сумма" class="num">{{ t.amount|money }}</td>
        <td data-label="Комментарий">{{ t.comment or '—' }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endif %}
"""

LOANS_TEMPLATE = """
<h1 class="page-title">Кредиты</h1>
<div class="cards">
  <div class="card"><div class="card-label">Мой баланс</div><div class="card-value {{ 'green' if user.balance > 0 else ('red' if user.balance < 0 else '') }}">{{ user.balance|money }}</div></div>
  <div class="card"><div class="card-label">Мой долг</div><div class="card-value {{ 'red' if debt > 0 else '' }}">{{ debt|money }}</div></div>
  <div class="card"><div class="card-label">Казна</div><div class="card-value">{{ treasury|money }}</div></div>
</div>
<div class="panel">
  <h2>Взять кредит</h2>
  <form method="post" action="{{ url_for('take_loan') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
    <div class="form-row">
      <div class="field"><label for="amount">Сумма кредита</label><input id="amount" name="amount" type="number" min="1" step="1" max="{{ max_loan }}" required placeholder="0"></div>
    </div>
    <div style="margin-top:12px"><button class="btn btn-primary" type="submit">Взять кредит</button></div>
    <p class="hint">Лимит одного кредита — {{ max_loan|money }} изумрудов. Кредит выдаётся из казны, проценты не начисляются.</p>
  </form>
</div>
<div class="panel">
  <h2>Мои кредиты</h2>
  {% if my_loans %}
  <table class="responsive">
    <thead><tr><th>Кредит</th><th>Взят</th><th class="num">Сумма</th><th class="num">Остаток</th><th>Погашение</th></tr></thead>
    <tbody>
      {% for l in my_loans %}
      <tr>
        <td data-label="Кредит">№{{ l.id }}</td>
        <td data-label="Взят">{{ l.created_at }}</td>
        <td data-label="Сумма" class="num">{{ l.amount|money }}</td>
        <td data-label="Остаток" class="num">{{ l.remaining|money }}</td>
        <td data-label="Погашение">
          {% if l.remaining > 0 %}
          <form method="post" action="{{ url_for('repay_loan') }}" class="inline-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <input type="hidden" name="loan_id" value="{{ l.id }}">
            <input type="number" name="amount" min="1" max="{{ l.remaining }}" step="1" placeholder="Сумма" required>
            <button class="btn btn-small btn-primary" type="submit">Погасить</button>
          </form>
          {% else %}<span class="badge">Погашен</span>{% endif %}
        </td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <p class="empty">Кредитов пока нет.</p>
  {% endif %}
</div>
"""

FINES_TEMPLATE = """
<h1 class="page-title">Штрафы</h1>
<div class="panel">
  <h2>Выписать штраф</h2>
  <form method="post" action="{{ url_for('issue_fine') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
    <div class="form-row">
      <div class="field"><label for="username">Нарушитель</label><input id="username" name="username" type="text" required maxlength="20" list="players" placeholder="Имя игрока"></div>
      <div class="field"><label for="amount">Сумма штрафа</label><input id="amount" name="amount" type="number" min="1" step="1" required placeholder="0"></div>
      <div class="field"><label for="reason">Причина</label><input id="reason" name="reason" type="text" maxlength="200" placeholder="Например: гриферство"></div>
    </div>
    <div style="margin-top:12px"><button class="btn btn-primary" type="submit">Оштрафовать</button></div>
    <p class="hint">Штраф зачисляется в казну. Если изумрудов не хватает, баланс нарушителя уйдёт в минус — это его долг перед казной.</p>
  </form>
  <datalist id="players">{% for p in players %}<option value="{{ p.username }}"></option>{% endfor %}</datalist>
</div>
<div class="panel">
  <h2>Последние штрафы</h2>
  {% if recent %}
  <table class="responsive">
    <thead><tr><th>Дата</th><th>Нарушитель</th><th class="num">Сумма</th><th>Причина</th><th>Кто выписал</th></tr></thead>
    <tbody>
      {% for t in recent %}
      <tr>
        <td data-label="Дата">{{ t.created_at }}</td>
        <td data-label="Нарушитель">{{ t.from_name }}</td>
        <td data-label="Сумма" class="num">{{ t.amount|money }}</td>
        <td data-label="Причина">{{ t.comment or '—' }}</td>
        <td data-label="Кто выписал">{{ t.actor_name }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <p class="empty">Штрафов пока не было.</p>
  {% endif %}
</div>
"""

PRESIDENT_TEMPLATE = """
<h1 class="page-title">Кабинет президента</h1>
<div class="panel">
  <h2>Граждане и должности</h2>
  <table class="responsive">
    <thead><tr><th>Игрок</th><th>Роль</th><th class="num">Баланс</th><th>Действие</th></tr></thead>
    <tbody>
      {% for u in users %}
      <tr>
        <td data-label="Игрок">{{ u.username }}</td>
        <td data-label="Роль"><span class="badge role-{{ u.role }}">{{ role_titles[u.role] }}</span></td>
        <td data-label="Баланс" class="num">{{ u.balance|money }}</td>
        <td data-label="Действие">
          {% if u.role == 'player' %}
          <form method="post" action="{{ url_for('president_set_role') }}" class="inline-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <input type="hidden" name="username" value="{{ u.username }}">
            <input type="hidden" name="role" value="official">
            <button class="btn btn-small btn-primary" type="submit">Назначить чиновником</button>
          </form>
          {% elif u.role == 'official' %}
          <form method="post" action="{{ url_for('president_set_role') }}" class="inline-form">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <input type="hidden" name="username" value="{{ u.username }}">
            <input type="hidden" name="role" value="player">
            <button class="btn btn-small btn-danger" type="submit">Снять с должности</button>
          </form>
          {% else %}
          <span class="muted">Глава государства</span>
          {% endif %}
        </td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
<div class="panel">
  <h2>Издать указ</h2>
  <form method="post" action="{{ url_for('president_decree') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
    <div class="field">
      <label for="title">Заголовок</label>
      <input id="title" name="title" type="text" required maxlength="100">
    </div>
    <div class="field">
      <label for="body">Текст указа</label>
      <textarea id="body" name="body" rows="4" required maxlength="2000"></textarea>
    </div>
    <button class="btn btn-primary" type="submit">Опубликовать</button>
  </form>
</div>
<div class="panel">
  <h2>Передать пост президента</h2>
  <form method="post" action="{{ url_for('president_transfer') }}">
    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
    <div class="form-row">
      <div class="field">
        <label for="successor">Преемник</label>
        <input id="successor" name="username" type="text" required maxlength="20" list="players" placeholder="Имя игрока">
      </div>
    </div>
    <div style="margin-top:12px"><button class="btn btn-danger" type="submit">Передать президентство</button></div>
    <p class="hint">Вы станете обычным игроком, а преемник — президентом. Действие необратимо.</p>
  </form>
  <datalist id="players">{% for u in users if u.role != 'president' %}<option value="{{ u.username }}"></option>{% endfor %}</datalist>
</div>
{% if decrees %}
<div class="panel">
  <h2>Последние указы</h2>
  {% for d in decrees %}
  <div class="decree">
    <div class="decree-title">{{ d.title }}</div>
    <div class="decree-meta">{{ d.author_name }} · {{ d.created_at }}</div>
    <p class="decree-body">{{ d.body }}</p>
  </div>
  {% endfor %}
</div>
{% endif %}
"""

DECREES_TEMPLATE = """
<h1 class="page-title">Законы страны</h1>
<div class="panel">
  {% if decrees %}
    {% for d in decrees %}
    <div class="decree">
      <div class="decree-title">{{ d.title }}</div>
      <div class="decree-meta">{{ d.author_name }} · {{ d.created_at }}</div>
      <p class="decree-body">{{ d.body }}</p>
    </div>
    {% endfor %}
  {% else %}
    <p class="empty">Президент ещё не издал ни одного указа.</p>
  {% endif %}
</div>
"""

LEDGER_TEMPLATE = """
<h1 class="page-title">История операций</h1>
<div class="panel">
  {% if transactions %}
  <table class="responsive">
    <thead><tr><th>Дата</th><th>Тип</th><th>Откуда</th><th>Кому</th><th class="num">Сумма</th><th>Комментарий</th></tr></thead>
    <tbody>
      {% for t in transactions %}
      <tr>
        <td data-label="Дата">{{ t.created_at }}</td>
        <td data-label="Тип">{{ kind_titles.get(t.kind, t.kind) }}</td>
        <td data-label="Откуда">{{ t.from_name }}</td>
        <td data-label="Кому">{{ t.to_name }}</td>
        <td data-label="Сумма" class="num">{{ t.amount|money }}</td>
        <td data-label="Комментарий">{{ t.comment or '—' }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <p class="empty">Операций пока не было.</p>
  {% endif %}
  <p class="hint">Показаны последние 200 операций.</p>
</div>
"""

# ---------- Маршруты: авторизация ----------


@app.route("/")
def index():
    if current_user() is None:
        return redirect(url_for("login"))
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user() is not None:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        if not csrf_protect():
            return redirect(url_for("register"))
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        password2 = request.form.get("password2") or ""
        error = None
        if not USERNAME_RE.match(username):
            error = "Имя: 3–20 символов, буквы, цифры, «_» или «-»"
        elif len(password) < 4:
            error = "Пароль должен быть не короче 4 символов"
        elif password != password2:
            error = "Пароли не совпадают"
        db = get_db()
        if error is None:
            if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                error = "Такое имя уже занято"
        if error:
            flash(error, "error")
            return redirect(url_for("register"))
        # Первый зарегистрированный игрок становится президентом
        count = db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        role = ROLE_PRESIDENT if count == 0 else ROLE_PLAYER
        cur = db.execute(
            "INSERT INTO users (username, password_hash, role, balance, created_at) VALUES (?, ?, ?, ?, ?)",
            (username, generate_password_hash(password), role, START_BALANCE, now_str()),
        )
        db.commit()
        session.clear()
        session["user_id"] = cur.lastrowid
        session["_csrf"] = secrets.token_hex(16)
        flash(f"Добро пожаловать в страну, {username}!", "success")
        if role == ROLE_PRESIDENT:
            flash("Вы первый гражданин — вам достался пост президента!", "success")
        return redirect(url_for("dashboard"))
    return render_page(REGISTER_TEMPLATE, active="", page_title="Регистрация")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user() is not None:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        if not csrf_protect():
            return redirect(url_for("login"))
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        row = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row is None or not check_password_hash(row["password_hash"], password):
            flash("Неверный логин или пароль", "error")
        else:
            session.clear()
            session["user_id"] = row["id"]
            session["_csrf"] = secrets.token_hex(16)
            flash(f"С возвращением, {row['username']}!", "success")
            return redirect(url_for("dashboard"))
    return render_page(LOGIN_TEMPLATE, active="", page_title="Вход")


@app.route("/logout", methods=["POST"])
def logout():
    if not csrf_protect():
        return redirect(url_for("dashboard"))
    session.clear()
    return redirect(url_for("login"))


# ---------- Маршруты: экономика ----------


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = current_user()
    treasury = db.execute("SELECT balance FROM treasury WHERE id = 1").fetchone()["balance"]
    loans = db.execute(
        "SELECT * FROM loans WHERE user_id = ? AND remaining > 0 ORDER BY id",
        (user["id"],),
    ).fetchall()
    debt = sum(row["remaining"] for row in loans)
    citizens = db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    transactions = db.execute("SELECT * FROM transactions ORDER BY id DESC LIMIT 10").fetchall()
    decrees = db.execute("SELECT * FROM decrees ORDER BY id DESC LIMIT 3").fetchall()
    return render_page(
        DASHBOARD_TEMPLATE,
        active="dashboard",
        page_title="Главная",
        treasury=treasury,
        loans=loans,
        debt=debt,
        citizens=citizens,
        transactions=transactions,
        decrees=decrees,
    )


@app.route("/transfer", methods=["GET", "POST"])
@login_required
def transfer():
    db = get_db()
    user = current_user()
    if request.method == "POST":
        if not csrf_protect():
            return redirect(url_for("transfer"))
        to_name = (request.form.get("to") or "").strip()
        amount = parse_amount(request.form.get("amount"))
        comment = (request.form.get("comment") or "").strip()[:200]
        target = db.execute("SELECT * FROM users WHERE username = ?", (to_name,)).fetchone()
        if target is None:
            flash("Получатель не найден", "error")
        elif target["id"] == user["id"]:
            flash("Нельзя перевести изумруды самому себе", "error")
        elif amount is None:
            flash("Сумма должна быть целым положительным числом", "error")
        else:
            # Списываем только при достаточном балансе — защита от гонок
            cur = db.execute(
                "UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?",
                (amount, user["id"], amount),
            )
            if cur.rowcount == 0:
                db.rollback()
                flash(f"Недостаточно средств: на счету {user['balance']} изумрудов", "error")
            else:
                db.execute(
                    "UPDATE users SET balance = balance + ? WHERE id = ?",
                    (amount, target["id"]),
                )
                db.execute(
                    "INSERT INTO transactions (kind, actor_name, from_name, to_name, amount, comment, created_at) "
                    "VALUES ('transfer', ?, ?, ?, ?, ?, ?)",
                    (user["username"], user["username"], target["username"], amount, comment, now_str()),
                )
                db.commit()
                flash(f"Переведено {amount} изумрудов игроку {target['username']}", "success")
        return redirect(url_for("transfer"))
    players = db.execute(
        "SELECT username FROM users WHERE id != ? ORDER BY username COLLATE NOCASE",
        (user["id"],),
    ).fetchall()
    history = db.execute(
        "SELECT * FROM transactions WHERE kind = 'transfer' AND (from_name = ? OR to_name = ?) ORDER BY id DESC LIMIT 10",
        (user["username"], user["username"]),
    ).fetchall()
    return render_page(
        TRANSFER_TEMPLATE, active="transfer", page_title="Перевод",
        players=players, history=history,
    )


@app.route("/loans")
@login_required
def loans():
    db = get_db()
    user = current_user()
    treasury = db.execute("SELECT balance FROM treasury WHERE id = 1").fetchone()["balance"]
    my_loans = db.execute(
        "SELECT * FROM loans WHERE user_id = ? ORDER BY id DESC", (user["id"],)
    ).fetchall()
    debt = sum(row["remaining"] for row in my_loans if row["remaining"] > 0)
    return render_page(
        LOANS_TEMPLATE, active="loans", page_title="Кредиты",
        treasury=treasury, my_loans=my_loans, debt=debt, max_loan=MAX_LOAN,
    )


@app.route("/loans/take", methods=["POST"])
@login_required
def take_loan():
    if not csrf_protect():
        return redirect(url_for("loans"))
    db = get_db()
    user = current_user()
    amount = parse_amount(request.form.get("amount"))
    if amount is None:
        flash("Сумма кредита должна быть целым положительным числом", "error")
    elif amount > MAX_LOAN:
        flash(f"Лимит одного кредита — {MAX_LOAN} изумрудов", "error")
    else:
        treasury = db.execute("SELECT balance FROM treasury WHERE id = 1").fetchone()["balance"]
        if treasury < amount:
            flash("В казне недостаточно средств для выдачи такого кредита", "error")
        else:
            db.execute("UPDATE treasury SET balance = balance - ? WHERE id = 1", (amount,))
            db.execute(
                "UPDATE users SET balance = balance + ? WHERE id = ?", (amount, user["id"])
            )
            db.execute(
                "INSERT INTO loans (user_id, amount, remaining, created_at) VALUES (?, ?, ?, ?)",
                (user["id"], amount, amount, now_str()),
            )
            db.execute(
                "INSERT INTO transactions (kind, actor_name, from_name, to_name, amount, comment, created_at) "
                "VALUES ('loan', ?, ?, ?, ?, ?, ?)",
                (user["username"], TREASURY_NAME, user["username"], amount, "Кредит из казны", now_str()),
            )
            db.commit()
            flash(f"Получен кредит на {amount} изумрудов", "success")
    return redirect(url_for("loans"))


@app.route("/loans/repay", methods=["POST"])
@login_required
def repay_loan():
    if not csrf_protect():
        return redirect(url_for("loans"))
    db = get_db()
    user = current_user()
    try:
        loan_id = int(request.form.get("loan_id", ""))
    except ValueError:
        loan_id = None
    amount = parse_amount(request.form.get("amount"))
    loan = None
    if loan_id is not None:
        loan = db.execute(
            "SELECT * FROM loans WHERE id = ? AND user_id = ?", (loan_id, user["id"])
        ).fetchone()
    if loan is None:
        flash("Кредит не найден", "error")
    elif loan["remaining"] <= 0:
        flash("Этот кредит уже погашен", "error")
    elif amount is None:
        flash("Сумма должна быть целым положительным числом", "error")
    elif amount > loan["remaining"]:
        flash(f"Остаток долга — {loan['remaining']} изумрудов, больше платить не нужно", "error")
    else:
        cur = db.execute(
            "UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?",
            (amount, user["id"], amount),
        )
        if cur.rowcount == 0:
            db.rollback()
            flash(f"Недостаточно средств: на счету {user['balance']} изумрудов", "error")
        else:
            db.execute("UPDATE loans SET remaining = remaining - ? WHERE id = ?", (amount, loan_id))
            db.execute("UPDATE treasury SET balance = balance + ? WHERE id = 1", (amount,))
            db.execute(
                "INSERT INTO transactions (kind, actor_name, from_name, to_name, amount, comment, created_at) "
                "VALUES ('repay', ?, ?, ?, ?, ?, ?)",
                (user["username"], user["username"], TREASURY_NAME, amount, "Возврат кредита", now_str()),
            )
            db.commit()
            flash(f"Погашено {amount} изумрудов по кредиту №{loan_id}", "success")
    return redirect(url_for("loans"))


# ---------- Маршруты: штрафы (чиновник и президент) ----------


@app.route("/fines", methods=["GET"])
@role_required(ROLE_OFFICIAL, ROLE_PRESIDENT)
def fines():
    db = get_db()
    user = current_user()
    players = db.execute(
        "SELECT username FROM users WHERE id != ? ORDER BY username COLLATE NOCASE",
        (user["id"],),
    ).fetchall()
    recent = db.execute(
        "SELECT * FROM transactions WHERE kind = 'fine' ORDER BY id DESC LIMIT 30"
    ).fetchall()
    return render_page(
        FINES_TEMPLATE, active="fines", page_title="Штрафы",
        players=players, recent=recent,
    )


@app.route("/fines", methods=["POST"])
@role_required(ROLE_OFFICIAL, ROLE_PRESIDENT)
def issue_fine():
    if not csrf_protect():
        return redirect(url_for("fines"))
    db = get_db()
    user = current_user()
    username = (request.form.get("username") or "").strip()
    amount = parse_amount(request.form.get("amount"))
    reason = (request.form.get("reason") or "").strip()[:200]
    target = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if target is None:
        flash("Игрок не найден", "error")
    elif target["id"] == user["id"]:
        flash("Нельзя оштрафовать самого себя", "error")
    elif amount is None:
        flash("Сумма штрафа должна быть целым положительным числом", "error")
    else:
        # Баланс может уйти в минус — это долг нарушителя перед казной
        db.execute("UPDATE users SET balance = balance - ? WHERE id = ?", (amount, target["id"]))
        db.execute("UPDATE treasury SET balance = balance + ? WHERE id = 1", (amount,))
        db.execute(
            "INSERT INTO transactions (kind, actor_name, from_name, to_name, amount, comment, created_at) "
            "VALUES ('fine', ?, ?, ?, ?, ?, ?)",
            (user["username"], target["username"], TREASURY_NAME, amount,
             reason or "Без указания причины", now_str()),
        )
        db.commit()
        flash(f"Штраф {amount} изумрудов выписан игроку {target['username']}", "success")
    return redirect(url_for("fines"))


# ---------- Маршруты: президент ----------


@app.route("/president")
@role_required(ROLE_PRESIDENT)
def president():
    db = get_db()
    users = db.execute(
        "SELECT username, role, balance FROM users "
        "ORDER BY CASE role WHEN 'president' THEN 0 WHEN 'official' THEN 1 ELSE 2 END, "
        "username COLLATE NOCASE"
    ).fetchall()
    decrees = db.execute("SELECT * FROM decrees ORDER BY id DESC LIMIT 10").fetchall()
    return render_page(
        PRESIDENT_TEMPLATE, active="president", page_title="Кабинет президента",
        users=users, decrees=decrees,
    )


@app.route("/president/role", methods=["POST"])
@role_required(ROLE_PRESIDENT)
def president_set_role():
    if not csrf_protect():
        return redirect(url_for("president"))
    db = get_db()
    username = (request.form.get("username") or "").strip()
    new_role = (request.form.get("role") or "").strip()
    target = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if new_role not in (ROLE_OFFICIAL, ROLE_PLAYER):
        flash("Недопустимая роль", "error")
    elif target is None:
        flash("Игрок не найден", "error")
    elif target["role"] == ROLE_PRESIDENT:
        flash("Нельзя изменить роль президента — используйте передачу поста", "error")
    elif target["role"] == new_role:
        flash("У этого гражданина уже такая роль", "error")
    else:
        db.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, target["id"]))
        db.commit()
        if new_role == ROLE_OFFICIAL:
            flash(f"{target['username']} назначен чиновником", "success")
        else:
            flash(f"{target['username']} снят с должности чиновника", "success")
    return redirect(url_for("president"))


@app.route("/president/decree", methods=["POST"])
@role_required(ROLE_PRESIDENT)
def president_decree():
    if not csrf_protect():
        return redirect(url_for("president"))
    db = get_db()
    user = current_user()
    title = (request.form.get("title") or "").strip()[:100]
    body = (request.form.get("body") or "").strip()[:2000]
    if not title or not body:
        flash("Нужны и заголовок, и текст указа", "error")
    else:
        db.execute(
            "INSERT INTO decrees (author_name, title, body, created_at) VALUES (?, ?, ?, ?)",
            (user["username"], title, body, now_str()),
        )
        db.commit()
        flash("Указ опубликован", "success")
    return redirect(url_for("president"))


@app.route("/president/transfer", methods=["POST"])
@role_required(ROLE_PRESIDENT)
def president_transfer():
    if not csrf_protect():
        return redirect(url_for("president"))
    db = get_db()
    user = current_user()
    username = (request.form.get("username") or "").strip()
    target = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if target is None:
        flash("Игрок не найден", "error")
        return redirect(url_for("president"))
    if target["id"] == user["id"]:
        flash("Вы уже президент", "error")
        return redirect(url_for("president"))
    # Сначала снимаем полномочия с себя, затем назначаем преемника
    db.execute("UPDATE users SET role = ? WHERE id = ?", (ROLE_PLAYER, user["id"]))
    db.execute("UPDATE users SET role = ? WHERE id = ?", (ROLE_PRESIDENT, target["id"]))
    db.commit()
    flash(f"Пост президента передан игроку {target['username']}", "success")
    return redirect(url_for("dashboard"))


# ---------- Маршруты: законы и история ----------


@app.route("/decrees")
@login_required
def decrees():
    db = get_db()
    rows = db.execute("SELECT * FROM decrees ORDER BY id DESC LIMIT 100").fetchall()
    return render_page(DECREES_TEMPLATE, active="decrees", page_title="Законы", decrees=rows)


@app.route("/ledger")
@login_required
def ledger():
    db = get_db()
    rows = db.execute("SELECT * FROM transactions ORDER BY id DESC LIMIT 200").fetchall()
    return render_page(
        LEDGER_TEMPLATE, active="ledger", page_title="История операций", transactions=rows
    )


# База создаётся при первом запуске (в том числе при импорте gunicorn)
init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
