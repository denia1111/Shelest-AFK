# -*- coding: utf-8 -*-
"""
Сервер лицензий Shelest AFK для хостинга на Vercel, с хранением ключей в Supabase.

На Vercel файлы между запросами НЕ сохраняются (каждый вызов может обработать
новый временный экземпляр), поэтому вместо sqlite-файла ключи хранятся в
таблице Supabase - это обычная облачная база данных, доступная всегда.

====================== НАСТРОЙКА (один раз) ======================

1. Создайте бесплатный проект на supabase.com.
   В разделе "SQL Editor" выполните:

       create table licenses (
         key text primary key,
         hwid text,
         expiry bigint not null,
         revoked boolean not null default false,
         created bigint not null
       );

2. В Supabase: Project Settings -> API. Оттуда возьмите:
   - "Project URL"            -> это будет переменная SUPABASE_URL
   - "service_role" ключ      -> это будет переменная SUPABASE_KEY
     (это секретный ключ с полным доступом - НЕ anon/public ключ!)

3. Придумайте свой длинный случайный пароль администратора - это будет
   переменная ADMIN_SECRET (им вы защищаете выдачу и отзыв ключей).

4. В Vercel: Project Settings -> Environment Variables - добавьте туда все
   три переменные (SUPABASE_URL, SUPABASE_KEY, ADMIN_SECRET). Так секреты
   не попадают в GitHub и видны только самому серверу.

====================================================================
"""
import json
import os
import secrets
import time
import urllib.error
import urllib.request

from flask import Flask, jsonify, request

SUPABASE_URL = os.environ.get("SUPABASE_URL", "")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "")
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "")

app = Flask(__name__)


def sb(method, path, body=None):
    """Один запрос к Supabase REST API (PostgREST)."""
    url = SUPABASE_URL.rstrip("/") + "/rest/v1/" + path
    headers = {
        "apikey": SUPABASE_KEY,
        "Authorization": "Bearer " + SUPABASE_KEY,
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
    return json.loads(raw) if raw else []


def find_key(key):
    rows = sb("GET", "licenses?key=eq.%s" % key)
    return rows[0] if rows else None


def new_key_string():
    return "-".join(secrets.token_hex(2).upper() for _ in range(4))


@app.post("/generate")
def generate():
    data = request.get_json(force=True, silent=True) or {}
    if not ADMIN_SECRET or data.get("admin_secret") != ADMIN_SECRET:
        return jsonify(ok=False, error="forbidden"), 403
    try:
        hours = float(data.get("hours", 24))
        if hours <= 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify(ok=False, error="bad_hours"), 400

    key = new_key_string()
    expiry = int(time.time() + hours * 3600)
    sb("POST", "licenses", {"key": key, "hwid": None, "expiry": expiry,
                            "revoked": False, "created": int(time.time())})
    return jsonify(ok=True, key=key, expiry=expiry)


@app.post("/revoke")
def revoke():
    data = request.get_json(force=True, silent=True) or {}
    if not ADMIN_SECRET or data.get("admin_secret") != ADMIN_SECRET:
        return jsonify(ok=False, error="forbidden"), 403
    key = (data.get("key") or "").strip().upper()
    rows = sb("PATCH", "licenses?key=eq.%s" % key, {"revoked": True})
    if not rows:
        return jsonify(ok=False, error="invalid")  # такого ключа нет в базе
    return jsonify(ok=True, changed=len(rows))


@app.post("/unbind")
def unbind():
    """Снимает привязку ключа к ПК, не отзывая и не продлевая его -
    пригодится, если человек переустановил Windows или сменил компьютер."""
    data = request.get_json(force=True, silent=True) or {}
    if not ADMIN_SECRET or data.get("admin_secret") != ADMIN_SECRET:
        return jsonify(ok=False, error="forbidden"), 403
    key = (data.get("key") or "").strip().upper()
    rows = sb("PATCH", "licenses?key=eq.%s" % key, {"hwid": None})
    if not rows:
        return jsonify(ok=False, error="invalid")
    return jsonify(ok=True, changed=len(rows))


@app.post("/list")
def list_keys():
    data = request.get_json(force=True, silent=True) or {}
    if not ADMIN_SECRET or data.get("admin_secret") != ADMIN_SECRET:
        return jsonify(ok=False, error="forbidden"), 403
    rows = sb("GET", "licenses?order=created.desc")
    return jsonify(ok=True, keys=rows)


@app.post("/activate")
def activate():
    """Первая проверка ключа на ПК: если ключ ещё ни к чему не привязан,
    привязывает его к этому hwid. Если уже привязан к другому - отказ."""
    data = request.get_json(force=True, silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    hwid = (data.get("hwid") or "").strip()
    if not key or not hwid:
        return jsonify(ok=False, error="bad_request"), 400

    row = find_key(key)
    if row is None:
        return jsonify(ok=False, error="invalid")
    if row["revoked"]:
        return jsonify(ok=False, error="revoked")
    if time.time() > row["expiry"]:
        return jsonify(ok=False, error="expired")
    if row["hwid"] is None:
        sb("PATCH", "licenses?key=eq.%s" % key, {"hwid": hwid})
    elif row["hwid"] != hwid:
        return jsonify(ok=False, error="device_mismatch")
    return jsonify(ok=True, expiry=row["expiry"], server_time=int(time.time()))


@app.post("/check")
def check():
    """Повторная проверка уже активированного ключа (вызывается при каждом
    запуске программы и периодически во время её работы)."""
    data = request.get_json(force=True, silent=True) or {}
    key = (data.get("key") or "").strip().upper()
    hwid = (data.get("hwid") or "").strip()

    row = find_key(key)
    if row is None:
        return jsonify(ok=False, error="invalid")
    if row["revoked"]:
        return jsonify(ok=False, error="revoked")
    if row["hwid"] != hwid:
        return jsonify(ok=False, error="device_mismatch")
    if time.time() > row["expiry"]:
        return jsonify(ok=False, error="expired")
    return jsonify(ok=True, expiry=row["expiry"], server_time=int(time.time()))


@app.get("/")
def index():
    return jsonify(ok=True, service="Shelest AFK license server")


@app.get("/debug-env")
def debug_env():
    """ВРЕМЕННЫЙ маршрут для отладки переменных окружения - не показывает
    сами значения, только видит ли их сервер и их длину. Удалите этот
    маршрут (или весь файл app.py замените на версию без него), когда
    разберётесь с проблемой - не стоит оставлять его в рабочем проекте."""
    return jsonify(
        admin_secret_set=bool(ADMIN_SECRET),
        admin_secret_length=len(ADMIN_SECRET),
        supabase_url_set=bool(SUPABASE_URL),
        supabase_key_set=bool(SUPABASE_KEY),
    )
