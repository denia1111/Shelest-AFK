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
         created bigint not null,
           hours double precision
       );
       alter table licenses enable row level security;

   Если таблица уже есть, вместо этого выполните файл 1_obnovlenie.sql.
   expiry = 0 значит "ещё не активирован": срок hours пойдёт с первой активации.

2. В Supabase: Project Settings -> API. Оттуда возьмите:
   - "Project URL"            -> это будет переменная SUPABASE_URL
   - "service_role" ключ      -> это будет переменная SUPABASE_KEY
     (это секретный ключ с полным доступом - НЕ anon/public ключ!)

3. Придумайте свой длинный случайный пароль администратора - это будет
   переменная ADMIN_SECRET (им вы защищаете выдачу и отзыв ключей).
   Ещё нужна переменная SIGN_KEY: запустите make_keys.py в папке программы
   и вставьте содержимое файла SIGN_KEY.txt.

4. В Vercel: Project Settings -> Environment Variables - добавьте туда все
   три переменные (SUPABASE_URL, SUPABASE_KEY, ADMIN_SECRET). Так секреты
   не попадают в GitHub и видны только самому серверу.

5. Для уведомлений в Telegram добавьте там же переменную BOT_TOKEN: тот же
   токен, что в secrets.env у бота. Без неё всё остальное работает как раньше.

====================================================================
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.request

from flask import Flask, jsonify, request

SUPABASE_URL = os.environ.get("SUPABASE_URL", "")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "")
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "")

BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()  # для уведомлений
SIGN_KEY = os.environ.get("SIGN_KEY", "")  # закрытый ключ подписи из make_keys.py

MAX_BATCH = 500  # сколько ключей можно создать одним запросом
KEY_RE = re.compile(r"[0-9A-Z]{4}(-[0-9A-Z]{4}){3}")

app = Flask(__name__)


class DbError(Exception):
    """Supabase не ответил или вернул ошибку."""


@app.errorhandler(DbError)
def db_error(e):
    # "network" программа понимает как временный сбой и не закрывается у покупателя
    app.logger.error("supabase: %s", e)
    return jsonify(ok=False, error="network"), 503


def is_admin(data):
    return bool(ADMIN_SECRET) and hmac.compare_digest(
        str(data.get("admin_secret") or "").encode(), ADMIN_SECRET.encode())


def body():
    data = request.get_json(force=True, silent=True)
    return data if isinstance(data, dict) else {}


def sign(message):
    """Подпись RSA (PKCS#1 v1.5, SHA-256). Без SIGN_KEY возвращает None:
    старые версии программы продолжают работать, новые такой ответ не примут."""
    try:
        n, d = (int(x, 16) for x in SIGN_KEY.strip().split(":"))
    except ValueError:
        return None
    size = (n.bit_length() + 7) // 8
    digest = bytes.fromhex("3031300d060960864801650304020105000420") \
        + hashlib.sha256(message.encode("utf-8")).digest()
    m = int.from_bytes(b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest, "big")
    r = secrets.randbelow(n - 2) + 2  # ослепление: время подписи не выдаёт ключ
    s = pow(m * pow(r, 65537, n) % n, d, n) * pow(r, -1, n) % n
    return s.to_bytes(size, "big").hex()


def granted(path, data, key, hwid, expiry):
    """Успешный ответ программе, с подписью."""
    now = int(time.time())
    nonce = str(data.get("nonce") or "")[:64]
    message = "|".join(["v1", path, key, hwid, nonce, str(expiry), str(now)])
    return jsonify(ok=True, expiry=expiry, server_time=now, sig=sign(message))


def clean_key(data):
    """Ключ в правильном виде или пустая строка."""
    key = str(data.get("key") or "").strip().upper()
    return key if KEY_RE.fullmatch(key) else ""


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
        return json.loads(raw) if raw else []
    except urllib.error.HTTPError as e:
        raise DbError("%s %s" % (e.code, e.read()[:300])) from e
    except (OSError, ValueError) as e:
        raise DbError(repr(e)) from e


def find_key(key):
    if not key:
        return None
    rows = sb("GET", "licenses?key=eq.%s" % key)
    return rows[0] if rows else None


def new_key_string():
    return "-".join(secrets.token_hex(2).upper() for _ in range(4))


@app.post("/generate")
def generate():
    data = body()
    if not is_admin(data):
        return jsonify(ok=False, error="forbidden"), 403
    try:
        hours = float(data.get("hours", 24))
        count = int(data.get("count", 1))
        if not 0 < hours <= 10_000_000 or not 1 <= count <= MAX_BATCH:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        return jsonify(ok=False, error="bad_hours"), 400

    # expiry = 0: срок не идёт, пока ключ не активируют в программе
    keys, now = [new_key_string() for _ in range(count)], int(time.time())
    sb("POST", "licenses", [{"key": k, "hwid": None, "expiry": 0, "hours": hours,
                             "revoked": False, "created": now} for k in keys])
    return jsonify(ok=True, key=keys[0], keys=keys, hours=hours)


@app.post("/revoke")
def revoke():
    data = body()
    if not is_admin(data):
        return jsonify(ok=False, error="forbidden"), 403
    key = clean_key(data)
    rows = sb("PATCH", "licenses?key=eq.%s" % key, {"revoked": True}) if key else []
    if not rows:
        return jsonify(ok=False, error="invalid")  # такого ключа нет в базе
    return jsonify(ok=True, changed=len(rows))


@app.post("/unbind")
def unbind():
    """Снимает привязку ключа к ПК, не отзывая и не продлевая его -
    пригодится, если человек переустановил Windows или сменил компьютер."""
    data = body()
    if not is_admin(data):
        return jsonify(ok=False, error="forbidden"), 403
    key = clean_key(data)
    rows = sb("PATCH", "licenses?key=eq.%s" % key, {"hwid": None}) if key else []
    if not rows:
        return jsonify(ok=False, error="invalid")
    return jsonify(ok=True, changed=len(rows))


@app.post("/list")
def list_keys():
    data = body()
    if not is_admin(data):
        return jsonify(ok=False, error="forbidden"), 403
    rows = []
    while True:  # Supabase отдаёт не больше 1000 строк за раз
        part = sb("GET", "licenses?order=created.desc,key&limit=1000&offset=%d" % len(rows))
        rows += part
        if len(part) < 1000:
            break
    return jsonify(ok=True, keys=rows)


@app.post("/activate")
def activate():
    """Первая активация привязывает ключ к ПК и запускает срок. Программа зовёт
    этот маршрут при каждом старте, но срок запускается только один раз: пока
    expiry = 0. После /unbind он не начинается заново."""
    data = body()
    key = clean_key(data)
    hwid = str(data.get("hwid") or "").strip()
    if not hwid or not data.get("key"):
        return jsonify(ok=False, error="bad_request"), 400

    row = find_key(key)
    if row is None:
        return jsonify(ok=False, error="invalid")
    if row["revoked"]:
        return jsonify(ok=False, error="revoked")
    if row["expiry"] == 0:
        # условие expiry=eq.0 в самом запросе: из двух одновременных активаций сработает одна
        sb("PATCH", "licenses?key=eq.%s&expiry=eq.0&revoked=is.false" % key,
           {"hwid": hwid, "expiry": int(time.time() + row["hours"] * 3600)})
        row = find_key(key)
    if time.time() > row["expiry"]:
        return jsonify(ok=False, error="expired")
    if row["hwid"] is None:
        sb("PATCH", "licenses?key=eq.%s&hwid=is.null" % key, {"hwid": hwid})
        row = find_key(key)
    if row["hwid"] != hwid:
        return jsonify(ok=False, error="device_mismatch")
    return granted("/activate", data, key, hwid, row["expiry"])


@app.post("/check")
def check():
    """Повторная проверка уже активированного ключа (вызывается при каждом
    запуске программы и периодически во время её работы)."""
    data = body()
    key = clean_key(data)
    hwid = str(data.get("hwid") or "").strip()

    row = find_key(key)
    if row is None:
        return jsonify(ok=False, error="invalid")
    if row["revoked"]:
        return jsonify(ok=False, error="revoked")
    if row["expiry"] == 0:
        return jsonify(ok=False, error="invalid")  # ещё не активирован
    if row["hwid"] != hwid:
        return jsonify(ok=False, error="device_mismatch")
    if time.time() > row["expiry"]:
        return jsonify(ok=False, error="expired")
    return granted("/check", data, key, hwid, row["expiry"])


def tg_chat(code):
    """Код из бота: "<id чата>-<подпись>". Подделать его для чужого чата без токена нельзя."""
    m = re.fullmatch(r"(\d{1,20})-([0-9a-f]{20})", str(code or "").strip().lower())
    if not m:
        return 0
    good = hmac.new(BOT_TOKEN.encode(), b"notify:" + m[1].encode(), hashlib.sha256).hexdigest()[:20]
    return int(m[1]) if hmac.compare_digest(good, m[2]) else 0


def tg_send(chat, text):
    """Пустая строка, если отправлено, иначе код ошибки для программы."""
    req = urllib.request.Request("https://api.telegram.org/bot%s/sendMessage" % BOT_TOKEN,
                                 json.dumps({"chat_id": chat, "text": text, "parse_mode": "HTML"}).encode(),
                                 {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=6):
            return ""
    except urllib.error.HTTPError as e:
        app.logger.error("telegram: %s", e.code)
        return "tg_blocked" if e.code in (400, 403) else "tg_off" if e.code in (401, 404) else "network"
    except OSError:
        return "network"


def amount(data, name):
    try:
        return "{:,}".format(max(0, min(10 ** 12, int(data.get(name) or 0)))).replace(",", " ")
    except (TypeError, ValueError, OverflowError):
        return "0"


@app.post("/notify")
def notify():
    """Сообщение о сборе. Текст составляет сервер: программа присылает только числа."""
    data = body()
    if not BOT_TOKEN:
        return jsonify(ok=False, error="tg_off")
    chat = tg_chat(data.get("code"))
    if not chat:
        return jsonify(ok=False, error="bad_code")
    row = find_key(clean_key(data))
    if row is None or row["revoked"] or row["expiry"] == 0:
        return jsonify(ok=False, error="invalid")
    if row["hwid"] != str(data.get("hwid") or "").strip():
        return jsonify(ok=False, error="device_mismatch")
    if time.time() > row["expiry"]:
        return jsonify(ok=False, error="expired")
    if data.get("kind") == "lap":
        text = ("🌿 <b>Урожай собран</b>\n\n💰 За круг: <b>+%s</b>\n🪴 Собрано столов: %s\n"
                "📅 За сегодня: <b>%s</b>\n🔁 Кругов за запуск: %s") % tuple(
                    amount(data, k) for k in ("earned", "beds", "today", "laps"))
    else:
        text = "🔔 Уведомления подключены. Напишу после каждого сбора."
    err = tg_send(chat, text)
    return jsonify(ok=False, error=err) if err else jsonify(ok=True)


@app.get("/")
def index():
    return jsonify(ok=True, service="Shelest AFK license server",
                   signing=sign("test") is not None)
