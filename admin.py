# -*- coding: utf-8 -*-
"""
Консольный инструмент администратора для license_server.py.
НЕ отправляйте этот файл никому - он работает только с вашим admin_secret.

Использование:
  python admin.py generate <URL_сервера> <admin_secret> <часы>
  python admin.py revoke   <URL_сервера> <admin_secret> <ключ>
  python admin.py unbind   <URL_сервера> <admin_secret> <ключ>

Примеры:
  python admin.py generate http://123.45.67.89:5000 MOY-SECRET 24
  python admin.py revoke   http://123.45.67.89:5000 MOY-SECRET AAAA-BBBB-CCCC-DDDD
  python admin.py unbind   http://123.45.67.89:5000 MOY-SECRET AAAA-BBBB-CCCC-DDDD
"""
import json
import sys
import urllib.request


def call(url, path, payload):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url.rstrip("/") + path, data=body,
                                  headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        return {"ok": False, "error": str(e)}


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return
    cmd, url, secret = sys.argv[1], sys.argv[2], sys.argv[3]

    if cmd == "generate":
        hours = float(sys.argv[4]) if len(sys.argv) > 4 else 24
        res = call(url, "/generate", {"admin_secret": secret, "hours": hours})
        print("Ключ:", res["key"]) if res.get("ok") else print("Ошибка:", res.get("error"))
    elif cmd == "revoke":
        res = call(url, "/revoke", {"admin_secret": secret, "key": sys.argv[4]})
        print("Готово") if res.get("ok") else print("Ошибка:", res.get("error"))
    elif cmd == "unbind":
        res = call(url, "/unbind", {"admin_secret": secret, "key": sys.argv[4]})
        print("Готово") if res.get("ok") else print("Ошибка:", res.get("error"))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
