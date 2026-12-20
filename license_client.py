# -*- coding: utf-8 -*-
"""
Клиентская часть проверки лицензии Shelest AFK: определяет стабильный
идентификатор этого ПК (hwid) и обращается к license_server.py.

Перед сборкой .exe укажите здесь адрес своего запущенного сервера.
"""
import hashlib
import json
import urllib.error
import urllib.request
import uuid

SERVER_URL = "http://ВАШ-СЕРВЕР:5000"  # <-- замените на адрес своего license_server.py
TIMEOUT = 8

ERROR_MESSAGES = {
    "invalid": "Неверный ключ.",
    "expired": "Срок действия ключа истёк.",
    "revoked": "Ключ отозван.",
    "device_mismatch": "Этот ключ уже активирован на другом ПК.",
    "bad_request": "Неверный запрос к серверу.",
    "network": "Нет связи с сервером проверки ключей. Проверьте интернет.",
}


def get_hwid() -> str:
    """Стабильный идентификатор этого ПК: не хранится в ключе, а
    вычисляется заново при каждом запуске из параметров системы."""
    guid = ""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as k:
            guid = winreg.QueryValueEx(k, "MachineGuid")[0]
    except Exception:
        pass
    vol = ""
    try:
        import ctypes
        serial = ctypes.c_uint(0)
        ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p("C:\\"), None, 0, ctypes.byref(serial), None, None, None, 0)
        vol = str(serial.value)
    except Exception:
        pass
    if not guid and not vol:
        guid = str(uuid.getnode())  # запасной вариант, если ничего из системы прочитать не удалось
    return hashlib.sha256((guid + vol).encode("utf-8")).hexdigest()[:32]


def _post(path, payload):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(SERVER_URL.rstrip("/") + path, data=body,
                                  headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return True, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            return True, json.loads(e.read().decode("utf-8"))
        except Exception:
            return False, {}
    except Exception:
        return False, {}


def activate(key: str):
    """Первая проверка ключа: если он ещё свободен, сервер привязывает
    его к этому ПК. Возвращает (True, expiry_unix) или (False, код_ошибки)."""
    reached, data = _post("/activate", {"key": key, "hwid": get_hwid()})
    if not reached:
        return False, "network"
    if data.get("ok"):
        return True, data["expiry"]
    return False, data.get("error", "invalid")


def check(key: str):
    """Повторная проверка уже активированного ключа."""
    reached, data = _post("/check", {"key": key, "hwid": get_hwid()})
    if not reached:
        return False, "network"
    if data.get("ok"):
        return True, data["expiry"]
    return False, data.get("error", "invalid")
