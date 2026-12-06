"""Xiaomi cloud (unofficial MIoT API used by the Xiaomi Home app).

Used for: login, reading the scale's BLE token, exporting history already in the cloud.
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import random
import string
import sys
import time
import urllib.parse
from pathlib import Path

import requests

from .store import append_csv

CONF = Path.home() / ".config" / "xiaomi-s400"
SESSION, SCALE, CLOUD_STATE = CONF / "session.json", CONF / "scale.json", CONF / "cloud_state.json"
HISTORY_PATH = "/eco/common/scale/getUserDataByPage"


def load(path):
    return json.loads(path.read_text()) if path.exists() else {}


def save(path, obj):
    CONF.mkdir(parents=True, exist_ok=True)
    CONF.chmod(0o700)
    path.write_text(json.dumps(obj, indent=2))
    path.chmod(0o600)


def _rand(n):
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


def _rc4(key: bytes, data: bytes) -> bytes:
    """RC4 with the first 1024 keystream bytes dropped (MIoT 'ENCRYPT-RC4')."""
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) % 256
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for n in range(1024 + len(data)):
        i = (i + 1) % 256
        j = (j + s[i]) % 256
        s[i], s[j] = s[j], s[i]
        if n >= 1024:
            out.append(data[n - 1024] ^ s[(s[i] + s[j]) % 256])
    return bytes(out)


class AuthError(Exception):
    pass


class Cloud:
    def __init__(self, server=None):
        s = load(SESSION)
        self.server = server or s.get("server", "de")
        same = s.get("server") == self.server
        # device_id is kept across runs: after 2FA in a browser Xiaomi trusts it
        self.device_id = s.get("device_id") or _rand(16).lower()
        self.agent = s.get("agent") or f"Android-7.1.1-1.0.0-ONEPLUS A3010-136-{_rand(13).upper()} APP/xiaomi.smarthome APPV/62830"
        self.user_id = s.get("user_id") if same else None
        self.ssecurity = s.get("ssecurity") if same else None
        self.service_token = s.get("service_token") if same else None
        self.http = requests.Session()

    def _persist(self):
        save(SESSION, {k: getattr(self, k) for k in ("server", "device_id", "agent", "user_id", "ssecurity", "service_token")})

    def login(self, user, password):
        parse = lambda r: json.loads(r.text.replace("&&&START&&&", "", 1))
        self.http.cookies.update({"sdkVersion": "accountsdk-18.8.15", "deviceId": self.device_id})
        h = {"User-Agent": self.agent, "Content-Type": "application/x-www-form-urlencoded"}
        sign = parse(self.http.get("https://account.xiaomi.com/pass/serviceLogin?sid=xiaomiio&_json=true", headers=h)).get("_sign", "")
        j = parse(self.http.post("https://account.xiaomi.com/pass/serviceLoginAuth2", headers=h, data={
            "sid": "xiaomiio", "hash": hashlib.md5(password.encode()).hexdigest().upper(),
            "callback": "https://sts.api.io.mi.com/sts", "qs": "%3Fsid%3Dxiaomiio%26_json%3Dtrue",
            "user": user, "_sign": sign, "_json": "true"}))
        if j.get("notificationUrl"):
            self._persist()
            raise AuthError(f"2FA required: open this URL, confirm, trust the device, run again:\n{j['notificationUrl']}")
        if not j.get("ssecurity"):
            raise AuthError(f"login failed: code={j.get('code')} {j.get('desc', '')}")
        self.user_id, self.ssecurity = str(j["userId"]), j["ssecurity"]
        sig = base64.b64encode(hashlib.sha1(f"nonce={j['nonce']}&{self.ssecurity}".encode()).digest()).decode()
        r = self.http.get(j["location"] + "&clientSign=" + urllib.parse.quote(sig), headers={"User-Agent": self.agent})
        self.service_token = r.cookies.get("serviceToken") or self.http.cookies.get("serviceToken")
        if not self.service_token:
            raise AuthError("no serviceToken")
        self._persist()

    def api(self, path, params, headers=None):
        if not self.service_token:
            raise AuthError("not logged in: run s400-login")
        host = "api.io.mi.com" if self.server == "cn" else f"{self.server}.api.io.mi.com"
        nonce = base64.b64encode(os.urandom(8) + int(time.time() / 60).to_bytes(4, "big")).decode()
        snonce = base64.b64encode(hashlib.sha256(base64.b64decode(self.ssecurity) + base64.b64decode(nonce)).digest()).decode()
        key = base64.b64decode(snonce)
        sign = lambda p: base64.b64encode(hashlib.sha1(
            "&".join(["POST", path, *(f"{k}={v}" for k, v in p.items()), snonce]).encode()).digest()).decode()
        p = {"data": json.dumps(params, separators=(",", ":"))}
        p["rc4_hash__"] = sign(p)
        p = {k: base64.b64encode(_rc4(key, v.encode())).decode() for k, v in p.items()}
        p.update(signature=sign(p), ssecurity=self.ssecurity, _nonce=nonce)
        r = self.http.post(f"https://{host}/app{path}", data=p, timeout=30, headers={
            "User-Agent": self.agent, "Accept-Encoding": "identity",
            "x-xiaomi-protocal-flag-cli": "PROTOCAL-HTTP2", "MIOT-ENCRYPT-ALGORITHM": "ENCRYPT-RC4", **(headers or {}),
        }, cookies={"userId": str(self.user_id), "serviceToken": self.service_token,
                    "yetAnotherServiceToken": self.service_token, "locale": "en_GB"})
        if r.status_code in (401, 403):
            raise AuthError("session expired: run s400-login")
        r.raise_for_status()
        try:
            res = json.loads(_rc4(key, base64.b64decode(r.text)))
        except Exception:
            res = r.json()
        if res.get("code") in (-3, -6, 401, 403):
            raise AuthError("session expired: run s400-login")
        return res

    def devices(self):
        res = self.api("/home/device_list", {"getVirtualModel": True, "getHuamiDevices": 1})
        return (res.get("result") or {}).get("list") or []


def login_main():
    ap = argparse.ArgumentParser(description="Log into Xiaomi cloud and save the scale's BLE token.")
    ap.add_argument("--server", default="de", help="cloud region as in Xiaomi Home: de (EU), cn, ru, sg, us, i2")
    a = ap.parse_args()
    c = Cloud(a.server)
    try:
        c.login(input("Xiaomi account: ").strip(), getpass.getpass())
    except AuthError as e:
        sys.exit(str(e))
    scales = [d for d in c.devices() if (d.get("model") or "").startswith("yunmai.scales.")]
    if not scales:
        sys.exit("No Xiaomi scale in this account/region (check --server).")
    d = scales[0]
    save(SCALE, {k: d.get(k) for k in ("did", "model", "name", "mac", "token")})
    print(f"Saved {d.get('name')} ({d.get('model')}) to {SCALE}")


# cloud field -> CSV column
CLOUD_FIELDS = {
    "weight": "weight_kg", "bmi": "bmi", "heartRate": "heart_rate", "bfp": "fat_pct", "bfm": "fat_kg",
    "bwp": "water_pct", "slm": "muscle_kg", "smm": "skeletal_muscle_kg", "bmc": "bone_kg", "pm": "protein_pct",
    "vfl": "visceral_fat", "bmr": "bmr_kcal", "ma": "metabolic_age", "sbc": "body_score", "bt": "body_type",
    "ffm": "fat_free_kg", "swt": "standard_weight_kg", "bodyRes": "impedance", "bodyRes2": "impedance_low",
}


def history_main():
    ap = argparse.ArgumentParser(description="Append new measurements from Xiaomi cloud to a CSV.")
    ap.add_argument("--out", default="data/cloud.csv")
    a = ap.parse_args()
    c, model = Cloud(), load(SCALE).get("model", "yunmai.scales.ms104")
    since = load(CLOUD_STATE).get("last_ms", 0)
    rows, begin = [], int(time.time() * 1000)
    while True:  # pages of 20, newest first
        page = c.api(HISTORY_PATH, {"endTime": 1, "beginTime": begin, "model": model, "uid": str(c.user_id),
                                    "did": 0, "accountId": 0}, {"MIOT-REQUEST-MODEL": model}).get("result") or []
        rows += [r for r in page if r["createTime"] > since]
        oldest = min((r["createTime"] for r in page), default=0)
        if len(page) < 20 or oldest <= since:
            break
        begin = oldest - 1
    out = []
    for r in sorted(rows, key=lambda r: r["createTime"]):
        body = json.loads(r.get("data") or "{}")
        row = {"time": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(r["createTime"] / 1000)),
               "unix_time": r["createTime"] // 1000, "user_type": body.get("userType")}
        row.update({col: body.get(k, "") for k, col in CLOUD_FIELDS.items()})
        out.append(row)
    new = append_csv(a.out, ["time", "unix_time", "user_type", *CLOUD_FIELDS.values()], out, key=("unix_time",))
    if rows:
        save(CLOUD_STATE, {"last_ms": max(r["createTime"] for r in rows)})
    print(f"new: {len(new)} -> {a.out}")
