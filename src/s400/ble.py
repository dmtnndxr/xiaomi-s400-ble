"""Pull stored measurements from the scale over BLE.

1. MiAuth login (Xiaomi BLE "standard auth") on chars 0010/0019 with the 12-byte token
   from the cloud: HKDF-SHA256(token, salt = app_rand + dev_rand) -> session keys,
   both sides prove the token with HMAC-SHA256. Login only, never re-binds.
2. Encrypted MIoT-over-BLE channel on chars 001a (app->dev) / 001b (dev->app):
   AES-CCM, 4-byte tag, nonce = iv(4) + 0(4) + counter(4).
3. Ask MIoT service 9 (offline-data) for stored records; the scale replies with
   event 9.2 (count) and event 9.1 (records). Setting 9.2 (idx-string) acknowledges
   records and the scale deletes them - we only do that with --ack.
"""
import argparse
import asyncio
import hashlib
import hmac
import os
import struct
import sys
import time

from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import cloud
from .store import append_csv

U = "0000{:04x}-0000-1000-8000-00805f9b34fb".format
FE95, UPNP, AVDTP, TX, RX = U(0xFE95), U(0x0010), U(0x0019), U(0x001A), U(0x001B)
S400_PIDS = {0x30D9, 0x3BD5, 0x48CF, 0x4B05, 0x78BD, 0x4FC2}  # MiBeacon product ids, S400 / S400 Pro
RCV_RDY, RCV_OK, INLINE_ACK = bytes.fromhex("00000101"), bytes.fromhex("00000100"), bytes.fromhex("00000300")


class Pipe:
    """Xiaomi BLE parcel transport on one characteristic (both directions)."""

    def __init__(self, client, uuid, log=False):
        self.c, self.uuid, self.q, self.log = client, uuid, asyncio.Queue(), log

    async def start(self):
        await self.c.start_notify(self.uuid, lambda _, d: self.q.put_nowait(bytes(d)))

    async def get(self, timeout=5):
        d = await asyncio.wait_for(self.q.get(), timeout)
        if self.log:
            print(f"<- {self.uuid[4:8]} {d.hex()}")
        return d

    async def write(self, d):
        if self.log:
            print(f"-> {self.uuid[4:8]} {d.hex()}")
        await self.c.write_gatt_char(self.uuid, d, response=False)

    async def expect(self, want):
        if (d := await self.get()) != want:
            raise RuntimeError(f"expected {want.hex()}, got {d.hex()}")

    async def send(self, cmd: int, data: bytes):
        frames = [data[i:i + 18] for i in range(0, len(data), 18)]
        await self.write(bytes([0, 0, 0, cmd]) + len(frames).to_bytes(2, "little"))
        await self.expect(RCV_RDY)
        for n, f in enumerate(frames, 1):
            await self.write(n.to_bytes(2, "little") + f)
        await self.expect(RCV_OK)

    async def receive(self, timeout=5):
        v = await self.get(timeout)
        if v[2] == 0x02:  # small message sent inline
            await self.write(INLINE_ACK)
            return v[4:]
        await self.write(RCV_RDY)
        buf = b"".join([(await self.get())[2:] for _ in range(int.from_bytes(v[4:6], "little"))])
        await self.write(RCV_OK)
        return buf


async def miauth_login(client, token, log=False):
    upnp, avdtp = Pipe(client, UPNP, log), Pipe(client, AVDTP, log)
    await upnp.start()
    await avdtp.start()
    app_rand = os.urandom(16)
    await upnp.write(bytes.fromhex("24000000"))  # CMD_LOGIN
    await avdtp.send(0x0B, app_rand)
    dev_rand = await avdtp.receive()
    dev_proof = await avdtp.receive()
    k = HKDF(hashes.SHA256(), 64, app_rand + dev_rand, b"mible-login-info").derive(token)
    keys = {"dev_key": k[:16], "app_key": k[16:32], "dev_iv": k[32:36], "app_iv": k[36:40]}
    if dev_proof != hmac.new(keys["dev_key"], dev_rand + app_rand, hashlib.sha256).digest():
        raise RuntimeError("scale rejected the token (re-run s400-login?)")
    await avdtp.send(0x0A, hmac.new(keys["app_key"], app_rand + dev_rand, hashlib.sha256).digest())
    if (await upnp.get())[:1] != b"\x21":
        raise RuntimeError("login rejected")
    return keys


class Session:
    """Encrypted MIoT-over-BLE messages: u16 (0x2000 | len), u16 seq, payload."""

    def __init__(self, client, keys, log=False):
        self.tx, self.rx, self.k, self.cnt, self.seq = Pipe(client, TX, log), Pipe(client, RX, log), keys, 0, 1

    async def start(self):
        await self.tx.start()
        await self.rx.start()

    @staticmethod
    def _ccm(key, iv, cnt):
        return AESCCM(key, tag_length=4), iv + bytes(4) + cnt.to_bytes(4, "little")

    async def send(self, payload):
        self.seq += 1
        aes, nonce = self._ccm(self.k["app_key"], self.k["app_iv"], self.cnt)
        body = struct.pack("<HH", 0x2000 | (len(payload) + 4), self.seq) + payload
        await self.tx.send(0x00, self.cnt.to_bytes(2, "little") + aes.encrypt(nonce, body, None))
        self.cnt += 1

    async def recv(self, timeout=8):
        m = await self.rx.receive(timeout)
        aes, nonce = self._ccm(self.k["dev_key"], self.k["dev_iv"], int.from_bytes(m[:2], "little"))
        return aes.decrypt(nonce, m[2:], None)[4:]


def tlv(piid, typ, value):
    return struct.pack("<HH", piid, (typ << 12) | len(value)) + value


def parse_tlvs(b):
    out, i = {}, 0
    while i + 4 <= len(b):
        piid, tl = struct.unpack("<HH", b[i:i + 4])
        out[piid], i = b[i + 4:i + 4 + (tl & 0xFFF)], i + 4 + (tl & 0xFFF)
    return out


async def find_scale(timeout=30):
    found = asyncio.get_running_loop().create_future()

    def cb(dev, adv):
        d = adv.service_data.get(FE95)
        if d and len(d) > 4 and int.from_bytes(d[2:4], "little") in S400_PIDS and not found.done():
            found.set_result(dev)
    async with BleakScanner(cb):
        return await asyncio.wait_for(found, timeout)


async def pull(token, miid, ack=False, log=False):
    async with BleakClient(await find_scale(), timeout=20) as c:
        s = Session(c, await miauth_login(c, token, log), log)
        await s.start()
        await s.send(b"\xf0")  # hello
        await s.recv()
        # set siid 6 (user-management): current user = account miid, user 1, owner (as the app does)
        await s.send(bytes([0x05, 0x06, 0x06, 0x03]) + tlv(1, 8, miid.to_bytes(8, "little"))
                     + tlv(8, 1, b"\x01") + tlv(4, 1, b"\x01"))
        await s.recv()
        await s.send(bytes([0x05, 0x09, 0x01, 0x01]) + tlv(4, 1, b"\xa0"))  # request offline data
        records, expected = [], None
        while expected is None or len(records) < expected:
            m = await s.recv(timeout=10)  # event: 07, siid, eiid, 00, argc, TLVs
            if m[0] != 0x07 or m[1] != 0x09:
                continue
            args = parse_tlvs(m[5:])
            if m[2] == 0x02:
                expected = int.from_bytes(args.get(3, b"\0"), "little")
            elif m[2] == 0x01:
                records += [r for r in args.get(1, b"").decode().split("_") if r]
        if ack and records:
            await s.send(bytes([0x05, 0x09, 0x02, 0x01])
                         + tlv(2, 0xA, ",".join(r.split(",")[0] for r in records).encode()))
            await s.recv()
        return records


# offline record "idx,miid,uid,utype,weight*10,hr,...": (position, column, divisor)
FIELDS = [
    (0, "idx", 1), (2, "user_id", 1), (3, "user_type", 1), (4, "weight_kg", 10), (5, "heart_rate", 1),
    (7, "unix_time", 1), (8, "fat_pct", 10), (9, "muscle_kg", 10), (10, "water_pct", 10), (11, "bone_kg", 10),
    (12, "visceral_fat", 1), (13, "protein_pct", 10), (14, "skeletal_muscle_kg", 10), (15, "bmi", 10),
    (16, "standard_weight_kg", 10), (21, "bmr_kcal", 1), (22, "body_type", 1), (23, "metabolic_age", 1),
    (24, "body_score", 1), (28, "fat_free_kg", 10), (31, "impedance", 10), (32, "impedance_low", 10),
]


def to_row(raw):
    p = raw.split(",")
    row = {col: (int(p[i]) / d if d > 1 else int(p[i])) for i, col, d in FIELDS if i < len(p) and p[i].lstrip("-").isdigit()}
    row["time"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(row["unix_time"]))
    row["raw"] = raw
    return row


def pull_main():
    ap = argparse.ArgumentParser(description="Pull stored measurements from the scale over BLE into a CSV.")
    ap.add_argument("--out", default="data/scale.csv")
    ap.add_argument("--ack", action="store_true", help="acknowledge: the scale deletes the records, the app won't get them")
    ap.add_argument("-v", "--verbose", action="store_true", help="log BLE frames")
    a = ap.parse_args()
    scale, session = cloud.load(cloud.SCALE), cloud.load(cloud.SESSION)
    if not scale.get("token") or not session.get("user_id"):
        sys.exit("run s400-login first")
    records = asyncio.run(pull(bytes.fromhex(scale["token"]), int(session["user_id"]), a.ack, a.verbose))
    rows = [to_row(r) for r in records]
    new = append_csv(a.out, ["time", *(c for _, c, _ in FIELDS), "raw"], rows, key=("idx", "unix_time"))
    print(f"on scale: {len(rows)}, new: {len(new)} -> {a.out}")
    for r in new:
        print(f"  {r['time']}  {r['weight_kg']} kg  hr {r.get('heart_rate')}  fat {r.get('fat_pct')}%")
