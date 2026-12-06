"""Decrypt a Xiaomi Home <-> scale BLE session from an Android btsnoop_hci.log.

Session keys follow from the token (s400-login) plus both login nonces, which travel
in clear on char 0019. Prints the plaintext MIoT messages. Usage:
    uv run tools/decrypt_btsnoop.py btsnoop_hci.log
"""
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from s400 import cloud


def att_writes_and_notifies(path):
    """Yield (direction, value_handle, value) for ATT write-cmd/req and notifications (H4 btsnoop)."""
    b, o, frag = open(path, "rb").read(), 16, {}
    while o + 24 <= len(b):
        _, n, flags, _, _ = struct.unpack(">IIIIq", b[o:o + 24])
        d, o = b[o + 24:o + 24 + n], o + 24 + n
        if not d or d[0] != 2:  # ACL only
            continue
        h, ln = struct.unpack("<HH", d[1:5])
        key = (h & 0xFFF, flags & 1)
        frag[key] = (frag.get(key, b"") if (h >> 12) & 3 == 1 else b"") + d[5:5 + ln]
        l2 = frag[key]
        if len(l2) < 4 or len(l2) - 4 < struct.unpack("<H", l2[:2])[0] or l2[2:4] != b"\x04\x00":
            continue
        att = l2[4:4 + struct.unpack("<H", l2[:2])[0]]
        if att[0] in (0x52, 0x12, 0x1B):
            yield ("<-" if flags & 1 else "->"), int.from_bytes(att[1:3], "little"), att[3:]


def main(path):
    token = bytes.fromhex(cloud.load(cloud.SCALE)["token"])
    rand = remote = keys = None
    bufs = {}
    for d, h, v in att_writes_and_notifies(path):
        if v[:2] == b"\x01\x00" and len(v) == 18 and d == "->" and not keys:
            rand = v[2:]                                    # app login nonce
        elif v[:4] == b"\x00\x00\x02\x0d":
            remote = v[4:]                                  # scale login nonce
            k = HKDF(hashes.SHA256(), 64, rand + remote, b"mible-login-info").derive(token)
            keys = {"->": (k[16:32], k[36:40]), "<-": (k[:16], k[32:36])}
            continue
        if not keys or len(v) < 4 or v[2] == 0x01 or v == bytes.fromhex("00000300"):
            continue
        if v[2] == 0x02 and v[3] == 0x00:                  # inline message
            msg = v[4:]
        elif v[:4] == b"\x00\x00\x00\x00":                  # parcel header
            bufs[(d, h)] = [int.from_bytes(v[4:6], "little"), 0, b""]
            continue
        elif (d, h) in bufs and int.from_bytes(v[:2], "little") == bufs[(d, h)][1] + 1:
            st = bufs[(d, h)]
            st[1], st[2] = st[1] + 1, st[2] + v[2:]
            if st[1] < st[0]:
                continue
            msg = bufs.pop((d, h))[2]
        else:
            continue
        key, iv = keys[d]
        cnt = int.from_bytes(msg[:2], "little")
        try:
            pt = AESCCM(key, tag_length=4).decrypt(iv + bytes(4) + cnt.to_bytes(4, "little"), msg[2:], None)
            print(d, pt[4:].hex(" "))
        except Exception:
            pass


if __name__ == "__main__":
    main(sys.argv[1])
