# xiaomi-s400-ble

Pull measurements (weight, heart rate, body composition, impedance) from a **Xiaomi Body Composition Scale S400** straight over Bluetooth, to CSV. No phone needed after a one-time cloud login.

Tested: Xiaomi Body Composition Scale S400, MJTZC01YM (cloud model `yunmai.scales.ms104`), firmware 2.1.1_0006, EU cloud region, macOS 15 (Apple Silicon).

## Usage

```sh
uv sync
uv run s400-login --server de   # once: Xiaomi account -> scale token (~/.config/xiaomi-s400)
uv run s400-pull                # scale -> data/scale.csv (new records only)
uv run s400-cloud               # optional: history already in Xiaomi cloud -> data/cloud.csv
```

`--server` is the region set in Xiaomi Home (`de` = Europe, `cn`, `ru`, `sg`, `us`, `i2`). If Xiaomi asks for 2FA, `s400-login` prints a URL: confirm in a browser, run again.

## How it works

The S400 stores every weighing until a client acknowledges it. Xiaomi Home connects, reads the stored records, acknowledges them and uploads them to the cloud. `s400-pull` does the same read, but **does not acknowledge** by default, so the app still syncs normally. `--ack` deletes the records from the scale; the app and the cloud never see them.

1. **Token.** Binding the scale in Xiaomi Home creates a 12-byte BLE token, stored in Xiaomi cloud (`/home/device_list`, field `token`). `s400-login` fetches it once.
2. **MiAuth login** (Xiaomi BLE "standard auth", chars `0010`/`0019`). App and scale exchange 16-byte nonces. `HKDF-SHA256(token, app_nonce + scale_nonce, "mible-login-info")` gives session keys. Each side proves it knows the token with HMAC-SHA256. This is a login with an existing binding, so nothing is re-paired.
3. **Encrypted MIoT channel** (chars `001a` app → scale, `001b` scale → app). AES-CCM with a 4-byte tag, nonce `iv ‖ 0⁴ ‖ counter`. Messages are MIoT spec operations (service/property/event TLVs).
4. **Offline data** (MIoT service 9). The app requests the data. The scale emits event 9.2 with the record count and event 9.1 with the records: comma-separated, `_`-separated between records (`idx,account,user,user_type,weight×10,hr,…,unix_time,…`). The column mapping is in [`ble.py`](src/s400/ble.py). Setting property 9.2 to `"idx,idx"` acknowledges them.

The protocol was worked out from a Bluetooth HCI capture of the official app's session. Knowing the token, the capture can be decrypted with [`tools/decrypt_btsnoop.py`](tools/decrypt_btsnoop.py).

Cloud history: `/eco/common/scale/getUserDataByPage` (RC4-encrypted MIoT API, pages of 20).

## Limits

- The scale only holds records the app hasn't synced yet. For older ones use `s400-cloud`.
- `user_type`: 1 is the account owner, 2 or more are other household members.
- Unofficial, reverse-engineered APIs. Firmware or cloud changes may break them. Use only with your own devices and account.

## Credits

[miauth](https://github.com/dnandha/miauth) (MiAuth handshake), [xiaomi-s400](https://github.com/jonathanmullerr/xiaomi-s400) (cloud history endpoint), [Xiaomi-cloud-tokens-extractor](https://github.com/PiotrMachowski/Xiaomi-cloud-tokens-extractor) (cloud login).
