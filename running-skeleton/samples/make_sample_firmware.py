"""Write samples/demo-firmware.bin: a fake ESP32 application image for trying the tool.

It starts with the ESP32 image magic byte 0xE9 and hides, between random bytes, the planted
secrets of the MVP architecture doc (Table 3), the way real IoT firmware carries them:

  S1 password     inside an embedded JSON config:  {"wifi_ssid":"LabNet","wifi_pass":"..."}
  S2 private_key  an embedded PEM private key
  S3 api_key      inside an HTTP header string:     Authorization: Bearer ghp_...
  N1 (no secret)  an embedded public certificate; reporting it is a false alarm

Nothing in it is a real secret. The image is generated rather than committed so that the
repository itself contains no key-shaped text. A fixed seed gives the same file every time.
"""
import base64
import random
import string
from pathlib import Path

rng = random.Random(491)
OUT = Path(__file__).with_name("demo-firmware.bin")


def noise(n: int) -> bytes:
    # bytes outside the printable range, so they never join a neighbouring string
    return bytes(rng.choice(range(0x80, 0x100)) for _ in range(n))


def _probable_prime(bits: int) -> int:
    while True:
        n = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)) and _miller_rabin(n):
            return n


def _miller_rabin(n: int, rounds: int = 32) -> bool:
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 2), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _der_int(v: int) -> bytes:
    body = v.to_bytes(v.bit_length() // 8 + 1, "big")   # one extra byte keeps the sign bit clear
    body = body.lstrip(b"\x00") or b"\x00"
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + _der_len(len(body)) + body


def _der_len(n: int) -> bytes:
    return bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def rsa_private_key_der(bits: int = 2048) -> bytes:
    """A well-formed PKCS#1 RSAPrivateKey. Detectors that parse keys (TruffleHog) drop random
    base64, so the planted key must be a real, if made-up and useless, RSA key."""
    e = 65537
    while True:
        p, q = _probable_prime(bits // 2), _probable_prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e:
            break
    n, d = p * q, pow(e, -1, phi)
    fields = [0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)]
    body = b"".join(_der_int(v) for v in fields)
    return b"\x30" + _der_len(len(body)) + body


def pem_block(kind: str, der: bytes) -> bytes:
    body = base64.b64encode(der).decode()
    begin, end = "-----BEGIN " + kind + "-----", "-----END " + kind + "-----"
    return ("\n".join([begin] + [body[i:i + 64] for i in range(0, len(body), 64)] + [end]) + "\n").encode()


def token(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


wifi_pass = "Lab-491-" + token(8)                     # S1
github_token = "ghp" + "_" + token(36)                # S3, split so this file is not itself flagged

header = bytes([0xE9, 0x03, 0x02, 0x20, 0x00, 0x00, 0x08, 0x40]) + bytes(16)
parts = [
    header, noise(4000),
    b"ESP-IDF v5.1.2\x00", noise(900),
    b"esp32-app 0.3.1 build 2026-11-20\x00", noise(1500),
    b"Connecting to Wi-Fi network %s\x00", noise(700),
    ('{"wifi_ssid":"LabNet","wifi_pass":"' + wifi_pass + '","mqtt_host":"broker.lab.local"}').encode() + b"\x00",
    noise(2200),
    pem_block("RSA " + "PRIVATE KEY", rsa_private_key_der()), noise(3000),                       # S2
    b"POST /api/v1/telemetry HTTP/1.1\x00", noise(400),
    ("Authorization: Bearer " + github_token).encode() + b"\x00", noise(1800),
    pem_block("CERTIFICATE", bytes(rng.getrandbits(8) for _ in range(900))), noise(2500),                                  # N1
    b"https://ota.example.com/esp32-app.bin\x00", noise(2048),
]
OUT.write_bytes(b"".join(parts))
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
