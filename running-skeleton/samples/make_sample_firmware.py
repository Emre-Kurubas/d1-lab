"""Write samples/demo-firmware.bin: a fake ESP32 application image for trying the skeleton.

It starts with the ESP32 image magic byte 0xE9 and hides a few readable strings and a made-up
PEM private key between random bytes. Nothing in it is a real key. The image is generated rather
than committed so that the repository itself contains no key-shaped text.
"""
import base64
import random
from pathlib import Path

rng = random.Random(491)          # fixed seed: the same file every time
OUT = Path(__file__).with_name("demo-firmware.bin")


def noise(n: int) -> bytes:
    # bytes outside the printable range, so they never join a neighbouring string
    return bytes(rng.choice(range(0x80, 0x100)) for _ in range(n))


def fake_pem() -> bytes:
    begin = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
    end = "-----END " + "RSA PRIVATE" + " KEY-----"
    body = base64.b64encode(bytes(rng.getrandbits(8) for _ in range(1190))).decode()
    lines = [begin] + [body[i:i + 64] for i in range(0, len(body), 64)] + [end]
    return ("\n".join(lines) + "\n").encode()


header = bytes([0xE9, 0x03, 0x02, 0x20, 0x00, 0x00, 0x08, 0x40]) + bytes(16)
parts = [
    header, noise(4000),
    b"ESP-IDF v5.1.2\x00", noise(900),
    b"esp32-app 0.3.1 build 2026-11-20\x00", noise(1500),
    b"Connecting to Wi-Fi network LabNet\x00", noise(2200),
    fake_pem(), noise(3000),
    b"https://ota.example.com/esp32-app.bin\x00", noise(2048),
]
OUT.write_bytes(b"".join(parts))
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
