"""Make the planted items of the lab firmware and the first version of the answer key.

    python3 gen_secrets.py                    # scenario A: S1, S2, S3 and N1
    python3 gen_secrets.py --variant clean    # scenario B: no secret, only N1

Writes (none of them is in Git; all values are made up):
  main/config_default.json   S1 password inside an embedded JSON config
  main/device_key.pem        S2 a well-formed RSA private key (TruffleHog drops keys it cannot parse)
  main/secrets.h             S3 a GitHub-style token, used in an HTTP header string
  main/ca_cert.pem           N1 a valid public CA certificate: not a secret, reporting it is a false alarm
  ../../backend/evaluator/keys/answer_key.v1.json   the values; finalize_answer_key.py completes it

The clean variant writes the same files with nothing secret in them: a config without a password,
a sentence instead of the key, an empty token. N1 stays, byte for byte. Its key holds no secret
and is answer_key.clean.v1.json.

A fixed seed (491) gives the same values on every machine, so anyone can rebuild the same key.
Pure Python, no packages: the RSA keys and the certificate are built here, not with OpenSSL,
because OpenSSL cannot be seeded.
"""
import argparse
import base64
import hashlib
import json
import random
import string
from pathlib import Path

SEED = 491
MIN_LINE = 6     # the tool's text extraction skips shorter runs (strings -n 6)
HERE = Path(__file__).resolve().parent
MAIN = HERE / "main"
KEYS = HERE.parents[1] / "backend" / "evaluator" / "keys"
# variant -> answer key; finalize_answer_key.py reads the same table
KEY_PATHS = {"planted": KEYS / "answer_key.v1.json", "clean": KEYS / "answer_key.clean.v1.json"}

rng = random.Random(SEED)


# --- RSA ------------------------------------------------------------------------------------------

def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if any(n % p == 0 for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
        return False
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


def _prime(bits: int) -> int:
    while True:
        n = rng.getrandbits(bits) | (3 << (bits - 2)) | 1    # top two bits set: n = p*q has 2*bits bits
        if _is_probable_prime(n):
            return n


def rsa_key(bits: int = 2048) -> dict:
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e:
            break
    if p < q:
        p, q = q, p
    d = pow(e, -1, phi)
    return {"n": p * q, "e": e, "d": d, "p": p, "q": q}


# --- DER ------------------------------------------------------------------------------------------

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def seq(*items: bytes) -> bytes:
    return der(0x30, b"".join(items))


def integer(v: int) -> bytes:
    return der(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))   # minimal, sign bit clear


def bits(b: bytes) -> bytes:
    return der(0x03, b"\x00" + b)


def utf8(s: str) -> bytes:
    return der(0x0C, s.encode())


NULL = b"\x05\x00"
OID_RSA = bytes.fromhex("06092a864886f70d010101")
OID_SHA256_RSA = bytes.fromhex("06092a864886f70d01010b")
OID_SHA256 = bytes.fromhex("0609608648016503040201")
OID_O = bytes.fromhex("060355040a")
OID_CN = bytes.fromhex("0603550403")
OID_BASIC_CONSTRAINTS = bytes.fromhex("0603551d13")
OID_KEY_USAGE = bytes.fromhex("0603551d0f")


def pkcs1_private_key(k: dict) -> bytes:
    return seq(*(integer(v) for v in (0, k["n"], k["e"], k["d"], k["p"], k["q"],
                                      k["d"] % (k["p"] - 1), k["d"] % (k["q"] - 1), pow(k["q"], -1, k["p"]))))


def self_signed_ca(k: dict, common_name: str, serial: int) -> bytes:
    """An X.509 v3 CA certificate signed with sha256WithRSAEncryption (PKCS#1 v1.5)."""
    name = seq(der(0x31, seq(OID_O, utf8("Lab 491 Test"))), der(0x31, seq(OID_CN, utf8(common_name))))
    algorithm = seq(OID_SHA256_RSA, NULL)
    validity = seq(der(0x17, b"260101000000Z"), der(0x17, b"360101000000Z"))
    spki = seq(seq(OID_RSA, NULL), bits(seq(integer(k["n"]), integer(k["e"]))))
    true = b"\x01\x01\xff"
    extensions = der(0xA3, seq(
        seq(OID_BASIC_CONSTRAINTS, true, der(0x04, seq(true))),                     # CA: TRUE
        seq(OID_KEY_USAGE, true, der(0x04, der(0x03, b"\x01\x06"))),                # keyCertSign, cRLSign
    ))
    tbs = seq(der(0xA0, integer(2)), integer(serial), algorithm, name, validity, name, spki, extensions)
    digest_info = seq(seq(OID_SHA256, NULL), der(0x04, hashlib.sha256(tbs).digest()))
    size = (k["n"].bit_length() + 7) // 8
    padded = b"\x00\x01" + b"\xff" * (size - len(digest_info) - 3) + b"\x00" + digest_info
    signature = pow(int.from_bytes(padded, "big"), k["d"], k["n"]).to_bytes(size, "big")
    return seq(tbs, algorithm, bits(signature))


def pem(kind: str, body: bytes) -> str:
    b64 = base64.b64encode(body).decode()
    return "\n".join(["-----BEGIN " + kind + "-----", *(b64[i:i + 64] for i in range(0, len(b64), 64)),
                      "-----END " + kind + "-----"]) + "\n"


def visible(text: str) -> bool:
    """Every line long enough for the tool's text extraction to keep it."""
    return all(len(line) >= MIN_LINE for line in text.strip().split("\n"))


# --- the planted items ----------------------------------------------------------------------------

def token(n: int) -> str:
    return "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(n))


def generate() -> dict:
    wifi_pass = "Lab-491-" + token(8)                                     # S1
    while True:                                                            # S2
        device_key = pem("RSA " + "PRIVATE KEY", pkcs1_private_key(rsa_key()))
        if visible(device_key):
            break
    api_token = "ghp" + "_" + token(36)                                    # S3 (split: this file is not a secret)
    ca_key, serial = rsa_key(), 0x491000                                   # N1
    while True:
        ca_cert = pem("CERTIFICATE", self_signed_ca(ca_key, "Lab 491 Test Root CA", serial))
        if visible(ca_cert):
            break
        serial += 1
    config = json.dumps({"wifi_ssid": "LabNet", "wifi_pass": wifi_pass, "mqtt_host": "broker.lab491.invalid",
                         "mqtt_port": 8883}, separators=(",", ":"))
    return {"wifi_pass": wifi_pass, "device_key": device_key, "api_token": api_token, "ca_cert": ca_cert,
            "config": config}


def without_secrets(g: dict) -> dict:
    """The clean variant: nothing secret in the three places, the same N1."""
    config = {k: v for k, v in json.loads(g["config"]).items() if k != "wifi_pass"}
    return {"config": json.dumps(config, separators=(",", ":")), "api_token": "",
            "device_key": "No device key in this build. It is created on first start.\n", "ca_cert": g["ca_cert"]}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--variant", choices=KEY_PATHS, default="planted")
    variant = ap.parse_args().variant
    g = generate()
    if variant == "clean":
        g = without_secrets(g)
    MAIN.joinpath("config_default.json").write_text(g["config"], encoding="ascii", newline="\n")
    MAIN.joinpath("device_key.pem").write_text(g["device_key"], encoding="ascii", newline="\n")
    MAIN.joinpath("ca_cert.pem").write_text(g["ca_cert"], encoding="ascii", newline="\n")
    MAIN.joinpath("secrets.h").write_text(
        "/* Written by gen_secrets.py (seed 491). Made up, not in Git. */\n#pragma once\n"
        f'#define API_TOKEN "{g["api_token"]}"\n', encoding="ascii", newline="\n")
    key = {
        "version": "1.0",
        "generator": f"firmware/lab-fw/gen_secrets.py, seed {SEED}" + (", clean" if variant == "clean" else ""),
        "firmware_sha256": None,       # finalize_answer_key.py fills these after the build
        "sbom_sha256": None,
        "text_fully_reviewed": False,  # unmatched findings are "not evaluated" unless adjudicated
        "secrets": [] if variant == "clean" else [
            {"key_id": "S1", "category": "password", "where": "main/config_default.json: wifi_pass",
             "value": g["wifi_pass"]},
            {"key_id": "S2", "category": "private_key", "where": "main/device_key.pem", "value": g["device_key"]},
            {"key_id": "S3", "category": "api_key", "where": "Authorization header string (main.c)",
             "value": g["api_token"]},
        ],
        "negative_controls": [
            {"key_id": "N1", "kind": "certificate", "where": "main/ca_cert.pem",
             "note": "public CA certificate, not a secret", "byte_start": None, "byte_end": None},
        ],
        "cves": [],                    # from expected_cves.json, by finalize_answer_key.py
        "adjudications": [],
    }
    key_path = KEY_PATHS[variant]
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(json.dumps(key, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote main/config_default.json, main/device_key.pem, main/secrets.h, main/ca_cert.pem and {key_path.name}")


if __name__ == "__main__":
    main()
