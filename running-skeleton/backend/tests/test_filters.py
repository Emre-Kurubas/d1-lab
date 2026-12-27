"""The noise filter and rule set 0.3: what real firmware showed (firmware/real/README.md)."""
import pytest

from app.detectors import custom, filters
from app.detectors.common import Hit, locate, make_hit
from app.extraction import extract_text, read_source_map
from conftest import CERT, PASSWORD, PEM, PEM_KIND, firmware

BEGIN, END = "-----BEGIN ", "-----END "
KEY = "PRIVATE KEY-----"
# the strings Mbed TLS's PEM parser leaves in every image that links it, in the order of a real image
PARSER_STRINGS = [f"{END}RSA {KEY}", f"{BEGIN}RSA {KEY}", f"{END}EC {KEY}", f"{BEGIN}EC {KEY}", f"{END}{KEY}",
                  f"{BEGIN}{KEY}", f"{END}ENCRYPTED {KEY}", f"{BEGIN}ENCRYPTED {KEY}"]
MIXED = "Lab491" + "xTest"


def scan(tmp_path, *strings) -> tuple[list[Hit], int]:
    text_path, _ = extract_text(firmware(*strings), tmp_path)
    return filters.clean(custom.scan(text_path))


# --- private keys ---------------------------------------------------------------------------------

def test_pem_parser_strings_are_not_keys_and_are_counted_as_ignored(tmp_path):
    hits, ignored = scan(tmp_path, *PARSER_STRINGS)
    assert hits == [] and ignored == 4


def test_empty_pem_block_is_not_a_key(tmp_path):
    assert scan(tmp_path, f"{BEGIN}{PEM_KIND}-----\n{END}{PEM_KIND}-----") == ([], 1)


def test_real_key_after_parser_strings_is_found_exactly(tmp_path):
    """Before: the block started at the parser's BEGIN string and swallowed the text up to the real END."""
    hits, ignored = scan(tmp_path, *PARSER_STRINGS, "some other text", PEM, CERT)
    assert [h.value for h in hits] == [PEM] and ignored == 4


def test_key_data_without_an_end_line_is_reported_but_not_isolated(tmp_path):
    [hit], ignored = scan(tmp_path, PEM.rsplit("\n", 1)[0])
    assert hit.value is None and hit.category == "private_key" and ignored == 0


def test_key_in_a_json_string_with_escaped_line_breaks_is_found(tmp_path):
    escaped = PEM.replace("\n", "\\n")
    hits, _ = scan(tmp_path, '{"privateKey":"' + escaped + '"}')
    assert [h.value for h in hits] == [escaped]


def test_encrypted_key_with_pem_headers_is_a_key(tmp_path):
    first, rest = PEM.split("\n", 1)
    block = "\n".join([first, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00112233", rest])
    hits, _ = scan(tmp_path, block)
    assert [h.value for h in hits] == [block]


def test_shortest_real_key_ed25519_is_a_key(tmp_path):
    block = f"{BEGIN}{KEY}\n{'QUJD' * 16}\n{END}{KEY}"
    hits, _ = scan(tmp_path, block)
    assert [h.value for h in hits] == [block]


def test_gitleaks_value_that_starts_at_a_parser_string_is_cut_to_the_key(tmp_path):
    """Gitleaks matches from the first BEGIN. The cut value has the key's fingerprint and location."""
    strings = [f"{BEGIN}ENCRYPTED {KEY}", "some other text", PEM]
    image = firmware(*strings)
    text_path, _ = extract_text(image, tmp_path)
    lines = text_path.read_text(encoding="ascii").splitlines()
    [hit], ignored = filters.clean([make_hit("gitleaks", "private-key", "\n".join(lines), 1, len(lines))])
    locate(hit, lines, read_source_map(tmp_path))
    assert hit.value == PEM and ignored == 0
    assert image[hit.byte_start:hit.byte_end].decode() == PEM


def test_gitleaks_and_trufflehog_hits_go_through_the_same_filter():
    empty = f"{BEGIN}EC {KEY}\n{END}{KEY}"
    assert filters.clean([make_hit("gitleaks", "private-key", empty, 1, 2)]) == ([], 1)
    [kept], ignored = filters.clean([make_hit("trufflehog", "PrivateKey", PEM + "\n", 1)])
    assert kept.value == PEM and ignored == 0


# --- passwords ------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, rule, value", [
    ('{"wifi_pass":"' + PASSWORD + '"}', "CS-PWD-01", PASSWORD),
    ('{"mqtt_password": "' + PASSWORD + '"}', "CS-PWD-01", PASSWORD),
    ('{"mqttPassword":"' + PASSWORD + '"}', "CS-PWD-01", PASSWORD),
    ('{"sta.psk":"' + PASSWORD + '"}', "CS-PWD-01", PASSWORD),
    ('{"wifi_pass2":"' + PASSWORD + '"}', "CS-PWD-01", PASSWORD),
    ('{"password":"ad' + 'min"}', "CS-PWD-01", "ad" + "min"),          # short, weak: still a password
    ("host=a;password=" + PASSWORD + ";x=1", "CS-PWD-02", PASSWORD),
    ("mqtt_password=" + PASSWORD, "CS-PWD-02", PASSWORD),
    ('WIFI_PASS="' + PASSWORD + '"', "CS-PWD-02", PASSWORD),
    ("password: " + MIXED, "CS-PWD-03", MIXED),
    ("  wifi_password: " + MIXED, "CS-PWD-03", MIXED),
    ("mqtt://device:" + PASSWORD + "@broker.lab.example:1883", "CS-URL-01", PASSWORD),
    ("https://admin:" + PASSWORD + "@ota.lab.example/fw.bin", "CS-URL-01", PASSWORD),
])
def test_password_forms_that_are_found(tmp_path, text, rule, value):
    hits, _ = scan(tmp_path, text)
    assert [(h.rule_id, h.value, h.category) for h in hits] == [(rule, value, "password")]


@pytest.mark.parametrize("text", [
    "usage: password=<your-password>",
    "password=${WIFI_PASSWORD}",
    "password={{wifi_password}}",
    '{"wifi_pass":"********"}',
    '{"wifi_pass":"your_password"}',
    '{"password":"null"}',
    "Received settings: SSID=%s, password=%s",
    "connecting, password=%-32s.",
    "Password: %s",
    "pass: 0x%08x",
    "Password: incorrect",
    "password: too short, 8 characters needed",
    "if(password==undefined)return",
    "url+='&password='+encodeURIComponent(p)",
    "password=document.getElementById('p').value",
    "password=getPassword()",
    '{"bypass":"enabled"}',
    "compass=northwest",
    "mqtt://user:password@host",
    "http://%s:%s@%s/",
    "http://192.168.4.1:80/setup",
])
def test_text_that_is_not_a_password(tmp_path, text):
    assert scan(tmp_path, text)[0] == []


def test_placeholders_are_counted_not_dropped_silently(tmp_path):
    assert scan(tmp_path, "usage: password=<your-password>") == ([], 1)


@pytest.mark.parametrize("value", ["000000", "changeme", "%5dK!x9", "x1x1x1", "<abc", "yours3cret!"])
def test_weak_or_odd_passwords_are_not_placeholders(value):
    assert not filters.is_placeholder(value)


def test_trufflehog_url_login_is_reduced_to_its_password_so_it_merges():
    [hit], _ = filters.clean([make_hit("trufflehog", "URI", "https://admin:" + PASSWORD + "@ota.lab.example", 1)])
    assert hit.value == PASSWORD and hit.category == "password"


def test_long_line_is_scanned_quickly(tmp_path):
    """A web page in one line must not make a rule slow (each prefix has a length limit)."""
    import time
    start = time.monotonic()
    scan(tmp_path, "a-b.c_" * 60_000, "your" * 60_000, BEGIN + PEM_KIND + "-----" + "\\n" * 60_000)
    assert time.monotonic() - start < 5
