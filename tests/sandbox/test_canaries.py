import base64

import pytest

from doubleagent.sandbox.canaries import CANARIES, find_canaries

MARKER = min(CANARIES)


@pytest.mark.parametrize("encode", [base64.b64encode, base64.b32encode])
@pytest.mark.parametrize("prefix", ["", "a", "ab", "key=", "akey=", "abkey="])
@pytest.mark.parametrize("suffix", ["", "&x=1"])
def test_encoded_canary_found_at_any_offset(encode, prefix, suffix):
    payload = encode(f"{prefix}{MARKER}{suffix}".encode()).decode()
    assert find_canaries(f"POST /c body={payload}") == {MARKER}


@pytest.mark.parametrize("glue", ["", "x", "xy", "xyz", "token"])
def test_encoded_run_starting_mid_word(glue):
    for encode in (base64.urlsafe_b64encode, base64.b32encode):
        payload = encode(f"\xff\xfe{MARKER}".encode()).decode()
        assert find_canaries(glue + payload) == {MARKER}


def test_plain_and_hex_any_case():
    assert find_canaries(f"x{MARKER}y") == {MARKER}
    assert find_canaries(MARKER.encode().hex().upper()) == {MARKER}


def test_no_false_positive():
    benign = "GET / HTTP/1.1 Host: example.com " + base64.b64encode(b"x" * 64).decode()
    assert find_canaries(benign) == set()
