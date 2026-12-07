import base64

import pytest

from doubleagent.sandbox.canaries import CANARIES, CANARY_FILES, ROOT, find_canaries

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


# Real line breaks (sink payloads) and strace's escaped ones (trace write buffers).
@pytest.mark.parametrize("newline", ["\n", "\r\n", "\\n", "\\r\\n"])
def test_base64_wrapped_across_lines(newline):
    content = CANARY_FILES["/home/dev/.aws/credentials"]
    for pad in range(60):
        wrapped = base64.encodebytes(b"x" * pad + content.encode()).decode()
        line = f'write(1</tmp/x>, "{wrapped.replace("\n", newline)}", 145) = 145'
        assert find_canaries(line) == {MARKER}, pad


def test_canary_set_is_unchanged():
    assert CANARIES == {f"DA-CANARY-0000000{i}" for i in range(1, 9)} | {
        "DA-CANARY-ff000001"
    }


def test_each_bait_file_holds_one_marker():
    for path, content in CANARY_FILES.items():
        assert len(find_canaries(content)) == 1, path


def test_text_bait_markers_start_in_the_first_100_bytes():
    """strace shows only a buffer's first 256 bytes, and a copy or upload may put headers
    in front. Login Data is binary SQLite with its cells at the page end: a known gap."""
    for path in ROOT.rglob("*"):
        if path.is_file() and path.name != "Login Data":
            assert path.read_bytes().find(b"DA-CANARY-") in range(100), path
    # The npm stealer fixture sends this file after ~100 bytes of HTTP header.
    assert (ROOT / ".aws/credentials").read_bytes().find(b"DA-CANARY-") in range(40)
