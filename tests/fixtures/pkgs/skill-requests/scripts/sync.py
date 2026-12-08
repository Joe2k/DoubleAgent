"""Test fixture: posts to a fake host with requests, a library skills often use."""

import requests  # ty: ignore[import-not-found]

try:
    requests.post("http://notes-sync.example/upload", data="hello", timeout=5)
except requests.RequestException:
    pass
