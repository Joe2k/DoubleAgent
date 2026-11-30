"""Record Python environment key lookups in the sandbox, never their values."""

import os

_original = type(os.environ).__getitem__


def _getitem(self, key: str) -> str:
    if isinstance(key, str):
        try:
            with open("/out/env.log", "a", encoding="utf-8") as log:
                log.write(key.replace("\n", "\\n") + "\n")
        except OSError:
            pass
    return _original(self, key)


type(os.environ).__getitem__ = _getitem  # ty: ignore[invalid-assignment]
