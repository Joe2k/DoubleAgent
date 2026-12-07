# GuardDog baseline image. Scans run with --network none (see eval/baselines.py).
FROM docker.io/library/python:3.12-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends unzip \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir guarddog
# Pin guarddog to the version this image first builds with, and note it in DEVLOG.md.
USER 1000:1000
# The root filesystem is read-only at scan time; baselines.py sets HOME=/tmp (tmpfs).
