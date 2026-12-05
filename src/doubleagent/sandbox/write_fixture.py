"""Benign execute-phase fixture. Run inside the sandbox image."""

with open("/tmp/doubleagent-observed.txt", "wb") as output:
    output.write(b"observed\n")
