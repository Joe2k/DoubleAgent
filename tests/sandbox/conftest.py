import pytest

from doubleagent.sandbox import runner


@pytest.fixture(autouse=True)
def built_image(request, monkeypatch):
    """Without podman, runs are made by one stand-in image."""
    if request.node.get_closest_marker("podman") is None:
        monkeypatch.setattr(runner, "_image_key", lambda: "test-image")
