# Imports
import json
import os
import subprocess

# Third-party imports
import pytest

# Local imports
from joybox import serverupdates

pytestmark = pytest.mark.integration


###########################################################
# Updating a real app
#
# A small web server whose version is busybox's, keeping a log of the versions its data
# has seen. In one of the two apps the newer version spoils the data and stops, as a bad
# release might. Each starts from a version of its own, as an update that worked removes the
# old image, which the other may still need when they run at once.
###########################################################

NEW = "busybox:1.37.0"
HELPER = "alpine:3.25"
GOOD = ("joyboxupdatetest-good", 18098, "busybox:1.36.1")
BAD = ("joyboxupdatetest-bad", 18099, "busybox:1.36.0")

COMPOSE = """
services:
  web:
    image: ${UPDATETEST_IMAGE}
    init: true
    ports:
      - "127.0.0.1:${PORT}:80"
    volumes:
      - data:/data
    command:
      - sh
      - -c
      - |
        busybox | head -n1 | cut -d' ' -f2 >> /data/index.html
        if [ "${COMPOSE_PROJECT_NAME}" = joyboxupdatetest-bad ] && busybox | head -n1 | grep -q v1.37; then rm -r /data/kept; exit 1; fi
        mkdir -p /data/kept && chown 1234:1234 /data/kept && exec httpd -f -p 80 -h /data
volumes:
  data:
"""


def docker(*arguments, **kwargs):
    return subprocess.run(["docker", *arguments], capture_output = True, text = True, timeout = 300, check = True, **kwargs).stdout


# Fetch a page from the app with curl, which is not held to the tests' own lack of a network
def fetch(url, accept = "*/*"):
    page = subprocess.run(["curl", "-sfL", url], capture_output = True, timeout = 30, check = False)
    if page.returncode != 0:
        raise serverupdates.UpdateError(f"{url} did not answer")
    return page.stdout


@pytest.fixture
def real_app(request, tmp_path, monkeypatch):
    name, port, old_image = request.param
    app_dir = tmp_path / "apps" / name
    app_dir.mkdir(parents = True)
    (app_dir / ".env").write_text(f"UPDATETEST_IMAGE={old_image}\nPORT={port}\n")
    (app_dir / "docker-compose.yml").write_text(COMPOSE)
    (app_dir / ".joybox-update.json").write_text(json.dumps({
        "pins": ["UPDATETEST_IMAGE"], "sources": {}, "volumes": [f"{name}_data"],
        "helper": HELPER, "url": f"http://127.0.0.1:{port}/"}))
    monkeypatch.setattr(serverupdates, "fetch", fetch)
    monkeypatch.setattr(serverupdates, "START_SECONDS", 15)
    monkeypatch.setattr(serverupdates, "STEADY_SECONDS", 3)
    monkeypatch.setattr(serverupdates, "POLL_SECONDS", 1)
    try:
        docker("compose", "up", "-d", cwd = app_dir)
        app = serverupdates.App(app_dir)
        assert app.wait_until_steady()
        yield app
    finally:
        subprocess.run(["docker", "compose", "down", "--volumes"], cwd = app_dir, timeout = 60, check = False)
        subprocess.run(["docker", "volume", "rm", "--force", f"joybox-snapshot-{name}_data"], timeout = 60, check = False)


def read_data(app):
    volume, = app.manifest["volumes"]
    owner = docker("run", "--rm", "-v", f"{volume}:/data:ro", HELPER, "stat", "-c", "%u:%g", "/data/kept").strip()
    return fetch(app.manifest["url"]).decode().split(), owner


@pytest.mark.requires_binary("docker", "curl")
@pytest.mark.skipif("JOYBOX_START_APPS" not in os.environ, reason = "downloads and starts an app")
@pytest.mark.slow
@pytest.mark.parametrize("real_app", [GOOD], indirect = True, ids = ["good"])
def test_a_real_app_moves_to_a_newer_version(real_app):
    serverupdates.update(real_app, {"UPDATETEST_IMAGE": NEW})

    assert read_data(real_app) == (["v1.36.1", "v1.37.0"], "1234:1234")
    assert real_app.read_pins() == {"UPDATETEST_IMAGE": NEW}
    assert "joybox-snapshot-joyboxupdatetest-good_data" not in docker("volume", "ls", "-q").split()


@pytest.mark.requires_binary("docker", "curl")
@pytest.mark.skipif("JOYBOX_START_APPS" not in os.environ, reason = "downloads and starts an app")
@pytest.mark.slow
@pytest.mark.parametrize("real_app", [BAD], indirect = True, ids = ["bad"])
def test_a_real_app_goes_back_with_its_data(real_app):
    with pytest.raises(serverupdates.UpdateError, match = "put back as it was"):
        serverupdates.update(real_app, {"UPDATETEST_IMAGE": NEW})

    assert read_data(real_app) == (["v1.36.0", "v1.36.0"], "1234:1234")
    assert real_app.read_pins() == {"UPDATETEST_IMAGE": "busybox:1.36.0"}
