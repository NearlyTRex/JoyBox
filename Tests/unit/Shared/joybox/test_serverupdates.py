# Imports
import datetime
import hashlib
import json
import runpy
import subprocess
import urllib.error
import urllib.parse

# Third-party imports
import pytest

# Local imports
from joybox.bootstrap import packages
from joybox import serverupdates
from joybox import serialization


###########################################################
# Versions
###########################################################

def test_the_real_pins_are_all_read():
    pins = {name: pin for app in packages.docker_images.values() for name, pin in app.items()}

    assert serverupdates.parse_pins(serialization.read_text_file(packages.images.__file__)) == pins
    assert all(serverupdates.split_version(pin) for pin in pins.values())


@pytest.mark.parametrize("pin, other, newer", [
    ("app:v1.10.0", "app:v1.9.9", True),
    ("app:v1.9.9", "app:v1.10.0", False),
    ("app:1.2.0", "app:1.2.0", False),
    ("other:1.3.0", "app:1.2.0", False),
    ("app:1.3.0-beta", "app:1.2.0", False),
    ("", "app:1.2.0", False),
])
def test_only_a_later_version_of_the_same_thing_is_newer(pin, other, newer):
    assert serverupdates.is_newer(pin, other) is newer


###########################################################
# A server
#
# Stands in for docker: what each volume holds, what each app runs, and which images
# work. Starting an app writes the version it starts at into its data, as a real one
# migrates its database.
###########################################################

OLD, NEW = "demo:1.0.0", "demo:1.1.0"
SOURCE = b"how the app is set up"
NOW = datetime.datetime.now(datetime.timezone.utc)


class Server:
    def __init__(self, home):
        self.home = home
        self.app_dir = home / "apps" / "demo"
        self.app_dir.mkdir(parents = True)
        (home / ".local/share/joybox").mkdir(parents = True)
        self.write_manifest()
        (self.app_dir / ".env").write_text(f"DEMO_PASS='a=b'\nDEMO_IMAGE={OLD}\n")
        self.volumes = {"demo_data": "written by 1.0.0"}
        self.images = {OLD: "id-1.0.0"}
        self.created = {"id-1.0.0": NOW}
        self.running = "id-1.0.0"
        self.is_built = False
        self.broken = set()
        self.failing = {}
        self.commands = []
        self.backup_result = "success"
        self.pins = {"DEMO_IMAGE": NEW}
        self.source = SOURCE
        self.time = 1000.0

    def write_manifest(self, **changes):
        (self.app_dir / ".joybox-update.json").write_text(json.dumps({
            "pins": ["DEMO_IMAGE", "GONE_IMAGE"], "sources": {"installer_demo.py": hashlib.sha256(SOURCE).hexdigest()},
            "volumes": ["demo_data"], "helper": "alpine:3.25", "url": "http://127.0.0.1:1/", **changes}))

    def env_image(self, name = ".env"):
        return serverupdates.parse_env((self.app_dir / name).read_text())["DEMO_IMAGE"]

    # The docker commands, by what they start with
    def answer(self, command):
        env_name = command[3] if "--env-file" in command else ""
        action = " ".join(command[4:6] if env_name else command[1:3])
        if action.startswith(("pull", "build ")) and env_name:
            image = self.env_image(env_name)
            if action.startswith("pull") != self.is_built:
                self.images[image] = f"id-{image.split(':')[1]}" + ("-rebuilt" if self.is_built else "")
                self.created[self.images[image]] = NOW
        elif action == "stop":
            self.running = None
        elif action == "up -d":
            self.running = self.images[self.env_image()]
            self.volumes["demo_data"] += f", then {self.running}"
        elif action == "run --rm":
            source, destination = [command[index + 1].split(":")[0] for index, word in enumerate(command) if word == "-v"]
            self.volumes[destination] = self.volumes[source]
        elif action == "volume rm":
            self.volumes.pop(command[-1], None)
        elif action == "image tag":
            self.images[command[4]] = command[3]
        elif action == "config --format":
            return json.dumps({"services": {"demo": {"build": {}} if self.is_built else {}}})
        elif action == "image inspect":
            return "\n".join(self.created[image].isoformat() for image in command[5:])
        elif action == "ps -aq":
            return "container"
        elif action == "inspect --format":
            return self.inspect(command[3])
        return ""

    def inspect(self, template):
        if "State" in template:
            return f"running {'unhealthy' if self.running in self.broken else 'healthy'} container 0" if self.running else "exited healthy container 0"
        image = self.running or "id-1.0.0"
        return image if template == "{{.Image}}" else f"{self.env_image()} {image}"

    def run(self, command, **kwargs):
        line = " ".join(command)
        self.commands.append(line)
        for fragment, error in self.failing.items():
            if fragment in line:
                if isinstance(error, Exception):
                    raise error
                return subprocess.CompletedProcess(command, 1, "", error)
        output = self.backup_result if command[0] == "systemctl" else self.answer(command)
        return subprocess.CompletedProcess(command, 0, output + "\n", "")

    def fetch(self, url, accept = "*/*"):
        address = urllib.parse.urlsplit(url)
        if address.hostname == "api.github.com":
            return b"abc123\n"
        if address.hostname == "127.0.0.1":
            return b""
        assert address.hostname == "raw.githubusercontent.com"
        assert address.path.startswith("/NearlyTRex/JoyBox/abc123/")
        if url.endswith("images.py"):
            return "".join(f'    "{name}": "{pin}",\n' for name, pin in self.pins.items()).encode()
        return self.source

    def waiting(self):
        return (self.home / serverupdates.WAITING_FILE).read_text()

    def ran(self, fragment):
        return any(fragment in line for line in self.commands)

    def leftovers(self):
        return {path.name for path in self.app_dir.iterdir()} - {".env", ".joybox-update.json"}


@pytest.fixture
def server(tmp_path, monkeypatch):
    world = Server(tmp_path)

    def sleep(seconds):
        world.time += seconds
    monkeypatch.setattr(serverupdates.subprocess, "run", world.run)
    monkeypatch.setattr(serverupdates, "fetch", world.fetch)
    monkeypatch.setattr(serverupdates.time, "sleep", sleep)
    monkeypatch.setattr(serverupdates.time, "monotonic", lambda: world.time)
    return world


# Run the updates, which must report that something went wrong
def fail(server):
    with pytest.raises(serverupdates.UpdateError) as failure:
        serverupdates.main(server.home)
    return str(failure.value)


###########################################################
# Updating
###########################################################

def test_an_app_moves_to_the_merged_version(server):
    serverupdates.main(server.home)

    assert server.running == "id-1.1.0"
    assert (server.app_dir / ".env").read_text() == f"DEMO_PASS='a=b'\nDEMO_IMAGE={NEW}\n"
    assert (server.app_dir / ".env").stat().st_mode & 0o777 == 0o600
    assert server.volumes == {"demo_data": "written by 1.0.0, then id-1.1.0"}
    assert server.ran("docker image rm id-1.0.0")
    assert server.leftovers() == set()
    assert server.waiting() == ""


def test_an_app_on_the_merged_version_is_left_running(server):
    server.pins = {"DEMO_IMAGE": OLD}

    serverupdates.main(server.home)
    assert not server.ran("stop")


def test_an_older_merged_version_is_not_gone_back_to(server):
    server.pins = {"DEMO_IMAGE": "demo:0.9.0"}

    serverupdates.main(server.home)
    assert not server.ran("stop")
    assert server.waiting() == ""


def test_a_version_that_does_not_work_is_undone_with_its_data(server):
    server.broken = {"id-1.1.0"}

    fail(server)

    assert server.running == "id-1.0.0"
    assert server.env_image() == OLD
    assert server.volumes == {"demo_data": "written by 1.0.0, then id-1.0.0"}
    assert server.leftovers() == {".joybox-update-failed.json"}
    assert "failed" in server.waiting()
    assert not server.ran("docker image prune")


def test_a_version_that_failed_is_not_tried_again_the_next_night(server, monkeypatch):
    server.broken = {"id-1.1.0"}
    fail(server)
    server.commands.clear()

    serverupdates.main(server.home)
    assert not server.ran("stop")
    assert f"{NEW}: it did not work when tried" in server.waiting()

    server.broken = set()
    monkeypatch.setattr(serverupdates, "RETRY_DAYS", 0)
    serverupdates.main(server.home)
    assert server.running == "id-1.1.0"
    assert server.leftovers() == set()


def test_an_image_that_cannot_be_had_leaves_the_app_running(server):
    server.failing = {"pull --ignore-buildable": "no such image"}

    fail(server)
    assert not server.ran("stop")
    assert server.env_image() == OLD


def test_an_app_whose_data_cannot_be_copied_is_started_again(server):
    server.failing = {"docker run": subprocess.TimeoutExpired("docker", 1)}

    fail(server)
    assert server.running == "id-1.0.0"
    assert server.volumes["demo_data"].startswith("written by 1.0.0")


def test_an_app_that_no_longer_works_at_all_keeps_the_copy_of_its_data(server, caplog):
    server.broken = {"id-1.1.0"}
    start = server.answer

    def break_on_start(command):
        if "--force-recreate" in command:
            server.broken.add("id-1.0.0")
        return start(command)
    server.answer = break_on_start

    fail(server)
    assert server.volumes["joybox-snapshot-demo_data"] == "written by 1.0.0"
    assert "joybox-snapshot-demo_data" in caplog.text


def test_an_app_that_was_not_working_beforehand_is_left_alone(server):
    server.running = None

    fail(server)
    assert not server.ran("stop")


def test_an_app_that_keeps_restarting_does_not_count_as_working(server, monkeypatch):
    restarts = iter(range(10000))
    look = server.inspect
    monkeypatch.setattr(server, "inspect", lambda template: look(template).replace(
        "container 0", f"container {next(restarts)}"))

    fail(server)
    assert server.env_image() == OLD


def test_an_app_whose_page_does_not_answer_does_not_count_as_working(server, monkeypatch):
    def fetch(url, accept = "*/*"):
        if urllib.parse.urlsplit(url).hostname == "127.0.0.1" and server.running == "id-1.1.0":
            raise serverupdates.UpdateError("no answer")
        return server.fetch(url, accept)
    monkeypatch.setattr(serverupdates, "fetch", fetch)

    fail(server)
    assert server.running == "id-1.0.0"


def test_tidying_up_is_not_worth_failing_for(server):
    server.failing = {"image rm": "still in use"}

    serverupdates.main(server.home)
    assert server.running == "id-1.1.0"


###########################################################
# Versions that wait
###########################################################

@pytest.mark.parametrize("pin, reason", [
    ("demo:2.0.0", "new major version"),
    ("elsewhere:1.1.0", "comes from somewhere else"),
])
def test_a_version_that_needs_a_person_waits(server, pin, reason):
    server.pins = {"DEMO_IMAGE": pin}

    serverupdates.main(server.home)
    assert not server.ran("stop")
    assert reason in server.waiting()


def test_a_version_merged_with_changes_to_the_app_waits(server):
    server.source = b"with a new setting"

    serverupdates.main(server.home)
    assert not server.ran("stop")
    assert "needs a deploy" in server.waiting()


###########################################################
# Images built on the server
###########################################################

def test_an_image_built_here_is_built_again_each_week(server):
    server.is_built = True
    server.pins = {"DEMO_IMAGE": OLD}

    serverupdates.main(server.home)
    assert not server.ran("build --pull")

    server.created["id-1.0.0"] -= datetime.timedelta(days = 8)
    serverupdates.main(server.home)
    assert server.running == "id-1.0.0-rebuilt"


def test_a_rebuild_that_does_not_work_goes_back_to_the_old_image(server):
    server.is_built = True
    server.pins = {"DEMO_IMAGE": OLD}
    server.created["id-1.0.0"] -= datetime.timedelta(days = 8)
    server.broken = {"id-1.0.0-rebuilt"}

    fail(server)
    assert server.running == server.images[OLD] == "id-1.0.0"

    serverupdates.main(server.home)
    assert "a rebuild: it did not work" in server.waiting()


###########################################################
# Runs that were cut short
###########################################################

@pytest.fixture
def interrupted(server):
    server.images[NEW] = "id-1.1.0"
    server.volumes = {"demo_data": "half migrated", "joybox-snapshot-demo_data": "written by 1.0.0"}
    (server.app_dir / ".env.previous").write_text(f"DEMO_IMAGE={OLD}\n")
    (server.app_dir / ".env").write_text(f"DEMO_IMAGE={NEW}\n")
    (server.app_dir / ".joybox-undo.json").write_text(json.dumps({"images": {OLD: "id-1.0.0"}, "has_data": True}))
    server.pins = {"DEMO_IMAGE": OLD}
    return server


def test_an_app_left_stopped_by_a_power_cut_is_put_back(interrupted):
    interrupted.running = None

    serverupdates.main(interrupted.home)
    assert interrupted.running == "id-1.0.0"
    assert interrupted.volumes == {"demo_data": "written by 1.0.0, then id-1.0.0"}
    assert interrupted.leftovers() == set()


def test_an_app_that_has_been_in_use_since_keeps_its_new_data(interrupted):
    interrupted.running = "id-1.1.0"

    serverupdates.main(interrupted.home)
    assert interrupted.running == "id-1.1.0"
    assert interrupted.volumes == {"demo_data": "half migrated"}
    assert interrupted.leftovers() == set()


###########################################################
# Runs that do not start
###########################################################

def test_nothing_is_updated_after_a_failed_backup(server):
    server.backup_result = "exit-code"

    assert "last backup failed" in fail(server)
    assert not server.ran("docker")


def test_nothing_is_updated_without_the_merged_versions(server):
    server.pins = {}

    fail(server)
    assert not server.ran("docker")


def test_an_app_without_containers_is_not_working(server, monkeypatch):
    monkeypatch.setattr(server, "answer", lambda command: "")

    assert serverupdates.App(server.app_dir).look() is None


def test_a_page_is_fetched_as_a_plain_client(monkeypatch):
    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def read(self):
            return b"page"

    def urlopen(request, timeout):
        requests.append(request)
        if request.full_url.endswith("missing"):
            raise urllib.error.URLError("refused")
        return Response()
    monkeypatch.setattr(serverupdates.urllib.request, "urlopen", urlopen)

    assert serverupdates.fetch("http://server/page") == b"page"
    assert requests[0].get_header("User-agent") == "server-updates"
    assert serverupdates.answers("http://server/page")
    assert not serverupdates.answers("http://server/missing")


def test_the_file_runs_by_itself(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, 1, "", "no systemd"))

    with pytest.raises(Exception, match = "no systemd"):
        runpy.run_path(serverupdates.__file__, run_name = "__main__")
