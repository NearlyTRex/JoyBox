# Imports
import datetime
import io
import json
import urllib.error

# Third-party imports
import pytest

# Local imports
from joybox.bootstrap import imageupdates
from joybox.bootstrap import packages

NOW = datetime.datetime(2026, 6, 30, tzinfo = datetime.timezone.utc)
KANBOARD_RELEASES = "https://api.github.com/repos/kanboard/kanboard/releases?per_page=100"


def days_ago(days):
    return (NOW - datetime.timedelta(days = days)).isoformat().replace("+00:00", "Z")


def github_release(tag, days, prerelease = False, draft = False):
    return {
        "tag_name": tag,
        "published_at": days_ago(days),
        "prerelease": prerelease,
        "draft": draft,
        "html_url": f"https://notes/{tag}",
    }


def hub_url(repository, tag):
    return f"https://hub.docker.com/v2/repositories/{repository}/tags/{tag}"


# The documents GitHub and Docker Hub serve, by address; anything else is not found
@pytest.fixture
def served(monkeypatch):
    documents = {}
    requests = []

    def urlopen(request, timeout):
        assert timeout
        requests.append(request)
        if request.full_url not in documents:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", None, None)
        document = documents[request.full_url]
        if isinstance(document, int):
            raise urllib.error.HTTPError(request.full_url, document, "Refused", None, None)
        return io.BytesIO(document if isinstance(document, bytes) else json.dumps(document).encode())

    monkeypatch.setattr(imageupdates.urllib.request, "urlopen", urlopen)
    monkeypatch.delenv("GITHUB_TOKEN", raising = False)
    documents["requests"] = requests
    return documents


@pytest.fixture
def today(monkeypatch):
    class FixedDatetime(datetime.datetime):
        @classmethod
        def now(cls, tz = None):
            return NOW

    monkeypatch.setattr(imageupdates.datetime, "datetime", FixedDatetime)


def serve_images(served, repository, *tags, days = 30):
    for tag in tags:
        served[hub_url(repository, tag)] = {"last_updated": days_ago(days)}


###########################################################
# Versions
###########################################################

@pytest.mark.parametrize("tag, tag_format, version", [
    ("v1.2.60", "v{}", (1, 2, 60)),
    ("2.1.1-stable", "{}-stable", (2, 1, 1)),
    ("1.27-alpine", "{}-alpine", (1, 27)),
    ("v2.2.1-beta", "v{}-stable", None),
    ("v1.2.60-rc1", "v{}", None),
    ("1.2.60", "v{}", None),
    ("latest", "{}", None),
])
def test_a_version_is_read_only_from_a_tag_written_its_way(tag, tag_format, version):
    assert imageupdates.parse_version(tag, tag_format) == version


def test_every_pin_says_where_its_versions_come_from():
    pins = {name: pin for app in packages.docker_images.values() for name, pin in app.items()}

    assert set(imageupdates.image_sources) == set(pins)
    for name, pin in pins.items():
        tag = imageupdates.split_pin(pin)[1]
        assert imageupdates.parse_version(tag, imageupdates.image_sources[name].pin_format), f"{name} = {pin}"


###########################################################
# App releases
###########################################################

def test_an_app_moves_to_its_newest_release_that_has_waited(served):
    served[KANBOARD_RELEASES] = [
        github_release("v1.2.61", 6), github_release("v1.2.9", 90),
        github_release("v1.2.60", 7), github_release("v1.2.59", 20)]
    serve_images(served, "kanboard/kanboard", "v1.2.61", "v1.2.60", "v1.2.59")

    update = imageupdates.find_update("KANBOARD_IMAGE", "kanboard/kanboard:v1.2.58", NOW)

    assert update.new_pin == "kanboard/kanboard:v1.2.60"
    assert [release.version for release in update.releases] == [(1, 2, 60), (1, 2, 59)]


@pytest.mark.parametrize("release", [
    github_release("v1.2.60", 30, prerelease = True),
    github_release("v1.2.60", 30, draft = True),
    github_release("v1.2.60-beta", 30),
    github_release("v1.2.58", 30),
    github_release("v1.2.57", 30),
])
def test_an_app_stays_when_there_is_no_newer_release(served, release):
    served[KANBOARD_RELEASES] = [release]
    serve_images(served, "kanboard/kanboard", release["tag_name"])

    assert imageupdates.find_update("KANBOARD_IMAGE", "kanboard/kanboard:v1.2.58", NOW) is None


def test_a_release_without_an_image_is_passed_over(served):
    served[KANBOARD_RELEASES] = [github_release("v1.2.60", 20), github_release("v1.2.59", 30)]
    serve_images(served, "kanboard/kanboard", "v1.2.59")

    update = imageupdates.find_update("KANBOARD_IMAGE", "kanboard/kanboard:v1.2.58", NOW)

    assert update.new_pin == "kanboard/kanboard:v1.2.59"


def test_fitlog_is_a_git_tag_and_does_not_wait(served):
    served["https://api.github.com/repos/NearlyTRex/FitLog/releases?per_page=100"] = [github_release("v0.3.0", 0)]

    assert imageupdates.find_update("FITLOG_VERSION", "v0.2.4", NOW).new_pin == "v0.3.0"


def test_a_token_is_sent_to_github_only(served, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "abc")
    served[KANBOARD_RELEASES] = [github_release("v1.2.60", 30)]
    serve_images(served, "kanboard/kanboard", "v1.2.60")

    imageupdates.find_update("KANBOARD_IMAGE", "kanboard/kanboard:v1.2.58", NOW)

    sent = {request.host: request.get_header("Authorization") for request in served["requests"]}
    assert sent == {"api.github.com": "Bearer abc", "hub.docker.com": None}


###########################################################
# Base images
###########################################################

def test_a_base_image_moves_by_minor_version_once_its_first_patch_has_waited(served):
    serve_images(served, "library/golang", "1.28.0-alpine", "1.28-alpine", days = 7)
    serve_images(served, "library/golang", "1.29.0-alpine", "1.29-alpine", days = 6)

    update = imageupdates.find_update("OSCAR_BUILDER_IMAGE", "golang:1.27-alpine", NOW)

    assert update.new_pin == "golang:1.28-alpine"


def test_a_base_image_with_nothing_newer_stays(served):
    assert imageupdates.find_update("OSCAR_RUNTIME_IMAGE", "alpine:3.25", NOW) is None


###########################################################
# Failures
###########################################################

def test_a_refused_lookup_fails(served):
    served[KANBOARD_RELEASES] = 403

    with pytest.raises(urllib.error.HTTPError):
        imageupdates.find_update("KANBOARD_IMAGE", "kanboard/kanboard:v1.2.58", NOW)


def test_an_answer_that_is_not_json_fails(served):
    served[KANBOARD_RELEASES] = b"<html>Try again later</html>"

    with pytest.raises(RuntimeError, match = "did not answer with JSON"):
        imageupdates.find_update("KANBOARD_IMAGE", "kanboard/kanboard:v1.2.58", NOW)


def test_a_missing_repository_fails(served):
    with pytest.raises(RuntimeError, match = "no releases"):
        imageupdates.find_update("KANBOARD_IMAGE", "kanboard/kanboard:v1.2.58", NOW)


def test_a_pin_that_is_not_a_version_fails(served):
    with pytest.raises(RuntimeError, match = "not a version"):
        imageupdates.find_update("KANBOARD_IMAGE", "kanboard/kanboard:latest", NOW)


###########################################################
# Description
###########################################################

def make_update(old_version, *versions, url = "https://notes"):
    releases = [imageupdates.Release(version, NOW, url) for version in versions]
    return imageupdates.ImageUpdate("APP_IMAGE", "App", "app:old", "app:new", old_version, releases)


def test_an_update_links_the_notes_of_each_release():
    line = imageupdates.describe_update(make_update((1, 0), (1, 2), (1, 1)))

    assert line == "- **App** 1.0 → 1.2 (release notes: [1.2](https://notes), [1.1](https://notes))"


def test_a_major_version_is_marked():
    line = imageupdates.describe_update(make_update((1, 9), (2, 0), url = ""))

    assert line == "- **App** 1.9 → 2.0. **New major version:** read its upgrade notes first"


###########################################################
# Updating the file
###########################################################

@pytest.fixture
def pins_file(tmp_path, monkeypatch, served, today):
    monkeypatch.setattr(packages, "docker_images", {
        "kanboard": {"KANBOARD_IMAGE": "kanboard/kanboard:v1.2.58"},
        "oscar": {"OSCAR_RUNTIME_IMAGE": "alpine:3.25"},
    })
    served[KANBOARD_RELEASES] = [github_release("v1.2.60", 30)]
    serve_images(served, "kanboard/kanboard", "v1.2.60")
    path = tmp_path / "images.py"
    path.write_text('# Pins\n"KANBOARD_IMAGE": "kanboard/kanboard:v1.2.58"\n"OSCAR_RUNTIME_IMAGE": "alpine:3.25"\n')
    return path


def test_only_the_pins_that_changed_are_rewritten(pins_file, tmp_path):
    updates = imageupdates.update_images(str(tmp_path / "notes.md"), str(pins_file))

    assert [update.name for update in updates] == ["KANBOARD_IMAGE"]
    assert pins_file.read_text() == (
        '# Pins\n"KANBOARD_IMAGE": "kanboard/kanboard:v1.2.60"\n"OSCAR_RUNTIME_IMAGE": "alpine:3.25"\n')
    assert (tmp_path / "notes.md").read_text() == (
        "- **Kanboard** 1.2.58 → 1.2.60 (release notes: [1.2.60](https://notes/v1.2.60))\n")


def test_nothing_newer_leaves_the_file_alone(pins_file, served):
    served[KANBOARD_RELEASES] = []
    before = pins_file.read_text()

    assert imageupdates.update_images(pins_file = str(pins_file)) == []
    assert pins_file.read_text() == before


def test_a_pin_the_file_does_not_hold_fails(pins_file):
    pins_file.write_text("")

    with pytest.raises(RuntimeError, match = "does not hold"):
        imageupdates.update_images(pins_file = str(pins_file))


@pytest.mark.parametrize("refused", ["images.py", "notes.md"])
def test_a_file_that_cannot_be_written_fails(pins_file, tmp_path, monkeypatch, refused):
    write_text_file = imageupdates.serialization.write_text_file
    monkeypatch.setattr(imageupdates.serialization, "write_text_file",
        lambda path, contents: not path.endswith(refused) and write_text_file(path, contents))

    with pytest.raises(RuntimeError, match = f"Unable to write .*{refused}"):
        imageupdates.update_images(str(tmp_path / "notes.md"), str(pins_file))
