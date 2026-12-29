# Imports
import dataclasses
import datetime
import os
import re
import urllib.error
import urllib.parse
import urllib.request

# Local imports
from joybox import logger
from joybox import serialization
from joybox.bootstrap import packages

# Days a release waits, so one that is broken or compromised can be caught first
WAIT_DAYS = 7

# Seconds to wait for GitHub or Docker Hub to answer
REQUEST_TIMEOUT_SECONDS = 30

# Where the pins are written down
PINS_FILE = os.path.join(os.path.dirname(os.path.realpath(packages.__file__)), "images.py")

# Where one app's releases are listed on GitHub, and how its version is written in a release's
# tag and in the pin
@dataclasses.dataclass(frozen = True)
class AppSource:
    label: str
    repository: str
    release_format: str = "v{}"
    pin_format: str = "v{}"
    wait_days: int = WAIT_DAYS

# A base image from Docker Hub pinned to a minor version, which gets its fixes on a rebuild
@dataclasses.dataclass(frozen = True)
class BaseSource:
    label: str
    pin_format: str = "{}"

# One version that can be moved to
@dataclasses.dataclass(frozen = True)
class Release:
    version: tuple
    date: datetime.datetime
    url: str = ""

# A pin to change, with the releases it takes in, newest first
@dataclasses.dataclass(frozen = True)
class ImageUpdate:
    name: str
    label: str
    old_pin: str
    new_pin: str
    old_version: tuple
    releases: list

# Where each pin's versions come from
image_sources = {
    "BACKUP_HELPER_IMAGE": BaseSource("Backup helper's Alpine"),
    "AUDIOBOOKSHELF_IMAGE": AppSource("Audiobookshelf", "audiobookshelf/audiobookshelf", pin_format = "{}"),
    "FILEBROWSER_IMAGE": AppSource("FileBrowser", "gtsteffaniak/filebrowser",
        release_format = "v{}-stable", pin_format = "{}-stable"),
    "FITLOG_VERSION": AppSource("FitLog", "NearlyTRex/FitLog", wait_days = 0),
    "KANBOARD_IMAGE": AppSource("Kanboard", "kanboard/kanboard"),
    "OSCAR_VERSION": AppSource("Open OSCAR Server", "mk6i/open-oscar-server"),
    "OSCAR_BUILDER_IMAGE": BaseSource("Open OSCAR Server's Go", pin_format = "{}-alpine"),
    "OSCAR_RUNTIME_IMAGE": BaseSource("Open OSCAR Server's Alpine"),
    "OSCAR_ECHO_IMAGE": BaseSource("EchoBot's Python", pin_format = "{}-alpine"),
    "NAVIDROME_IMAGE": AppSource("Navidrome", "navidrome/navidrome", pin_format = "{}"),
}

###########################################################
# Versions
###########################################################

# The version in a tag written the given way, as numbers; None for any other tag, such as a beta's
def parse_version(tag, tag_format):
    before, after = tag_format.split("{}")
    match = re.fullmatch(re.escape(before) + r"(\d+(?:\.\d+)+)" + re.escape(after), tag)
    return tuple(int(part) for part in match.group(1).split(".")) if match else None

# A version's numbers as people write it
def format_version(version):
    return ".".join(str(part) for part in version)

# Split a pin into its image, empty for a bare git tag, and its tag
def split_pin(pin):
    image, _, tag = pin.rpartition(":")
    return image, tag

###########################################################
# Looking up releases
###########################################################

# Fetch and parse a JSON document; None when there is none at the address. Any other failure
# raises, so that a refused lookup cannot pass for being up to date.
def fetch_json(url, headers = None):
    request = urllib.request.Request(url, headers = headers or {})
    try:
        with urllib.request.urlopen(request, timeout = REQUEST_TIMEOUT_SECONDS) as response:
            document = serialization.parse_json_or_none(response.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    if document is None:
        raise RuntimeError(f"{url} did not answer with JSON")
    return document

# When a tag of a Docker Hub image was last pushed; None when there is no such tag
def get_image_tag_date(image, tag):
    repository = image if "/" in image else f"library/{image}"
    details = fetch_json(f"https://hub.docker.com/v2/repositories/{repository}/tags/{urllib.parse.quote(tag)}")
    return datetime.datetime.fromisoformat(details["last_updated"]) if details else None

# An app's published releases, newest version first
def get_app_releases(source):
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer %s" % os.environ["GITHUB_TOKEN"]
    listing = fetch_json(f"https://api.github.com/repos/{source.repository}/releases?per_page=100", headers)
    if listing is None:
        raise RuntimeError(f"{source.repository} has no releases on GitHub")
    releases = []
    for entry in listing:
        version = parse_version(entry["tag_name"], source.release_format)
        if version and not entry["prerelease"] and not entry["draft"]:
            date = datetime.datetime.fromisoformat(entry["published_at"])
            releases.append(Release(version, date, entry["html_url"]))
    return sorted(releases, key = lambda release: release.version, reverse = True)

# The minor versions of a base image after the given one, newest first. Each is as old as its
# first patch release, since the tag that is pinned is pushed again with every later one.
def get_base_releases(source, image, version):
    releases = []
    major, minor = version
    while True:
        minor += 1
        date = get_image_tag_date(image, source.pin_format.format(f"{major}.{minor}.0"))
        if not date:
            return releases
        releases.insert(0, Release((major, minor), date))

###########################################################
# Updating the pins
###########################################################

# The update for one pin; None when no newer version has waited long enough
def find_update(name, pin, now):
    source = image_sources[name]
    image, tag = split_pin(pin)
    version = parse_version(tag, source.pin_format)
    if not version:
        raise RuntimeError(f"{name} is pinned to {pin}, which is not a version of {source.label}")
    if isinstance(source, AppSource):
        releases = [release for release in get_app_releases(source) if release.version > version]
        wait_days = source.wait_days
    else:
        releases = get_base_releases(source, image, version)
        wait_days = WAIT_DAYS

    # The newest one that has waited, and whose image is there to pull
    for index, release in enumerate(releases):
        new_tag = source.pin_format.format(format_version(release.version))
        if now - release.date < datetime.timedelta(days = wait_days):
            continue
        if image and not get_image_tag_date(image, new_tag):
            continue
        new_pin = f"{image}:{new_tag}" if image else new_tag
        return ImageUpdate(name, source.label, pin, new_pin, version, releases[index:])
    return None

# Describe an update as a Markdown list item, linking the notes of each release it takes in
def describe_update(update):
    new_version = update.releases[0].version
    line = f"- **{update.label}** {format_version(update.old_version)} → {format_version(new_version)}"
    links = [f"[{format_version(release.version)}]({release.url})" for release in update.releases if release.url]
    if links:
        line += f" (release notes: {', '.join(links)})"
    if new_version[0] != update.old_version[0]:
        line += ". **New major version:** read its upgrade notes first"
    return line

# Move every pin to its newest version that has waited long enough, and write what changed as
# Markdown when given a report path; returns the updates made
def update_images(report_path = "", pins_file = PINS_FILE):
    now = datetime.datetime.now(datetime.timezone.utc)
    contents = serialization.read_text_file(pins_file) or ""
    updates = []
    for pins in packages.docker_images.values():
        for name, pin in pins.items():
            update = find_update(name, pin, now)
            if not update:
                logger.log_info(f"{name} is up to date at {pin}")
                continue
            old_line = f'"{name}": "{pin}"'
            if contents.count(old_line) != 1:
                raise RuntimeError(f"{pins_file} does not hold {old_line} once")
            contents = contents.replace(old_line, f'"{name}": "{update.new_pin}"')
            logger.log_info(f"{name}: {pin} -> {update.new_pin}")
            updates.append(update)
    if updates and not serialization.write_text_file(pins_file, contents):
        raise RuntimeError(f"Unable to write {pins_file}")
    if report_path:
        report = "".join(f"{describe_update(update)}\n" for update in updates)
        if not serialization.write_text_file(report_path, report):
            raise RuntimeError(f"Unable to write {report_path}")
    return updates
