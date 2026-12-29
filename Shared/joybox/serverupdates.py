# Moves the server's apps to the versions merged into JoyBox's main branch, each night.
#
# The updates component copies this file to the server, which has no JoyBox, so it needs
# nothing but Python. An app that does not work at its new version goes back to the old
# one, with its data from before. Anything a new version alone cannot do waits for a deploy.

# Imports
import datetime
import hashlib
import http.client
import json
import logging
import os
import pathlib
import re
import subprocess
import time
import urllib.request

# Where the merged versions are
REPOSITORY = "NearlyTRex/JoyBox"
BRANCH = "main"
PINS_PATH = "Shared/joybox/bootstrap/packages/images.py"

# What a deploy leaves in an app's directory for this to go by
MANIFEST_NAME = ".joybox-update.json"

# What this leaves there: how to undo an unfinished update, the old .env, and the last failure
UNDO_NAME = ".joybox-undo.json"
OLD_ENV_NAME = ".env.previous"
NEW_ENV_NAME = ".env.next"
FAILURE_NAME = ".joybox-update-failed.json"

# Under the account's home, where the apps are and where the updates not made are listed
APPS_DIR = "apps"
WAITING_FILE = ".local/share/joybox/updates-waiting"

# Days until locally built images are built again, for fixes to what they are built from,
# and until an update that failed is tried again
REBUILD_DAYS = 7
RETRY_DAYS = 7

# Seconds an app has to start working, has to keep working, and between looks at it
START_SECONDS = 300
STEADY_SECONDS = 30
POLL_SECONDS = 5

# Seconds for one web request, and for one docker command, such as a build
REQUEST_TIMEOUT_SECONDS = 30
COMMAND_TIMEOUT_SECONDS = 3600

# Replaces what is in one volume with what is in another
COPY_SCRIPT = "set -eo pipefail; find /dst -mindepth 1 -delete; tar -C /src -cf - . | tar -C /dst -xf -"

# An update that could not be made
class UpdateError(Exception):
    pass

###########################################################
# Versions
###########################################################

# The version in a pin as numbers, and the text around it; None for a pin without one
def split_version(pin):
    match = re.fullmatch(r"(.*?)(\d+(?:\.\d+)+)([^/:]*)", pin)
    if not match:
        return None
    return tuple(int(part) for part in match.group(2).split(".")), (match.group(1), match.group(3))

# Whether a pin is a later version of the same thing as another
def is_newer(pin, other):
    new, old = split_version(pin), split_version(other)
    if not new or not old:
        return False
    return new[1] == old[1] and new[0] > old[0]

# Why a pin cannot be moved to a merged one without a deploy; empty when it can
def find_obstacle(old_pin, new_pin):
    old, new = split_version(old_pin), split_version(new_pin)
    if not old or not new or old[1] != new[1]:
        return "it comes from somewhere else now"
    return "" if new[0][0] == old[0][0] else "it is a new major version"

# The pins in a copy of images.py by name, read as text so that nothing in it runs
def parse_pins(text):
    return dict(re.findall(r'^\s*"([A-Z_]+)": "([^"\s]+)",?$', text, re.MULTILINE))

# The NAME=value lines of an .env file, by name
def parse_env(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

# An .env file's text with some of its values changed
def replace_env(text, values):
    lines = []
    for line in text.splitlines():
        name = line.split("=", 1)[0]
        lines.append(f"{name}={values[name]}" if name in values else line)
    return "\n".join(lines) + "\n"

###########################################################
# Files, commands and requests
###########################################################

# A JSON file's contents; empty when there is no such file
def read_state(path):
    return json.loads(path.read_text(encoding = "utf-8")) if path.exists() else {}

# Write a file only its owner can read, whole or not at all
def write_private(path, text):
    staged = path.with_name(path.name + ".partial")
    staged.touch(mode = 0o600)
    with staged.open("w", encoding = "utf-8") as file:
        file.write(text)
        file.flush()
        os.fsync(file.fileno())
    staged.replace(path)

# Run a command for its output; UpdateError, with the end of what it said, when it fails
def run(*command, cwd = None):
    try:
        result = subprocess.run(
            command, cwd = cwd, capture_output = True, text = True, timeout = COMMAND_TIMEOUT_SECONDS, check = False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise UpdateError(f"{command[0]} did not finish: {e}") from e
    if result.returncode != 0:
        raise UpdateError(f"{' '.join(command[:4])} failed: {(result.stderr or result.stdout).strip()[-1000:]}")
    return result.stdout.strip()

# Fetch a page as bytes; UpdateError when it cannot be had
def fetch(url, accept = "*/*"):
    request = urllib.request.Request(url, headers = {"Accept": accept, "User-Agent": "server-updates"})
    try:
        with urllib.request.urlopen(request, timeout = REQUEST_TIMEOUT_SECONDS) as response:
            return response.read()
    except (OSError, http.client.HTTPException) as e:
        raise UpdateError(f"{url} did not answer: {e}") from e

# Whether a page answers, after any redirects, with anything but an error
def answers(url):
    try:
        fetch(url)
    except UpdateError:
        return False
    return True

# JoyBox's files as they are at one commit of its main branch
class MergedFiles:

    # Settle on the branch's newest commit, so that every file comes from the same one
    def __init__(self):
        self.commit = fetch(
            f"https://api.github.com/repos/{REPOSITORY}/commits/{BRANCH}", "application/vnd.github.sha").decode().strip()

    # A file's contents
    def read(self, path):
        return fetch(f"https://raw.githubusercontent.com/{REPOSITORY}/{self.commit}/{path}")

    # The pins, by name
    def read_pins(self):
        pins = parse_pins(self.read(PINS_PATH).decode())
        if not pins:
            raise UpdateError(f"{PINS_PATH} holds no versions")
        return pins

    # Whether the files, given with their checksums, are all still what they were
    def are_unchanged(self, checksums):
        return all(hashlib.sha256(self.read(path)).hexdigest() == checksum for path, checksum in checksums.items())

###########################################################
# Apps
###########################################################

# One deployed app, by its compose directory
class App:

    # Read what its deploy left
    def __init__(self, directory):
        self.directory = directory
        self.name = directory.name
        self.manifest = read_state(directory / MANIFEST_NAME)
        self.env_path = directory / ".env"

    # Run a docker compose command on it, with its own .env or another
    def compose(self, *arguments, env_name = ".env"):
        return run("docker", "compose", "--env-file", env_name, *arguments, cwd = self.directory)

    # The versions it is on, of the pins a deploy left to this
    def read_pins(self):
        env = parse_env(self.env_path.read_text(encoding = "utf-8"))
        return {name: env[name] for name in self.manifest["pins"] if name in env}

    # The fields of each of its containers, stopped ones included, in docker's template syntax
    def inspect(self, template):
        containers = run("docker", "ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project={self.name}").split()
        return run("docker", "inspect", "--format", template, *containers).splitlines() if containers else []

    # The names of its services whose images are built here
    def find_built_services(self):
        services = json.loads(self.compose("config", "--format", "json"))["services"]
        return [name for name, service in services.items() if "build" in service]

    # The containers and how often each has restarted, when all are up and its page answers;
    # None when any of that is not so
    def look(self):
        lines = self.inspect("{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}} {{.ID}} {{.RestartCount}}")
        working = lines and all(line.startswith("running healthy ") for line in lines)
        return lines if working and answers(self.manifest["url"]) else None

    # Whether it starts working in time and then stays that way, without a restart
    def wait_until_steady(self):
        deadline = time.monotonic() + START_SECONDS
        seen, since = None, 0.0
        while True:
            state, now = self.look(), time.monotonic()
            if state != seen:
                seen, since = state, now
            if seen and now - since >= STEADY_SECONDS:
                return True
            if now >= (deadline + STEADY_SECONDS if seen else deadline):
                return False
            time.sleep(POLL_SECONDS)

    # Whether any image built here is old enough to be built again
    def is_rebuild_due(self):
        if not self.find_built_services():
            return False
        built = run("docker", "image", "inspect", "--format", "{{.Created}}", *self.inspect("{{.Image}}")).splitlines()
        oldest = min(datetime.datetime.fromisoformat(created) for created in built)
        return datetime.datetime.now(datetime.timezone.utc) - oldest >= datetime.timedelta(days = REBUILD_DAYS)

###########################################################
# Updating an app
###########################################################

# The volume that keeps another's contents while an update is tried
def get_snapshot_name(volume):
    return f"joybox-snapshot-{volume}"

# Replace the contents of one volume with those of another
def copy_volume(helper, source, destination):
    run("docker", "run", "--rm", "--network", "none", "-v", f"{source}:/src:ro", "-v", f"{destination}:/dst",
        helper, "sh", "-c", COPY_SCRIPT)

# Get the images for the versions in the new .env while the app runs on
def prepare(app):
    app.compose("pull", "--ignore-buildable", env_name = NEW_ENV_NAME)
    if app.find_built_services():
        app.compose("build", "--pull", "--no-cache", env_name = NEW_ENV_NAME)
    run("docker", "pull", app.manifest["helper"])

# Stop the app, keep a copy of its data, and start it on the new .env. What is needed to
# undo that is written down first, for the next run to find if this one is cut short.
def switch(app, undo):
    write_private(app.directory / OLD_ENV_NAME, app.env_path.read_text(encoding = "utf-8"))
    write_private(app.directory / UNDO_NAME, json.dumps(undo))
    app.compose("stop")
    for volume in app.manifest["volumes"]:
        copy_volume(app.manifest["helper"], volume, get_snapshot_name(volume))
    undo["has_data"] = True
    write_private(app.directory / UNDO_NAME, json.dumps(undo))
    (app.directory / NEW_ENV_NAME).replace(app.env_path)
    app.compose("up", "-d", "--no-build")

# Forget how to undo an update, and drop the copy of the data
def finish(app):
    (app.directory / UNDO_NAME).unlink(missing_ok = True)
    (app.directory / OLD_ENV_NAME).unlink(missing_ok = True)
    for volume in app.manifest["volumes"]:
        discard("docker", "volume", "rm", "--force", get_snapshot_name(volume))

# Run a command that tidies up, which is no reason to fail
def discard(*command):
    try:
        run(*command)
    except UpdateError as e:
        logging.warning("Not tidied up: %s", e)

# Put the app back on its old images, .env and data; UpdateError when it still does not work,
# which leaves the copy of its data for whoever looks into it
def roll_back(app):
    undo = read_state(app.directory / UNDO_NAME)
    app.compose("stop")
    if undo["has_data"]:
        for volume in app.manifest["volumes"]:
            copy_volume(app.manifest["helper"], get_snapshot_name(volume), volume)
    for name, image in undo["images"].items():
        run("docker", "image", "tag", image, name)
    write_private(app.env_path, (app.directory / OLD_ENV_NAME).read_text(encoding = "utf-8"))
    app.compose("up", "-d", "--no-build", "--force-recreate")
    if not app.wait_until_steady():
        (app.directory / UNDO_NAME).unlink()
        kept = ", ".join(get_snapshot_name(volume) for volume in app.manifest["volumes"])
        raise UpdateError(f"it does not work on its old version either; its data from before is in {kept}")
    finish(app)

# Move the app to the given pins, or build it again at the ones it has; UpdateError when that
# did not work, with the app back as it was
def update(app, pins):
    if not app.look():
        raise UpdateError("it was not working beforehand, so it was left alone")
    images = dict(line.split() for line in app.inspect("{{.Config.Image}} {{.Image}}"))
    write_private(app.directory / NEW_ENV_NAME, replace_env(app.env_path.read_text(encoding = "utf-8"), pins))
    prepare(app)
    try:
        switch(app, {"images": images, "has_data": False})
        if not app.wait_until_steady():
            raise UpdateError("it did not work")
    except (UpdateError, OSError) as e:
        roll_back(app)
        write_private(app.directory / FAILURE_NAME, json.dumps({"pins": pins, "time": time.time()}))
        raise UpdateError(f"{e}, so it was put back as it was") from e
    finish(app)
    (app.directory / FAILURE_NAME).unlink(missing_ok = True)
    current = app.inspect("{{.Image}}")
    for image in set(images.values()) - set(current):
        discard("docker", "image", "rm", image)

# Deal with an update that a power cut or a reboot interrupted. One that works is kept, since
# the app has been in use since; any other is undone.
def recover(app):
    if not (app.directory / UNDO_NAME).exists():
        return
    if app.look():
        finish(app)
        return
    logging.warning("%s: undoing an update that was cut short", app.name)
    roll_back(app)

###########################################################
# Every app
###########################################################

# What to do with an app: the pins to move it to, None to leave it be, and why any merged
# version has to wait
def plan(app, merged, merged_pins):
    current = app.read_pins()
    changes = {name: merged_pins[name] for name, pin in current.items()
        if name in merged_pins and merged_pins[name] != pin and not is_newer(pin, merged_pins[name])}
    reasons = [f"{pin}: {reason}, so it needs a deploy" for name, pin in changes.items()
        if (reason := find_obstacle(current[name], pin))]
    if changes and not reasons and not merged.are_unchanged(app.manifest["sources"]):
        reasons = [f"{', '.join(changes.values())}: JoyBox sets the app up differently now, so it needs a deploy"]
    if changes and not reasons:
        pins = {**current, **changes}
    elif app.is_rebuild_due():
        pins = current
    else:
        return None, reasons
    failure = read_state(app.directory / FAILURE_NAME)
    if failure.get("pins") == pins and time.time() - failure["time"] < RETRY_DAYS * 86400:
        wanted = ", ".join(changes.values()) if pins != current else "a rebuild"
        return None, [*reasons, f"{wanted}: it did not work when tried, and is tried again after {RETRY_DAYS} days"]
    return pins, reasons

# Bring one app up to date, adding what has to wait to a list; whether nothing went wrong
def update_app(app, merged, merged_pins, waiting):
    try:
        recover(app)
        pins, reasons = plan(app, merged, merged_pins)
        waiting += [f"{app.name}: {reason}" for reason in reasons]
        if pins is None:
            logging.info("%s: nothing to do", app.name)
            return True
        logging.info("%s: moving to %s", app.name, ", ".join(pins.values()))
        update(app, pins)
    except (UpdateError, OSError, KeyError, ValueError) as e:
        logging.error("%s: failed: %s", app.name, e)
        waiting.append(f"{app.name}: the last update failed")
        return False
    logging.info("%s: up to date and working", app.name)
    return True

# Update every app in turn, unless last night's backup failed; UpdateError, which systemd
# takes for a failed run, when anything went wrong
def main(home = None):
    logging.basicConfig(level = logging.INFO, format = "%(message)s")
    home = pathlib.Path(home or pathlib.Path.home())
    if run("systemctl", "--user", "show", "joybox-backup.service", "--property=Result", "--value") != "success":
        raise UpdateError("The last backup failed, so nothing is updated until one works")
    merged = MergedFiles()
    merged_pins = merged.read_pins()
    waiting = []
    apps = [App(path.parent) for path in sorted((home / APPS_DIR).glob(f"*/{MANIFEST_NAME}"))]
    results = [update_app(app, merged, merged_pins, waiting) for app in apps]
    discard("docker", "builder", "prune", "--force")

    # After a failure, an image without a name may still be needed to undo an update
    if all(results):
        discard("docker", "image", "prune", "--force")
    for line in waiting:
        logging.warning("Waiting: %s", line)
    write_private(home / WAITING_FILE, "".join(f"{line}\n" for line in waiting))
    if not all(results):
        raise UpdateError("Not every app could be updated")

# Start
if __name__ == "__main__":
    main()
