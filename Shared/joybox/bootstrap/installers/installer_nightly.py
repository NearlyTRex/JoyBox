# Imports
import os
import re
import shlex

# Local imports
from joybox.bootstrap import constants
from joybox import config
from joybox import runoptions
from joybox import logger
from joybox import secretstore
from joybox import settings
from . import installer

# How late a run may start. A timer that came due while the computer slept goes off
# as it wakes, which is not the night it was meant for
START_WINDOW_SECONDS = 900

# When a stuck run is stopped
RUN_TIMEOUT = "12h"

# What a time of day looks like
TIME_PATTERN = re.compile(r"([01]\d|2[0-3]):[0-5]\d")

# Unit files, in systemd's syntax: "$$" and "%%" are a literal "$" and "%", and "%h" is
# the home directory.
#
# A oneshot service that is still running cannot be started again, so runs never overlap
# or queue. The timer is not persistent, so a missed night is not made up for.
SERVICE_TEMPLATE = """[Unit]
Description=JoyBox nightly jobs
ConditionPathIsDirectory={locker}

[Service]
Type=oneshot
TimeoutStartSec={timeout}
Nice=10
IOSchedulingClass=idle
Environment={unattended}=1
Environment=PATH=%h/.venv/bin:%h/.deno/bin:%h/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecCondition=/bin/bash -c 'late=$$(( $$(date +%%s) - $$(date -d "today {time}" +%%s) )); (( late >= 0 && late < {window} ))'
ExecStart=/bin/bash -c 'failed=0; {jobs}exit $$failed'
"""
TIMER_TEMPLATE = """[Unit]
Description=JoyBox nightly jobs

[Timer]
OnCalendar=*-*-* {time}:00
Persistent=false

[Install]
WantedBy=timers.target
"""

# A systemd user timer that refreshes the game files and fetches new channel audio into
# the Local locker each night, when the computer is on and its user logged in. It runs
# without 1Password, so nothing that needs a secret belongs in it
class NightlyJobs(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.unit_dir = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user")
        self.timer_name = "joybox-nightly.timer"
        self.service_name = "joybox-nightly.service"

    # Local Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
        ]

    # The time of day to run at, as HH:MM; empty, logged, when it is not one
    def get_time(self):
        value = settings.get_value("UserData.Nightly", "nightly_time", "03:00", throw_exception = False) or ""
        if not TIME_PATTERN.fullmatch(value):
            logger.log_error("nightly_time must be a time like 03:00")
            return ""
        return value

    # The commands to run, in order: the audio downloads, then the game scan
    def get_jobs(self):
        jobs = []
        genres = settings.get_value("UserData.Nightly", "nightly_audio_genres", "", throw_exception = False) or ""
        for name in [name.strip() for name in genres.split(",") if name.strip()]:
            genre = config.AudioGenreType.from_string(name)
            if not genre:
                logger.log_warning(f"nightly_audio_genres names an unknown genre, {name}")
                continue
            jobs.append(["download_audio_files", "-g", genre.val(), "-l", config.LockerType.LOCAL.val()])
        if settings.get_bool_value("UserData.Nightly", "nightly_scan_games", default_value = True, throw_exception = False):
            jobs.append(["scan_game_files", "--skip_purchases", "--no-preview", "-l", config.LockerType.LOCAL.val()])
        return jobs

    # The unit files by path for a time of day, which run every job even when one fails
    def build_units(self, time):
        service = SERVICE_TEMPLATE.format(
            locker = settings.get_path_value("UserData.Share", "locker_local_mount_path"),
            timeout = RUN_TIMEOUT,
            unattended = secretstore.UNATTENDED_VARIABLE,
            time = time,
            window = START_WINDOW_SECONDS,
            jobs = "".join(f"{shlex.join(job)} || failed=1; " for job in self.get_jobs()))
        return {
            os.path.join(self.unit_dir, self.service_name): service,
            os.path.join(self.unit_dir, self.timer_name): TIMER_TEMPLATE.format(time = time),
        }

    # Whether both unit files are what the settings ask for
    def is_installed(self):
        time = self.get_time()
        return bool(time) and all(
            self.connection.does_file_or_directory_exist(path) and self.connection.read_file(path) == contents
            for path, contents in self.build_units(time).items())

    # nightly as installed or missing, by its unit files
    def get_package_status(self):
        if self.is_installed():
            return {"installed": ["nightly"], "missing": []}
        return {"installed": [], "missing": ["nightly"]}

    # Run systemctl for the user; False, logged, when it fails
    def run_user_systemctl(self, *args):
        if self.connection.run_blocking(["systemctl", "--user", *args]) != 0:
            logger.log_error(f"Failed to run: systemctl --user {' '.join(args)}")
            return False
        return True

    # Write the units and start the timer, now and at every login, without running the jobs
    def install(self):

        # Check the time
        time = self.get_time()
        if not time:
            return False

        # Write the units
        logger.log_info(f"Installing the nightly jobs, at {time}")
        self.connection.make_directory(self.unit_dir)
        for path, contents in self.build_units(time).items():
            if not self.connection.write_file(path, contents):
                logger.log_error(f"Failed to write {path}")
                return False

        # Restarted, so a timer already running takes a changed time
        return (self.run_user_systemctl("daemon-reload")
            and self.run_user_systemctl("enable", self.timer_name)
            and self.run_user_systemctl("restart", self.timer_name))

    # Stop the timer and delete the units; a run already going is left to finish
    def uninstall(self):
        logger.log_info("Removing the nightly jobs")
        self.run_user_systemctl("disable", "--now", self.timer_name)
        for name in [self.timer_name, self.service_name]:
            path = os.path.join(self.unit_dir, name)
            if self.connection.does_file_or_directory_exist(path) and not self.connection.remove_file_or_directory(path):
                logger.log_error(f"Failed to remove {path}")
                return False
        return self.run_user_systemctl("daemon-reload")
