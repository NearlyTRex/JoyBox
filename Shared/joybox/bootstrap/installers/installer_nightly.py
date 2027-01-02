# Imports
import shlex

# Local imports
from joybox.bootstrap import constants
from joybox import config
from joybox import lockerinfo
from joybox import runoptions
from joybox import logger
from joybox import secretstore
from joybox import settings
from . import installer_usertimer

# How late a run may start. A timer that came due while the computer slept goes off
# as it wakes, which is not the night it was meant for
START_WINDOW_SECONDS = 900

# When a stuck run is stopped
RUN_TIMEOUT = "12h"

# The service, in systemd's syntax: "$$" and "%%" are a literal "$" and "%", and "%h" is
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

# A systemd user timer that refreshes the game files and fetches new channel audio into
# the Local locker each night, when the computer is on and its user logged in. It runs
# without 1Password, so nothing that needs a secret belongs in it
class NightlyJobs(installer_usertimer.UserTimer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.component_name = "nightly"
        self.description = "JoyBox nightly jobs"
        self.unit_name = "joybox-nightly"

    # Local Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
        ]

    # The time of day to run at, from UserData.Nightly
    def get_time(self):
        return self.read_time("UserData.Nightly", "nightly_time", "03:00")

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

    # The service, which runs every job even when one fails
    def build_service(self, time):
        return SERVICE_TEMPLATE.format(
            locker = lockerinfo.LockerInfo(config.LockerType.LOCAL).get_mount_path(),
            timeout = RUN_TIMEOUT,
            unattended = secretstore.UNATTENDED_VARIABLE,
            time = time,
            window = START_WINDOW_SECONDS,
            jobs = "".join(f"{shlex.join(job)} || failed=1; " for job in self.get_jobs()))
