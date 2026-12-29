# Imports
from abc import ABC, abstractmethod
import os
import re

# Local imports
from joybox import logger
from joybox import runoptions
from joybox import settings
from . import installer

# What a time of day looks like
TIME_PATTERN = re.compile(r"([01]\d|2[0-3]):[0-5]\d")

# A systemd timer unit that starts the service of the same name once a day
TIMER_TEMPLATE = """[Unit]
Description={description}

[Timer]
OnCalendar=*-*-* {time}:00
Persistent={persistent}

[Install]
WantedBy=timers.target
"""

# Base for a daily job run by a systemd user timer: a subclass names it and builds its units
class UserTimer(installer.Installer, ABC):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.component_name = ""
        self.description = ""

        # What the units are called, without .timer or .service
        self.unit_name = ""

        # Whether a run missed while the machine was off happens once it is back
        self.is_persistent = False

    # The home directory the units go under
    def get_home(self):
        return os.path.expanduser("~")

    # Where a unit file goes, by its suffix
    def get_unit_path(self, suffix):
        return f"{self.get_home()}/.config/systemd/user/{self.unit_name}.{suffix}"

    # A time of day from the settings, as HH:MM; empty, logged, when it is not one
    def read_time(self, section, field, default_value):
        value = settings.get_value(section, field, default_value, throw_exception = False) or ""
        if not TIME_PATTERN.fullmatch(value):
            logger.log_error(f"{field} must be a time like {default_value}")
            return ""
        return value

    # The time of day to run at; empty, logged, when the settings hold no such time
    @abstractmethod
    def get_time(self) -> str:
        ...

    # The service unit that does the work, for a time of day
    @abstractmethod
    def build_service(self, time) -> str:
        ...

    # Both unit files by path, for a time of day
    def build_units(self, time):
        timer = TIMER_TEMPLATE.format(
            description = self.description, time = time, persistent = str(self.is_persistent).lower())
        return {
            self.get_unit_path("service"): self.build_service(time),
            self.get_unit_path("timer"): timer,
        }

    # Whether both unit files are what the settings ask for
    def is_installed(self):
        time = self.get_time()
        return bool(time) and all(
            self.connection.does_file_or_directory_exist(path) and self.connection.read_file(path) == contents
            for path, contents in self.build_units(time).items())

    # The component as installed or missing, by its unit files
    def get_package_status(self):
        if self.is_installed():
            return {"installed": [self.component_name], "missing": []}
        return {"installed": [], "missing": [self.component_name]}

    # Run a command as the user; False, logged, when it fails
    def run_logged(self, cmd):
        if self.connection.run_blocking(cmd) != 0:
            logger.log_error(f"Failed to run: {' '.join(cmd)}")
            return False
        return True

    # Write the units and start the timer, now and from then on, without running the job
    def install(self):

        # Check the time
        time = self.get_time()
        if not time:
            return False

        # Write the units
        logger.log_info(f"Installing {self.description}, at {time}")
        for path, contents in self.build_units(time).items():
            self.connection.make_directory(os.path.dirname(path))
            if not self.connection.write_file(path, contents):
                logger.log_error(f"Failed to write {path}")
                return False

        # Restarted, so a timer already running takes a changed time
        timer = f"{self.unit_name}.timer"
        return (self.run_logged(["systemctl", "--user", "daemon-reload"])
            and self.run_logged(["systemctl", "--user", "enable", timer])
            and self.run_logged(["systemctl", "--user", "restart", timer]))

    # Every file the job needs besides its units
    def get_job_paths(self):
        return []

    # Stop the timer and delete its files; a run already going is left to finish
    def uninstall(self):
        logger.log_info(f"Removing {self.description}")
        self.run_logged(["systemctl", "--user", "disable", "--now", f"{self.unit_name}.timer"])
        for path in [self.get_unit_path("timer"), self.get_unit_path("service"), *self.get_job_paths()]:
            if self.connection.does_file_or_directory_exist(path) and not self.connection.remove_file_or_directory(path):
                logger.log_error(f"Failed to remove {path}")
                return False
        return self.run_logged(["systemctl", "--user", "daemon-reload"])
