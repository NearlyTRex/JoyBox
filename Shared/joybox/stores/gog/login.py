# Imports
import os
import time

# Local imports
from joybox import command
from joybox import commandbase
from joybox import programs
from joybox import runoptions
from joybox import logger
from joybox import serialization
from joybox import fileops
from joybox import paths
from joybox import webrequests
from joybox.heroic import app
from joybox.heroic import signins
from joybox.heroic import store

# Page LGOGDownloader opens with a Galaxy token to start its gog.com session
GOG_ACCOUNT_URL = "https://www.gog.com/account/settings/personal"

# Signing LGOGDownloader in to GOG, with Heroic's sign-in or its own
class GogLogin(store.HeroicStoreBase):

    HEROIC_RUNNER = app.RUNNER_GOG

    ############################################################
    # Connection
    ############################################################

    # LGOGDownloader's config folder, inside its AppImage's portable home when it has one
    def get_lgog_config_dir(self):
        config_dir = self.get_user_config_dir()
        lgog_program = programs.get_tool_program("LGOGDownloader")
        appimage_home_dir = os.path.realpath(lgog_program + ".home") if lgog_program else None
        if paths.is_path_directory(appimage_home_dir):
            config_dir = paths.join_paths(appimage_home_dir, ".config")
        return paths.join_paths(config_dir, "lgogdownloader")

    # LGOGDownloader's saved Galaxy tokens
    def get_lgog_tokens_file(self):
        return paths.join_paths(self.get_lgog_config_dir(), "galaxy_tokens.json")

    # Give LGOGDownloader Heroic's sign-in: its Galaxy tokens and a gog.com session started with
    # them, unless it has them already; False, leaving its own sign-in alone, when Heroic's can't be used
    def hand_over_sign_in(self, flags = runoptions.CallFlags()):
        if flags.pretend_run:
            return True
        credentials = signins.get_gog_credentials() if self.has_saved_login() else None
        if not credentials:
            return False
        tokens_file = self.get_lgog_tokens_file()
        saved_tokens = serialization.read_json_file(tokens_file) if paths.is_path_file(tokens_file) else None
        if isinstance(saved_tokens, dict) and saved_tokens.get("access_token") == credentials["access_token"]:
            return True

        # Start a gog.com session
        cookies = webrequests.get_response_cookies(
            url = GOG_ACCOUNT_URL,
            headers = {"Authorization": "Bearer %s" % credentials["access_token"]})
        if not cookies:
            logger.log_warning("GOG gave no website session for Heroic's sign-in")
            return False

        # Save both where only the user can read them
        obtained_at = credentials.pop("loginTime", time.time())
        credentials["expires_at"] = int(obtained_at + credentials.get("expires_in", 0))
        return all(
            fileops.touch_file(src = src, contents = contents, private = True)
            for src, contents in (
                (paths.join_paths(self.get_lgog_config_dir(), "cookies.txt"), cookies),
                (tokens_file, serialization.format_json_string(credentials))))

    # Sign LGOGDownloader in through the browser, where the user logs in and pastes back
    # the page it lands on; GOG often refuses scripted logins
    def login_lgog_downloader(
        self,
        flags = runoptions.CallFlags()):

        # Get tool
        gog_tool = programs.find_tool_program("LGOGDownloader")
        if not gog_tool:
            return False

        # Sign in through the browser
        return self.run_lgog_login(gog_tool, "--browser-login", flags)

    # Run one LGOGDownloader login mode interactively; True when it exits cleanly and is then
    # signed in, since a login can exit cleanly with only its Galaxy half signed in
    def run_lgog_login(self, gog_tool, login_flag, flags = runoptions.CallFlags()):
        code = command.run_interactive_command(
            cmd = [gog_tool, login_flag],
            options = commandbase.create_command_options(
                blocking_processes = [gog_tool]),
            flags = flags)
        if code != 0:
            return False
        if flags.pretend_run or self.is_lgog_signed_in(gog_tool, flags = flags):
            return True
        logger.log_warning("LGOGDownloader %s finished, but it is not signed in to both GOG Galaxy and the gog.com website, which the game list needs" % login_flag)
        return False

    # Whether LGOGDownloader's Galaxy tokens and gog.com website session both work, asked
    # with stdin closed so it cannot stop at a sign-in prompt
    def is_lgog_signed_in(self, gog_tool, flags = runoptions.CallFlags()):
        code = command.run_returncode_command(
            cmd = [gog_tool, "--check-login-status"],
            options = commandbase.create_command_options(
                stdin_input = ""),
            flags = runoptions.CallFlags(verbose = flags.verbose))
        return code == 0

    # Use Heroic's sign-in for LGOGDownloader, else sign LGOGDownloader in by itself
    def login(
        self,
        flags = runoptions.CallFlags()):
        if self.is_logged_in():
            return True
        if not super().login(flags = flags):
            return False
        success = self.hand_over_sign_in(flags = flags) or self.login_lgog_downloader(flags = flags)
        self.set_logged_in(success)
        return success
