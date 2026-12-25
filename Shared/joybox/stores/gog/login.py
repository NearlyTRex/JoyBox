# Imports
import contextlib
import os
import time

# Local imports
from joybox import command
from joybox import commandbase
from joybox import programs
from joybox import serialization
from joybox import logger
from joybox import fileops
from joybox import paths
from joybox import settings
from joybox import storebase
from joybox.stores.gog import gogdl

# GOG Galaxy's client id, used by both LGOGDownloader and HeroicGogDL
GOG_GALAXY_CLIENT_ID = "46899977096215655"

# Signing LGOGDownloader and HeroicGogDL in to GOG
class GogLogin(storebase.StoreBase):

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

    # Get files the purchase listing's saved sign-in is kept in
    def get_login_files(self):
        if not programs.is_tool_installed("LGOGDownloader"):
            return []
        return [self.get_lgog_tokens_file()]

    # Sign LGOGDownloader in with the saved password, else through the browser, where the
    # user logs in and pastes back the page it lands on; GOG often refuses scripted logins
    def login_lgog_downloader(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get tool
        gog_tool = programs.find_tool_program("LGOGDownloader")
        if not gog_tool:
            return False

        # Try the saved password first
        with self.lgog_login_file(verbose = verbose, pretend_run = pretend_run) as has_password:
            if has_password:
                if self.run_lgog_login(gog_tool, "--login", verbose, pretend_run):
                    return True
                logger.log_info("GOG refused the saved password login, so signing in through the browser instead")

        # Sign in through the browser
        return self.run_lgog_login(gog_tool, "--browser-login", verbose, pretend_run, exit_on_failure)

    # Run one LGOGDownloader login mode interactively; True when it exits cleanly and is then
    # signed in, since a login can exit cleanly with only its Galaxy half signed in
    def run_lgog_login(self, gog_tool, login_flag, verbose = False, pretend_run = False, exit_on_failure = False):
        code = command.run_interactive_command(
            cmd = [gog_tool, login_flag],
            options = commandbase.create_command_options(
                blocking_processes = [gog_tool]),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if code != 0:
            return False
        if pretend_run or self.is_lgog_signed_in(gog_tool, verbose = verbose):
            return True
        logger.log_warning("LGOGDownloader %s finished, but it is not signed in to both GOG Galaxy and the gog.com website, which the game list needs" % login_flag)
        return False

    # Whether LGOGDownloader's Galaxy tokens and gog.com website session both work, asked
    # with stdin closed so it cannot stop at a sign-in prompt
    def is_lgog_signed_in(self, gog_tool, verbose = False):
        code = command.run_returncode_command(
            cmd = [gog_tool, "--check-login-status"],
            options = commandbase.create_command_options(
                stdin_input = ""),
            verbose = verbose)
        return code == 0

    # Hand LGOGDownloader the saved password through its login file for the length of the
    # block, removing it after; yields whether there was a password to hand it
    @contextlib.contextmanager
    def lgog_login_file(self, verbose = False, pretend_run = False):
        login_file = paths.join_paths(self.get_lgog_config_dir(), "login.txt")
        password = settings.get_value("UserData.GOG", "gog_password", throw_exception = False)
        if not password:
            logger.log_info("No usable gog_password in [UserData.GOG] of the ini, so signing in through the browser")
            yield False
            return
        fileops.touch_file(
            src = login_file,
            contents = "%s\n%s\n" % (self.get_email(), password),
            private = True,
            verbose = verbose,
            pretend_run = pretend_run)
        try:
            yield True
        finally:
            fileops.remove_file(login_file, verbose = verbose, pretend_run = pretend_run)

    # HeroicGogDL's auth json entry built from LGOGDownloader's Galaxy tokens, which come
    # from the same GOG client; None when there are no usable tokens
    def get_heroic_gogdl_auth(self):
        tokens = serialization.read_json_file(self.get_lgog_tokens_file())
        if not isinstance(tokens, dict) or not tokens.get("refresh_token"):
            return None
        expires_in = tokens.get("expires_in", 0)
        return {
            tokens.get("client_id", GOG_GALAXY_CLIENT_ID): {
                "access_token": tokens.get("access_token", ""),
                "expires_in": expires_in,
                "token_type": tokens.get("token_type", "bearer"),
                "scope": tokens.get("scope", ""),
                "session_id": tokens.get("session_id", ""),
                "refresh_token": tokens["refresh_token"],
                "user_id": tokens.get("user_id", ""),
                "loginTime": tokens.get("expires_at", time.time() + expires_in) - expires_in
            }
        }

    # Login HeroicGogDL
    def login_heroic_gogdl(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get tool
        python_tool = programs.find_tool_program("PythonVenvPython")
        if not python_tool:
            return False

        # Get script
        login_script, auth_json = gogdl.find_gogdl_login_script()
        if not login_script:
            return False

        # Reuse LGOGDownloader's sign-in when it has one, saving a second browser login
        heroic_auth = self.get_heroic_gogdl_auth()
        if heroic_auth:
            return serialization.write_json_file(
                src = auth_json,
                json_data = heroic_auth,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)

        # Get login command
        login_cmd = [
            python_tool,
            login_script,
            auth_json
        ]

        # Run login command
        code = command.run_interactive_command(
            cmd = login_cmd,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        return code == 0

    # Sign in to both LGOGDownloader and HeroicGogDL interactively; True only when both succeed
    def login(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Check if already logged in
        if self.is_logged_in():
            return True

        # Login LGOGDownloader
        success = self.login_lgog_downloader(
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False

        # Login HeroicGogDL
        success = self.login_heroic_gogdl(
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not success:
            return False

        # Should be successful
        self.set_logged_in(True)
        return True
