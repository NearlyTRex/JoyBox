# The stores whose games Heroic installs, uninstalls and launches.

# Local imports
from joybox import command
from joybox import config
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import storebase
from joybox.heroic import app
from joybox.heroic import signins

# A store whose games Heroic installs, uninstalls and launches
class HeroicStoreBase(storebase.StoreBase):

    # Which of Heroic's runners handles the store
    HEROIC_RUNNER = ""

    # Check if store can handle installing
    def can_handle_installing(self):
        return True

    # Check if store can handle launching
    def can_handle_launching(self):
        return True

    # The sign-in the store's listing tool uses: Heroic's
    def get_login_files(self):
        return [signins.get_sign_in_file(self.HEROIC_RUNNER)]

    # Use Heroic's sign-in, opening Heroic to sign in when it has none and waiting for it to be closed
    def login(
        self,
        flags = runoptions.CallFlags()):
        if self.is_logged_in():
            return True
        if not self.has_saved_login():
            if self._is_heroic_open(flags):
                logger.log_error("Sign in to %s in Heroic, then try again" % self.get_name())
                return False
            logger.log_info("Sign in to %s in Heroic, then close Heroic" % self.get_name())
            command.run_returncode_command(
                cmd = app.get_window_command(),
                flags = flags)
            if not flags.pretend_run and not self.has_saved_login():
                logger.log_error("Heroic is not signed in to %s" % self.get_name())
                return False
        self.set_logged_in(True)
        return True

    # The base map plus the profile and Public folders of the prefix Heroic runs the game in
    def build_path_translation_map(self, appid = None, appname = None):
        translation_map = super().build_path_translation_map(appid = appid, appname = appname)
        uses_appname = self.get_install_identifier_key() == config.JSON_KEY_STORE_APPNAME
        app.add_prefix_folders(translation_map, appname if uses_appname else appid)
        return translation_map

    # Folder Heroic installed the game in; empty when not installed
    def get_installed_game_dir(self, identifier):
        return app.get_installed_game_dir(self.HEROIC_RUNNER, identifier)

    # Where an installed game's saves go back to, by root token; empty when Heroic's cloud sync
    # is on for the game, as a restored file could pass for newer than the cloud's
    def get_save_restore_dirs(self, identifier, cloud_saves = None):
        del cloud_saves
        if not self.is_installed(identifier):
            return {}
        if app.is_cloud_sync_on(identifier):
            logger.log_info("Heroic syncs this game's saves with the cloud, so none are restored")
            return {}
        return {
            config.TOKEN_GAME_INSTALL_DIR: self.get_installed_game_dir(identifier),
            **app.get_active_prefix_folders(identifier)
        }

    # Check if installed, by Heroic's records and the folder they name
    def is_installed(
        self,
        identifier,
        flags = runoptions.CallFlags()):
        return paths.is_path_directory(self.get_installed_game_dir(identifier))

    # Open Heroic's install prompt for the game and wait for Heroic to be closed; True when the
    # game is then installed, or already was
    def install(
        self,
        identifier,
        flags = runoptions.CallFlags()):
        if not self.is_valid_install_identifier(identifier):
            logger.log_warning("Install identifier '%s' was not valid" % identifier)
            return False
        if self.is_installed(identifier):
            return True
        if self._is_heroic_open(flags):
            logger.log_error("Close Heroic before installing a game, so JoyBox can tell when it is done")
            return False
        logger.log_info("Confirm the install in Heroic, then close Heroic when it is done")
        command.run_returncode_command(
            cmd = app.get_open_command(self.HEROIC_RUNNER, identifier),
            flags = flags)
        return flags.pretend_run or self.is_installed(identifier)

    # Open Heroic, which only uninstalls from its own window, and wait for it to be closed; True
    # when the game is then gone, or already was
    def uninstall(
        self,
        identifier,
        flags = runoptions.CallFlags()):
        if not self.is_valid_install_identifier(identifier):
            logger.log_warning("Uninstall identifier '%s' was not valid" % identifier)
            return False
        if not self.is_installed(identifier):
            return True
        if self._is_heroic_open(flags):
            logger.log_error("Close Heroic before uninstalling a game, so JoyBox can tell when it is done")
            return False
        logger.log_info("Uninstall the game in %s from Heroic's window, then close Heroic" %
            self.get_installed_game_dir(identifier))
        command.run_returncode_command(
            cmd = app.get_window_command(),
            flags = flags)
        return flags.pretend_run or not self.is_installed(identifier)

    # Run the game through Heroic with its window hidden, returning when the game exits
    def launch(
        self,
        identifier,
        flags = runoptions.CallFlags()):
        if not self.is_valid_launch_identifier(identifier):
            logger.log_warning("Launch identifier '%s' was not valid" % identifier)
            return False
        if self._is_heroic_open(flags):
            logger.log_warning("Heroic is already open, so saves are exported before the game ends; close Heroic first")
        code = command.run_returncode_command(
            cmd = app.get_open_command(self.HEROIC_RUNNER, identifier, hidden = True),
            flags = flags)
        return code == 0

    # Whether Heroic is already open: it then takes over any command, which returns at once
    def _is_heroic_open(self, flags = runoptions.CallFlags()):
        running_apps = self.run_query_command(
            cmd = app.get_running_command(),
            flags = flags.having(pretend_run = False))
        return app.HEROIC_FLATPAK_ID in (running_apps or "")
