# The Heroic Games Launcher: installing and launching games through it, and where it keeps them.

# Imports
import getpass
import os
import urllib.parse

# Local imports
from joybox import command
from joybox import commandbase
from joybox import config
from joybox import filebulk
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox import storebase
from joybox import systemtools

HEROIC_FLATPAK_ID = "com.heroicgameslauncher.hgl"

# Wine prefix Heroic shares between games unless its settings say otherwise
HEROIC_SHARED_PREFIX_DIR = "~/Games/Heroic/Prefixes/shared"

# Where each of Heroic's runners records installed games, under its config folder
RUNNER_LEGENDARY = "legendary"
RUNNER_GOG = "gog"
RUNNER_NILE = "nile"
INSTALL_RECORDS = {
    RUNNER_LEGENDARY: ("legendaryConfig", "legendary", "installed.json"),
    RUNNER_GOG: ("gog_store", "installed.json"),
    RUNNER_NILE: ("nile_config", "nile", "installed.json"),
}

# Where each runner keeps its sign-in, under Heroic's config folder, and the variable that
# points the runner's own tool at the folder it is in
SIGN_IN_FILES = {
    RUNNER_LEGENDARY: ("legendaryConfig", "legendary", "user.json"),
    RUNNER_GOG: ("gog_store", "auth.json"),
    RUNNER_NILE: ("nile_config", "nile", "current_user.json"),
}
TOOL_CONFIG_DIRS = {
    RUNNER_LEGENDARY: ("LEGENDARY_CONFIG_PATH", ("legendaryConfig", "legendary")),
    RUNNER_NILE: ("NILE_CONFIG_PATH", ("nile_config",)),
}

# Heroic's own gogdl, inside its Flatpak
HEROIC_GOGDL = "/app/bin/heroic/resources/app.asar.unpacked/build/bin/x64/linux/gogdl"

###########################################################
# Files
###########################################################

# Heroic's config folder: the Flatpak's when it exists, else a native install's
def get_config_dir():
    flatpak_dir = paths.expand_path("~/.var/app/%s/config/heroic" % HEROIC_FLATPAK_ID)
    if paths.is_path_directory(flatpak_dir):
        return flatpak_dir
    return paths.join_paths(os.environ.get("XDG_CONFIG_HOME") or paths.expand_path("~/.config"), "heroic")

# One of Heroic's json files; None when it has not been written or cannot be read
def _read_config_file(*parts):
    config_file = paths.join_paths(get_config_dir(), *parts)
    if not paths.is_path_file(config_file):
        return None
    return serialization.read_json_file(config_file)

# Folder a runner's records say the game is installed in; empty when they don't list it
def get_installed_game_dir(runner, appname):
    records = _read_config_file(*INSTALL_RECORDS[runner])
    if not records:
        return ""
    if runner == RUNNER_LEGENDARY:
        return records.get(appname, {}).get("install_path") or ""
    id_key, path_key = "id", "path"
    if runner == RUNNER_GOG:
        records, id_key, path_key = records.get("installed", []), "appName", "install_path"
    return next((record.get(path_key) or "" for record in records if record.get(id_key) == appname), "")

# A Heroic setting for the game: its own value, then the default one; None when neither is set
def _get_game_setting(appname, key):
    game_settings = (_read_config_file("GamesConfig", "%s.json" % appname) or {}).get(appname) or {}
    default_settings = (_read_config_file("config.json") or {}).get("defaultSettings") or {}
    return next((source[key] for source in (game_settings, default_settings) if source.get(key) not in (None, "")), None)

# Wine prefix Heroic runs the game in: the one set, else the shared one
def get_wine_prefix_dir(appname):
    return paths.expand_path(_get_game_setting(appname, "winePrefix") or HEROIC_SHARED_PREFIX_DIR)

# Whether Heroic syncs the game's saves with the store's cloud around a launch
def is_cloud_sync_on(appname):
    return bool(_get_game_setting(appname, "autoSyncSaves"))

# Profile and Public folders of the game's prefix, by token, as Proton or as Wine lays them out
def _get_prefix_folders(appname, is_proton):
    prefix_dir = get_wine_prefix_dir(appname)
    users_dir = paths.join_paths(prefix_dir, "pfx" if is_proton else "", "drive_c", "users")
    return {
        config.TOKEN_USER_PROFILE_DIR: paths.join_paths(users_dir, "steamuser" if is_proton else getpass.getuser()),
        config.TOKEN_USER_PUBLIC_DIR: paths.join_paths(users_dir, "Public"),
    }

# Profile and Public folders the game uses, by token, under the kind of Wine Heroic runs it with
def get_active_prefix_folders(appname):
    return _get_prefix_folders(appname, (_get_game_setting(appname, "wineVersion") or {}).get("type") == "proton")

# Add the profile and Public folders of the game's prefix to a token map, the ones in use first
def add_prefix_folders(translation_map, appname):
    for folders in (get_active_prefix_folders(appname), _get_prefix_folders(appname, False), _get_prefix_folders(appname, True)):
        for token, folder in folders.items():
            if folder not in translation_map[token]:
                translation_map[token].append(folder)

###########################################################
# Sign-ins
###########################################################

# File Heroic keeps a runner's sign-in in
def get_sign_in_file(runner):
    return paths.join_paths(get_config_dir(), *SIGN_IN_FILES[runner])

# Command options running a runner's own tool with Heroic's sign-in, or with the one in config_dir
def create_tool_options(runner, config_dir = None):
    variable, folders = TOOL_CONFIG_DIRS[runner]
    options = commandbase.create_command_options()
    options.set_env_var(variable, config_dir or paths.join_paths(get_config_dir(), *folders))
    return options

# Copy the Amazon sign-in and library to a folder Nile can use as its config, so what it
# downloads there is not recorded as installed in Heroic
def copy_nile_config(dest_dir, flags = runoptions.CallFlags()):
    nile_dir = paths.get_filename_directory(get_sign_in_file(RUNNER_NILE))
    return all(
        filebulk.smart_copy(
            src = paths.join_paths(nile_dir, name),
            dest = paths.join_paths(dest_dir, "nile", name),
            flags = flags)
        for name in paths.get_directory_contents(nile_dir)
        if name.endswith(".enc") or name in ("current_user.json", "library.json"))

# GOG tokens from Heroic's gogdl, which renews them in Heroic's own file when they have expired;
# None when it gives none. Never verbose, which would log the tokens
def get_gog_credentials():
    options = commandbase.create_command_options()
    options.set_stdin_input("")
    output = command.run_output_command(
        cmd = [
            systemtools.get_flatpak_tool(), "run", "--command=%s" % HEROIC_GOGDL, HEROIC_FLATPAK_ID,
            "--auth-config-path", get_sign_in_file(RUNNER_GOG), "auth"],
        options = options,
        flags = runoptions.CallFlags())
    credentials = serialization.parse_json_or_none(output)
    if not isinstance(credentials, dict) or not credentials.get("access_token"):
        logger.log_error("Heroic gave no GOG sign-in")
        return None
    return credentials

###########################################################
# Commands
###########################################################

# Command opening Heroic's window
def get_window_command():
    return [systemtools.get_flatpak_tool(), "run", HEROIC_FLATPAK_ID, "--no-sandbox"]

# Command opening the game in Heroic's Flatpak: it runs an installed game and offers to install any
# other. Hidden, Heroic closes when the game does
def get_open_command(runner, appname, hidden = False):
    query = urllib.parse.urlencode({"appName": appname, "runner": runner})
    heroic_args = ["--no-gui"] if hidden else []
    return [systemtools.get_flatpak_tool(), "run", HEROIC_FLATPAK_ID] + heroic_args + [
        "--no-sandbox", "heroic://launch?%s" % query]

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
        return [get_sign_in_file(self.HEROIC_RUNNER)]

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
                cmd = get_window_command(),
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
        add_prefix_folders(translation_map, appname if uses_appname else appid)
        return translation_map

    # Folder Heroic installed the game in; empty when not installed
    def get_installed_game_dir(self, identifier):
        return get_installed_game_dir(self.HEROIC_RUNNER, identifier)

    # Where an installed game's saves go back to, by root token; empty when Heroic's cloud sync
    # is on for the game, as a restored file could pass for newer than the cloud's
    def get_save_restore_dirs(self, identifier, cloud_saves = None):
        del cloud_saves
        if not self.is_installed(identifier):
            return {}
        if is_cloud_sync_on(identifier):
            logger.log_info("Heroic syncs this game's saves with the cloud, so none are restored")
            return {}
        return {
            config.TOKEN_GAME_INSTALL_DIR: self.get_installed_game_dir(identifier),
            **get_active_prefix_folders(identifier)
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
            cmd = get_open_command(self.HEROIC_RUNNER, identifier),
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
            cmd = get_window_command(),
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
            cmd = get_open_command(self.HEROIC_RUNNER, identifier, hidden = True),
            flags = flags)
        return code == 0

    # Whether Heroic is already open: it then takes over any command, which returns at once
    def _is_heroic_open(self, flags = runoptions.CallFlags()):
        running_apps = self.run_query_command(
            cmd = [systemtools.get_flatpak_tool(), "ps", "--columns=application"],
            flags = flags.having(pretend_run = False))
        return HEROIC_FLATPAK_ID in (running_apps or "")
