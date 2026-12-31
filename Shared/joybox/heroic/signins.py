# Heroic's sign-ins to its stores, for the tools that list and download their games.

# Local imports
from joybox import command
from joybox import commandbase
from joybox import filebulk
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox import systemtools
from joybox.heroic import app

# Where each runner keeps its sign-in, under Heroic's config folder, and the variable that
# points the runner's own tool at the folder it is in
SIGN_IN_FILES = {
    app.RUNNER_LEGENDARY: ("legendaryConfig", "legendary", "user.json"),
    app.RUNNER_GOG: ("gog_store", "auth.json"),
    app.RUNNER_NILE: ("nile_config", "nile", "current_user.json"),
}
TOOL_CONFIG_DIRS = {
    app.RUNNER_LEGENDARY: ("LEGENDARY_CONFIG_PATH", ("legendaryConfig", "legendary")),
    app.RUNNER_NILE: ("NILE_CONFIG_PATH", ("nile_config",)),
}

# Heroic's own gogdl, inside its Flatpak
HEROIC_GOGDL = "/app/bin/heroic/resources/app.asar.unpacked/build/bin/x64/linux/gogdl"

# File Heroic keeps a runner's sign-in in
def get_sign_in_file(runner):
    return paths.join_paths(app.get_config_dir(), *SIGN_IN_FILES[runner])

# Command options running a runner's own tool with Heroic's sign-in, or with the one in config_dir
def create_tool_options(runner, config_dir = None):
    variable, folders = TOOL_CONFIG_DIRS[runner]
    options = commandbase.create_command_options()
    options.set_env_var(variable, config_dir or paths.join_paths(app.get_config_dir(), *folders))
    return options

# Copy the Amazon sign-in and library to a folder Nile can use as its config, so what it
# downloads there is not recorded as installed in Heroic
def copy_nile_config(dest_dir, flags = runoptions.CallFlags()):
    nile_dir = paths.get_filename_directory(get_sign_in_file(app.RUNNER_NILE))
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
            systemtools.get_flatpak_tool(), "run", "--command=%s" % HEROIC_GOGDL, app.HEROIC_FLATPAK_ID,
            "--auth-config-path", get_sign_in_file(app.RUNNER_GOG), "auth"],
        options = options,
        flags = runoptions.CallFlags())
    credentials = serialization.parse_json_or_none(output)
    if not isinstance(credentials, dict) or not credentials.get("access_token"):
        logger.log_error("Heroic gave no GOG sign-in")
        return None
    return credentials
