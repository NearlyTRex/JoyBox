# Imports
import os

# Local imports
from joybox import cmdline
from joybox import commandbase
from joybox import config
from joybox import paths
from joybox import sandbox
from joybox import sandboxpaths
from joybox import sandboxprefix
from joybox import commandkinds

# Check if prefix command
def is_prefix_command(cmd):
    return (
        sandbox.should_be_run_via_wine(cmd) or
        sandbox.should_be_run_via_sandboxie(cmd)
    )

# Wrap a command in "powershell -NoProfile -Command" unless it already starts with PowerShell
def setup_powershell_command(
    cmd,
    options = None):

    # Copy params
    new_cmd = cmd
    new_options = options.copy() if options else commandbase.create_command_options()

    # Setup powershell command
    new_cmd = []
    if not commandkinds.is_powershell_command(cmd):
        new_cmd += ["powershell", "-NoProfile", "-Command"]
    new_cmd += cmdline.create_command_list(cmd)
    return (new_cmd, new_options)

# Point the XDG config, cache, data and state dirs at an AppImage's portable .home folder when it has one
def setup_appimage_command(
    cmd,
    options = None):

    # Copy params
    new_cmd = cmd
    new_options = options.copy() if options else commandbase.create_command_options()

    # Setup appimage command
    for cmd_segment in cmdline.create_command_list(cmd):
        if cmd_segment.lower().endswith(".appimage"):
            appimage_home_dir = os.path.realpath(cmd_segment + ".home")
            if os.path.exists(appimage_home_dir):
                new_options.set_env_var("XDG_CONFIG_HOME", paths.join_paths(appimage_home_dir, ".config"))
                new_options.set_env_var("XDG_CACHE_HOME", paths.join_paths(appimage_home_dir, ".cache"))
                new_options.set_env_var("XDG_DATA_HOME", paths.join_paths(appimage_home_dir, ".local", "share"))
                new_options.set_env_var("XDG_STATE_HOME", paths.join_paths(appimage_home_dir, ".local", "state"))
                break
    return (new_cmd, new_options)

# Create the default Wine or Sandboxie prefix if the options lack a ready one, then rewrite the command to run inside it
def setup_prefix_command(
    cmd,
    options = None,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Copy params
    new_cmd = cmd
    new_options = options.copy() if options else commandbase.create_command_options()

    # Create prefix if necessary
    if not new_options.has_ready_prefix():
        sandboxprefix.create_prefix(
            options = new_options,
            is_wine_prefix = sandbox.should_be_run_via_wine(cmd),
            is_sandboxie_prefix = sandbox.should_be_run_via_sandboxie(cmd),
            prefix_name = config.PrefixType.DEFAULT,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Setup prefix command
    new_cmd, new_options = sandbox.setup_prefix_command(
        cmd = new_cmd,
        options = new_options)
    new_cmd, new_options = sandbox.setup_prefix_environment(
        cmd = new_cmd,
        options = new_options,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    return (new_cmd, new_options)

# Pre-process command
def preprocess_command(
    cmd,
    options = None,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    if not options:
        options = commandbase.create_command_options()

    # Preprocess for powershell
    if commandkinds.is_powershell_command(cmd) or options.force_powershell():
        cmd, options = setup_powershell_command(
            cmd = cmd,
            options = options)

    # Preprocess for appimages
    if commandkinds.is_appimage_command(cmd) or options.force_appimage():
        cmd, options = setup_appimage_command(
            cmd = cmd,
            options = options)

    # Preprocess for prefix
    if is_prefix_command(cmd) or options.force_prefix():
        cmd, options = setup_prefix_command(
            cmd = cmd,
            options = options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Return any changes
    return (cmd, options)

# Post-process command
def postprocess_command(
    cmd,
    options = None,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    if not options:
        options = commandbase.create_command_options()

    # Postprocess for wine; Sandboxie has nothing to stop
    if sandbox.should_be_run_via_wine(cmd):
        sandboxprefix.cleanup_wine(
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Transfer files from sandbox if necessary
    if isinstance(options.get_output_paths(), list):
        for output_path in options.get_output_paths():
            sandboxpaths.transfer_from_sandbox(
                path = output_path,
                options = options,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)

# Turn a command into an argument list with options, pre-processed unless the options say not to
def prepare_command(
    cmd,
    options,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    cmd = cmdline.create_command_list(cmd)
    if not options:
        options = commandbase.create_command_options()
    if options.allow_processing():
        cmd, options = preprocess_command(
            cmd = cmd,
            options = options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    return (cmd, options)
