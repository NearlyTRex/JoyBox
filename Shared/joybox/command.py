# Imports
import subprocess

# Local imports
from joybox import cmdline
from joybox import commandbase
from joybox import commandprepare
from joybox import commandrun
from joybox import logger

###########################################################

# Wait for blocking processes, then post-process
def finish_command(
    cmd,
    options,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    commandrun.wait_for_blocking_processes(options)
    if options.allow_processing():
        commandprepare.postprocess_command(
            cmd = cmd,
            options = options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

# Run a command through the PowerShell, AppImage and prefix wrapping, returning (output, return code);
# a pretend run returns ("", 0) and an OS error returns ("", 1)
def run_command(
    cmd,
    options = None,
    capture_output = True,
    log_stdout = False,
    log_stderr = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    try:
        if pretend_run:
            return ("", 0)
        cmd, options = commandprepare.prepare_command(
            cmd = cmd,
            options = options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

        # Run it, then post-process unless it was left running as a daemon
        output, returncode = commandrun.run_prepared_command(
            cmd = cmd,
            options = options,
            capture_output = capture_output,
            log_stdout = log_stdout,
            log_stderr = log_stderr,
            verbose = verbose)
        if options.allow_processing() and not options.is_daemon():
            commandprepare.postprocess_command(
                cmd = cmd,
                options = options,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)
        return (output, returncode)
    except (OSError, ValueError) as e:
        if verbose or exit_on_failure:
            logger.log_error(e, quit_program = exit_on_failure)
        return ("", 1)

# Captured output of a command, without logging its streams; empty on a pretend run or error
def run_output_command(
    cmd,
    options = None,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    output, _ = run_command(
        cmd = cmd,
        options = options,
        capture_output = True,
        log_stdout = False,
        log_stderr = False,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    return output

# Exit code of a command whose stdout and stderr go to the log uncaptured; 0 on a pretend run
def run_returncode_command(
    cmd,
    options = None,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    _, returncode = run_command(
        cmd = cmd,
        options = options,
        capture_output = False,
        log_stdout = True,
        log_stderr = True,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    return returncode

# Prepare and run the command on this terminal's own streams, then finish it; its exit code
def _run_prepared_interactive_command(cmd, options, verbose, pretend_run, exit_on_failure):
    cmd, options = commandprepare.prepare_command(
        cmd = cmd,
        options = options,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

    # Log command
    if verbose:
        commandbase.print_command(cmd)

    # Handle shell commands
    if options.is_shell():
        cmd = cmdline.create_command_string(cmd)

    # Run on this terminal, so the command reads keys and draws its prompts itself
    returncode = commandrun.run_on_terminal(cmd, options)

    # Wait for blocking processes, then post-process
    finish_command(
        cmd = cmd,
        options = options,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    return returncode

# Run a command on this terminal's own streams, for prompts, editors and consoles; returns its exit code
def run_interactive_command(
    cmd,
    options = None,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    try:
        if not pretend_run:
            return _run_prepared_interactive_command(cmd, options, verbose, pretend_run, exit_on_failure)
        return 0
    except subprocess.CalledProcessError as e:
        if verbose or exit_on_failure:
            logger.log_error(e, quit_program = exit_on_failure)
        return e.returncode
    except (OSError, ValueError) as e:
        if verbose or exit_on_failure:
            logger.log_error(e, quit_program = exit_on_failure)
        return 1

###########################################################
