# Imports
import copy
import codecs
from abc import ABC

# Local imports
from joybox import runtime, cmdline
from joybox import logger, runoptions

# The run flags and options a connection carries, and how it logs what it runs
class ConnectionSession(ABC):

    def __init__(
        self,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        self.flags = flags.copy()
        self.options = options.copy()

    # A copy with flags and options of its own, over the same underlying session
    def copy(self):
        duplicate = copy.copy(self)
        duplicate.flags = self.flags.copy()
        duplicate.options = self.options.copy()
        return duplicate

    # Open whatever the transport needs before use; nothing for the base
    def setup(self):
        pass

    # Close whatever setup opened; nothing for the base
    def teardown(self):
        pass

    # Directory later commands run in, stored in the run options
    def set_current_working_directory(self, cwd):
        self.options.cwd = cwd

    # Replace the whole environment later commands run with
    def set_environment(self, env):
        self.options.env = env

    # Set one variable in the environment later commands run with
    def set_environment_var(self, var, value):
        self.options.env[var] = value

    # Drop one variable from the command environment; KeyError when it is not set
    def unset_environment_var(self, var):
        del self.options.env[var]

    # Replace the run flags (verbose, pretend, exit on failure) wholesale
    def set_flags(self, flags):
        self.flags = flags

    # The run flags object itself, not a copy
    def get_flags(self):
        return self.flags

    # Replace the run options (cwd, env, shell, output targets) wholesale
    def set_options(self, options):
        self.options = options

    # The run options object itself, not a copy
    def get_options(self):
        return self.options

    # Decode byte chunks as UTF-8, echo them live to the log and record each non-blank line
    def stream_command_output(self, chunks):
        decoder = codecs.getincrementaldecoder("utf-8")(errors = "ignore")
        line = ""
        for chunk in chunks:
            if not chunk:
                continue
            text = decoder.decode(chunk)
            if not text:
                continue
            logger.log_output(text)
            line = self._record_completed_lines(line, text)
        if line.strip():
            logger.record_output(line.strip())

    # Record each non-blank line that text completes; returns the unfinished tail
    def _record_completed_lines(self, line, text):
        for char in text:
            if char not in ("\n", "\r"):
                line += char
                continue
            if line.strip():
                logger.record_output(line.strip())
            line = ""
        return line

    # Prefix a string or list command with sudo; other types pass through unchanged
    def mark_command_as_sudo(self, cmd):
        if isinstance(cmd, str):
            return f"sudo {cmd}"
        if isinstance(cmd, list):
            return ["sudo"] + cmd
        return cmd

    # Log the command about to run, with sensitive arguments masked
    def print_command(self, cmd):
        masked = cmdline.mask_sensitive_args(cmd)
        if isinstance(masked, str):
            logger.log_info("Running \"%s\"" % masked)
        if isinstance(masked, list):
            logger.log_info("Running \"%s\"" % " ".join(masked))

    # Log and quit when exit on failure is set; otherwise return the given fallback value
    def handle_error(self, message, error, return_value = False):
        if self.flags.exit_on_failure:
            logger.log_error(message)
            logger.log_error(error)
            runtime.quit_program()
        return return_value
