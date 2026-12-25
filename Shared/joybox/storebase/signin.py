# Imports
import os
import os.path

# Local imports
from joybox.storebase import identifiers
from joybox import command
from joybox import commandbase
from joybox import paths

# Signing in to a store, and running its tool as the signed-in user
class StoreSignIn(identifiers.StoreIdentifiers):

    # Get files the purchase listing's saved sign-in is kept in; empty when it cannot be checked
    def get_login_files(self):
        return []

    # Check if the purchase listing has a saved sign-in to use
    def has_saved_login(self):
        return all(paths.is_path_file(login_file) for login_file in self.get_login_files())

    # Get how to sign in again
    def get_login_hint(self):
        return "login_game_stores -c %s -s \"%s\"" % (self.get_category(), self.get_subcategory())

    # Get the config dir command-line tools keep their settings in
    def get_user_config_dir(self):
        return os.environ.get("XDG_CONFIG_HOME") or paths.expand_path("~/.config")

    # Sign in to the store; the base has no sign-in and returns False
    def login(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False) -> bool:
        del verbose, pretend_run, exit_on_failure
        return False

    # Captured output of a store tool's query, run with its stdin closed so a tool that
    # wants to prompt, such as for a sign-in, fails at once instead of waiting unseen
    def run_query_command(
        self,
        cmd,
        options = None,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):
        options = options.copy() if options else commandbase.create_command_options()
        options.set_stdin_input("")
        return command.run_output_command(
            cmd = cmd,
            options = options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Run an interactive sign-in command and record the sign-in when it exits cleanly
    def run_login_command(
        self,
        login_cmd,
        options = None,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):
        code = command.run_interactive_command(
            cmd = login_cmd,
            options = options,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if code != 0:
            return False
        self.set_logged_in(True)
        return True
