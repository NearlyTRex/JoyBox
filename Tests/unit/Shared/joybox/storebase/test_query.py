# Imports
import pytest

# Local imports
from joybox import runoptions
from joybox import command, commandbase, storebase


###########################################################
# Store tool queries
#
# A store tool that wants to prompt mid-listing, such as for an expired
# sign-in, must fail at once rather than wait on a prompt nobody can see.
###########################################################

@pytest.fixture
def queries(monkeypatch):
    calls = []

    def run_output_command(cmd, **kwargs):
        calls.append({"cmd": cmd, **kwargs})
        return "listing"
    monkeypatch.setattr(command, "run_output_command", run_output_command)
    return calls


def test_a_query_runs_with_its_stdin_closed(queries):
    assert storebase.StoreBase().run_query_command(["tool", "list"]) == "listing"

    assert queries[0]["cmd"] == ["tool", "list"]
    assert queries[0]["options"].get_stdin_input() == ""


def test_a_query_keeps_the_callers_options_without_changing_them(queries):
    options = commandbase.create_command_options(include_stderr = True)

    storebase.StoreBase().run_query_command(["tool"], options = options)

    assert queries[0]["options"].include_stderr() is True
    assert queries[0]["options"].get_stdin_input() == ""
    assert options.get_stdin_input() is None


def test_a_query_passes_its_run_flags_through(queries):
    storebase.StoreBase().run_query_command(["tool"], flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True))

    assert (queries[0]["flags"].verbose, queries[0]["flags"].pretend_run, queries[0]["flags"].exit_on_failure) == (True, True, True)
