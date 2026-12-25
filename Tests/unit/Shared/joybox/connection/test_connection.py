# Imports
import pytest

# Local imports
from joybox import runoptions
from joybox.connection import connection as connection_module
from fakes import StubConnection as Connection
from connection_helpers import HomedConnection, ScriptedConnection, quiet


def crontab_of(conn):
    return conn.files.get("/tmp/stage/crontab", "")


def test_constructor_flags_are_copied():
    # A caller reuses one flag set across several connections.
    flags = runoptions.RunFlags()
    conn = Connection(flags = flags)
    conn.get_flags().pretend_run = True

    assert flags.pretend_run is False


def test_two_connections_do_not_share_an_environment():
    first = Connection()
    second = Connection()
    first.set_environment_var("TOKEN", "secret")

    assert "TOKEN" not in second.get_options().env


###########################################################
# Crontab
###########################################################

JOB = "0 4 * * * /usr/local/bin/backup.sh"


def test_a_job_is_added_to_an_empty_crontab():
    conn = ScriptedConnection(output = "")
    conn.add_to_crontab(JOB)

    assert crontab_of(conn).strip() == JOB


def test_a_job_is_appended_to_an_existing_crontab():
    conn = ScriptedConnection(output = "0 5 * * * /usr/local/bin/other.sh\n")
    conn.add_to_crontab(JOB)

    assert crontab_of(conn).strip().splitlines() == [
        "0 5 * * * /usr/local/bin/other.sh", JOB]


def test_adding_a_job_twice_does_not_duplicate_it():
    conn = ScriptedConnection(output = JOB + "\n")
    conn.add_to_crontab(JOB)

    assert conn.files == {}


def test_a_missing_crontab_message_is_not_treated_as_content():
    # crontab -l says "no crontab for <user>" for a fresh account.
    conn = ScriptedConnection(output = "no crontab for testuser\n")
    conn.add_to_crontab(JOB)

    assert crontab_of(conn).strip() == JOB


def test_an_installed_crontab_ends_with_a_newline():
    # cron rejects a file whose last line is unterminated.
    conn = ScriptedConnection(output = "")
    conn.add_to_crontab(JOB)

    assert crontab_of(conn).endswith("\n")


def test_the_crontab_staging_is_removed():
    conn = ScriptedConnection(output = "")
    conn.add_to_crontab(JOB)

    assert conn.removed == ["/tmp/stage"]


def test_the_crontab_is_installed_from_the_temporary_file():
    conn = ScriptedConnection(output = "")
    conn.add_to_crontab(JOB)

    assert ("checked", ["crontab", "/tmp/stage/crontab"], True) in conn.commands


def test_a_job_is_removed_from_the_crontab():
    conn = ScriptedConnection(output = "%s\n0 5 * * * other.sh\n" % JOB)
    conn.remove_from_crontab(JOB)

    assert crontab_of(conn).strip() == "0 5 * * * other.sh"


def test_removing_an_absent_job_changes_nothing():
    conn = ScriptedConnection(output = "0 5 * * * other.sh\n")

    assert conn.remove_from_crontab(JOB) is True
    assert conn.files == {}


def test_removing_from_an_empty_crontab_changes_nothing():
    conn = ScriptedConnection(output = "")

    assert conn.remove_from_crontab(JOB) is True
    assert conn.files == {}


def test_removing_the_only_job_leaves_an_empty_crontab():
    conn = ScriptedConnection(output = JOB + "\n")
    conn.remove_from_crontab(JOB)

    assert crontab_of(conn).strip() == ""


def test_a_job_is_matched_ignoring_surrounding_whitespace():
    conn = ScriptedConnection(output = "   %s   \n" % JOB)
    conn.remove_from_crontab(JOB)

    assert crontab_of(conn).strip() == ""


def test_adding_and_removing_returns_the_crontab_to_its_start():
    conn = ScriptedConnection(output = "0 5 * * * other.sh\n")
    conn.add_to_crontab(JOB)
    conn.output = crontab_of(conn)
    conn.remove_from_crontab(JOB)

    assert crontab_of(conn).strip() == "0 5 * * * other.sh"


def test_pretending_does_not_touch_the_crontab():
    conn = ScriptedConnection(output = "")
    conn.get_flags().pretend_run = True

    assert conn.add_to_crontab(JOB) is True
    assert conn.files == {}
    assert conn.commands == []


@pytest.mark.parametrize("method,output", [
    ("add_to_crontab", ""), ("remove_from_crontab", JOB + "\n")])
def test_a_crontab_that_cannot_be_staged_is_reported(method, output):
    conn = ScriptedConnection(output = output, flags = runoptions.RunFlags(exit_on_failure = False))
    conn.staging = None

    assert getattr(conn, method)(JOB) is False
    assert conn.commands == [("output", ["crontab", "-l"])]


def test_a_crontab_that_cannot_be_written_is_not_installed():
    conn = ScriptedConnection(output = "", flags = runoptions.RunFlags(exit_on_failure = False))
    conn.writable = False

    assert conn.add_to_crontab(JOB) is False
    assert [kind for kind, *_ in conn.commands] == ["output"]
    assert conn.removed == ["/tmp/stage"]


def test_a_rejected_crontab_is_reported_and_cleaned_up():
    # cron refusing the file is the caller's to handle unless it exits on failure.
    conn = ScriptedConnection(output = JOB + "\n", flags = runoptions.RunFlags(exit_on_failure = False))
    conn.crontab_code = 1

    assert conn.remove_from_crontab(JOB) is False
    assert conn.removed == ["/tmp/stage"]


###########################################################
# Windows path
###########################################################

def setter_command(conn):
    return [cmd for kind, cmd in conn.commands if kind == "code"]


def test_a_path_is_appended_to_the_windows_path():
    conn = ScriptedConnection(output = "C:\\Windows;C:\\Tools")
    conn.add_to_windows_path("C:\\New")

    assert "C:\\Windows;C:\\Tools;C:\\New" in setter_command(conn)[0][-1]


def test_powershell_specials_in_a_windows_path_are_escaped():
    conn = ScriptedConnection(output = "")
    conn.add_to_windows_path('C:\\$Odd`"Dir')

    assert '"C:\\`$Odd```"Dir"' in setter_command(conn)[0][-1]


def test_an_already_present_windows_path_is_not_added_again():
    conn = ScriptedConnection(output = "C:\\Windows;C:\\Tools")

    assert conn.add_to_windows_path("C:\\Tools") is True
    assert setter_command(conn) == []


def test_an_empty_windows_path_still_accepts_an_entry():
    conn = ScriptedConnection(output = "")
    conn.add_to_windows_path("C:\\New")

    assert "C:\\New" in setter_command(conn)[0][-1]


def test_an_unreadable_windows_path_still_accepts_an_entry():
    # A guard against a missing value is pointless if the next line reads it
    # unconditionally.
    conn = ScriptedConnection(output = None)

    assert conn.add_to_windows_path("C:\\New") is True
    assert setter_command(conn)


def test_blank_windows_path_entries_are_dropped():
    conn = ScriptedConnection(output = "C:\\Windows;;C:\\Tools;")
    conn.add_to_windows_path("C:\\New")

    assert ";;" not in setter_command(conn)[0][-1]


def test_pretending_does_not_change_the_windows_path():
    conn = ScriptedConnection(output = "C:\\Windows")
    conn.get_flags().pretend_run = True

    assert conn.add_to_windows_path("C:\\New") is True
    assert conn.commands == []


###########################################################
# Unix path
###########################################################

def test_a_path_is_exported_into_the_profile():
    conn = HomedConnection()
    conn.existing.add("/home/deploy/.bashrc")
    conn.files["/home/deploy/.bashrc"] = "# existing\n"
    conn.add_to_unix_path("/opt/tool/bin")

    assert 'export PATH="/opt/tool/bin:$PATH"' in conn.files["/home/deploy/.bashrc"]


def test_shell_specials_in_an_exported_path_are_escaped():
    conn = HomedConnection()
    conn.add_to_unix_path('/opt/$odd"`dir\\')

    assert 'export PATH="/opt/\\$odd\\"\\`dir\\\\:$PATH"' in conn.files["/home/deploy/.bash_profile"]


def test_the_existing_profile_content_is_kept():
    conn = HomedConnection()
    conn.existing.add("/home/deploy/.bashrc")
    conn.files["/home/deploy/.bashrc"] = "# existing\n"
    conn.add_to_unix_path("/opt/tool/bin")

    assert "# existing" in conn.files["/home/deploy/.bashrc"]


def test_an_already_exported_path_is_not_added_again():
    conn = HomedConnection()
    conn.existing.add("/home/deploy/.bashrc")
    conn.files["/home/deploy/.bashrc"] = 'export PATH="/opt/tool/bin:$PATH"\n'
    conn.add_to_unix_path("/opt/tool/bin")

    assert conn.files["/home/deploy/.bashrc"].count("/opt/tool/bin") == 1


def test_the_first_existing_profile_is_chosen():
    # The candidates are ordered by precedence at login.
    conn = HomedConnection()
    conn.existing.update(["/home/deploy/.bashrc", "/home/deploy/.zshrc"])
    conn.add_to_unix_path("/opt/tool/bin")

    assert "/home/deploy/.bashrc" in conn.files
    assert "/home/deploy/.zshrc" not in conn.files


def test_pretending_does_not_change_the_profile():
    conn = ScriptedConnection()
    conn.existing.add("~/.bashrc")
    conn.get_flags().pretend_run = True

    assert conn.add_to_unix_path("/opt/tool/bin") is True
    assert conn.files == {}


###########################################################
# Profiles are probed by resolved path
###########################################################

def test_a_profile_is_probed_by_its_resolved_path():
    # Probing "~/.bashrc" reports missing even when the file is there, so every
    # candidate fails and the export lands on a literal ~ path.
    conn = HomedConnection(home = "/home/deploy")
    conn.existing.add("/home/deploy/.bashrc")
    conn.files["/home/deploy/.bashrc"] = "# existing\n"
    conn.add_to_unix_path("/opt/tool/bin")

    assert 'export PATH="/opt/tool/bin:$PATH"' in conn.files["/home/deploy/.bashrc"]


def test_no_literal_tilde_path_is_written():
    conn = HomedConnection(home = "/home/deploy")
    conn.existing.add("/home/deploy/.bashrc")
    conn.add_to_unix_path("/opt/tool/bin")

    assert not any(path.startswith("~") for path in conn.files)


def test_the_fallback_profile_is_also_resolved():
    # With no candidate present the first one is used, and it must not be the
    # unexpanded path.
    conn = HomedConnection(home = "/home/deploy")
    conn.add_to_unix_path("/opt/tool/bin")

    assert list(conn.files) == ["/home/deploy/.bash_profile"]


def test_an_unknown_home_is_refused_rather_than_written_as_a_literal_tilde():
    conn = ScriptedConnection(flags = runoptions.RunFlags(exit_on_failure = False))

    assert conn.add_to_unix_path("/opt/tool/bin") is False
    assert conn.files == {}


def test_a_quiet_crontab_edit_logs_nothing(monkeypatch):
    logged = []
    monkeypatch.setattr(connection_module.logger, "log_info", logged.append)
    conn = quiet()

    assert conn.add_to_crontab(JOB) is True
    conn.output = JOB + "\n"
    assert conn.remove_from_crontab(JOB) is True
    assert logged == []


def test_removing_from_a_missing_crontab_changes_nothing():
    conn = quiet(output = "no crontab for deploy")

    assert conn.remove_from_crontab(JOB) is True
    assert conn.files == {}


def test_a_quiet_path_edit_logs_nothing(monkeypatch):
    logged = []
    monkeypatch.setattr(connection_module.logger, "log_info", logged.append)
    conn = quiet()

    assert conn.add_to_windows_path("C:\\Tools") is True
    assert conn.add_to_unix_path("/opt/tools") is True
    assert logged == []


@pytest.mark.parametrize("windows", [True, False])
def test_add_to_path_follows_the_platform(monkeypatch, windows):
    monkeypatch.setattr(connection_module.platform_info, "is_windows_platform", lambda: windows)
    conn = quiet()

    assert conn.add_to_path("/opt/tools") is True
    if windows:
        assert conn.commands[-1][1][0] == "powershell"
    else:
        assert any("/opt/tools" in contents for contents in conn.files.values())


def test_pretending_does_not_touch_the_crontab_on_removal():
    conn = quiet(output = JOB + "\n")
    conn.get_flags().pretend_run = True

    assert conn.remove_from_crontab(JOB) is True
    assert conn.commands == []
