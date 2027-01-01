# Local imports
from joybox.tools import vcitools
from tools_helpers import (
    assert_a_failed_step_stops_the_install,
    assert_nothing_runs_when_already_installed,
    assert_offline_matches_online,
    assert_setup_params_reach_every_step,
    installed_to,
)


def test_setup_installs_both_platforms(steps):
    assert vcitools.VCITools().setup()

    assert steps.names() == [
        "download_gitea_release",
        "download_gitea_release",
    ]
    assert installed_to(steps) == [
        "/install/VCITools/windows",
        "/install/VCITools/linux",
    ]


def test_a_failed_step_stops_the_install(steps):
    assert_a_failed_step_stops_the_install(steps, vcitools.VCITools())


def test_nothing_runs_when_already_installed(steps):
    assert_nothing_runs_when_already_installed(steps, vcitools.VCITools())


def test_setup_params_reach_every_step(steps):
    assert_setup_params_reach_every_step(steps, vcitools.VCITools())


def test_setup_offline_matches_the_online_install(steps):
    # A stored archive must come out executable, like a fresh download
    assert_offline_matches_online(steps, vcitools.VCITools())


def test_every_program_is_installed_executable(steps):
    # One download holds all six, and each is found by its own name
    vcitools.VCITools().setup()

    windows, linux = steps.made("download_gitea_release")
    programs = [entry["program"] for entry in vcitools.VCITools().get_config().values()]
    assert ["VCITools/windows/" + name for name in windows["install_files"]] == [program["windows"] for program in programs]
    assert ["VCITools/linux/" + name for name in linux["install_files"]] == [program["linux"] for program in programs]
    assert [entry["file"] for entry in linux["chmod_files"]] == linux["install_files"]
