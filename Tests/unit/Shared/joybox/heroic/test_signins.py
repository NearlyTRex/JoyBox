# Imports
import os

# Third-party imports
import pytest

# Local imports
from heroic_helpers import write_json
from joybox.heroic import signins


###########################################################
# Sign-ins
#
# The user signs in once, in Heroic, and the tools that list and download games
# use that sign-in.
###########################################################

@pytest.mark.parametrize("runner, variable, folder", [
    ("legendary", "LEGENDARY_CONFIG_PATH", "legendaryConfig/legendary"),
    ("nile", "NILE_CONFIG_PATH", "nile_config"),
])
def test_a_runners_tool_is_pointed_at_heroics_sign_in(heroic_dir, runner, variable, folder):
    options = signins.create_tool_options(runner)

    assert options.get_env_var(variable) == str(heroic_dir / folder)
    assert signins.get_sign_in_file(runner).startswith(str(heroic_dir / folder))


def test_niles_copy_has_the_sign_in_but_no_installs(tmp_path, heroic_dir):
    for name in ["current_user", "library", "installed"]:
        write_json(heroic_dir / ("nile_config/nile/%s.json" % name), [])
    (heroic_dir / "nile_config/nile/a1.enc").write_bytes(b"secret")

    assert signins.copy_nile_config(str(tmp_path / "copy")) is True
    assert sorted(os.listdir(tmp_path / "copy/nile")) == ["a1.enc", "current_user.json", "library.json"]


@pytest.mark.parametrize("output, expected", [
    ('{"access_token": "a"}', {"access_token": "a"}),
    ('{"error": true}', None),
    ("", None),
])
def test_gog_credentials_come_from_heroics_gogdl_unlogged(heroic_dir, recording_command, output, expected):
    recording_command.output = output

    assert signins.get_gog_credentials() == expected
    assert recording_command.only()[-3:] == ["--auth-config-path", str(heroic_dir / "gog_store/auth.json"), "auth"]
    assert recording_command.calls[0]["kwargs"]["flags"].verbose is False
