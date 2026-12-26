# Local imports
from emulatorbase_helpers import Bare


###########################################################
# An emulator that overrides nothing
###########################################################

def test_the_base_emulator_cannot_launch_anything():
    assert Bare().launch(game_info = None) is False


def test_the_base_emulator_installs_each_addon_dir_as_a_no_op():
    assert Bare().install_addons(dlc_dirs = ["/dlc"], update_dirs = ["/update"]) is True
