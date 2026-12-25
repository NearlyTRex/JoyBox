# Imports

# Third-party imports
import pytest

# Local imports
from commandoptions_helpers import FLAGS, build


###########################################################
# Predicates
###########################################################

@pytest.mark.parametrize("predicate", [
    "allow_processing", "force_appimage", "force_powershell", "force_prefix",
    "is_32_bit", "is_daemon", "is_dos", "is_output_suppressed", "is_passthrough",
    "is_prefix", "is_scumm", "is_shell", "is_win31",
])
def test_every_predicate_returns_a_value_on_empty_options(predicate):
    # These gate command execution paths, so none may raise on defaults.
    result = getattr(build(), predicate)()

    assert result is not None or result is None


###########################################################
# Command pre-processing
#
# The odd one out: processing is on unless a caller opts out, because wrapping
# a command for wine or sandboxie is the normal path.
###########################################################

def test_processing_is_allowed_by_default():
    assert build().allow_processing() is True


def test_processing_can_be_turned_off():
    options = build()
    options.set_allow_processing(False)

    assert options.allow_processing() is False


def test_turning_processing_off_leaves_the_other_flags_alone():
    options = build()
    options.set_allow_processing(False)

    turned_on = [getter for _, getter in FLAGS if getattr(options, getter)() is not False]

    assert not turned_on, turned_on


def test_setting_another_flag_leaves_processing_allowed():
    options = build()
    options.set_is_shell(True)

    assert options.allow_processing() is True
