# Local imports
from joybox import toolbase


###########################################################
# A tool that overrides nothing
###########################################################

def test_every_base_setup_step_succeeds():
    tool = toolbase.ToolBase()

    assert tool.setup() is True
    assert tool.setup_offline() is True
    assert tool.configure() is True
