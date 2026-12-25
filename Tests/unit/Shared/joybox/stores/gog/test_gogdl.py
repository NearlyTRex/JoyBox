# Imports
import pytest

# Local imports
from joybox.stores.gog import gogdl


def test_gogdl_is_found_with_its_auth_file(tools):
    assert gogdl.find_gogdl_script() == (
        tools["programs"]["HeroicGogDL"], tools["paths"][("HeroicGogDL", "auth_json")])


@pytest.mark.parametrize("missing", ["program", "auth_json"])
def test_gogdl_without_its_program_or_auth_file_is_not_found(tools, missing):
    if missing == "program":
        del tools["programs"]["HeroicGogDL"]
    else:
        del tools["paths"][("HeroicGogDL", "auth_json")]

    assert gogdl.find_gogdl_script() == (None, None)
