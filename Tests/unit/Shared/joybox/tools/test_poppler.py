# Local imports
from joybox.tools import poppler
from tools_helpers import assert_installs_nothing


def test_its_programs_are_in_the_install_dir(isolated_settings):
    isolated_settings.set_value("Tools.Poppler", "poppler_install_dir", "/opt/poppler")

    tool = poppler.Poppler()

    assert tool.get_name() == "Poppler"
    assert tool.get_config() == {
        "PdfInfo": {"program": "/opt/poppler/pdfinfo"}, "PdfToPpm": {"program": "/opt/poppler/pdftoppm"}}


def test_setup_installs_nothing(steps):
    assert_installs_nothing(steps, poppler.Poppler())
