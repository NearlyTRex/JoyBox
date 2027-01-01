# Third-party imports
import pytest

# Local imports
from release_helpers import fetch_gitea, release_with


###########################################################
# Releases on a Gitea or Forgejo server
#
# Its API answers as GitHub's does, from an address on the server itself.
###########################################################

@pytest.mark.parametrize("address", ["https://git.example/acme/tool", "https://git.example/acme/tool/"])
def test_the_servers_own_releases_endpoint_is_used(github, downloads, address):
    github["json"] = [release_with("tool-windows.zip", "tool-linux.tar.gz")]

    assert fetch_gitea(repository_url = address, ends_with = "linux.tar.gz") is True
    assert github["urls"] == ["https://git.example/api/v1/repos/acme/tool/releases"]
    assert [(call["archive_url"], call["install_name"], call["install_dir"]) for call in downloads] == [
        ("https://dl.example/tool-linux.tar.gz", "Tool", "/tools/Tool")]


def test_the_latest_endpoint_is_used_when_asked(github, downloads):
    github["json"] = release_with("tool.zip")

    assert fetch_gitea(ends_with = ".zip", get_latest = True) is True
    assert github["urls"] == ["https://git.example/api/v1/repos/acme/tool/releases/latest"]


def test_no_matching_asset_installs_nothing(github, downloads):
    github["json"] = [release_with("tool.zip")]

    assert fetch_gitea(ends_with = ".tar.gz") is False
    assert downloads == []
