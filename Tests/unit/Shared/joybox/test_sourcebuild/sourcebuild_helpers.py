# Local imports
from joybox import programsetup
from joybox import runoptions
from joybox import sourcebuild

PATCH_BODY = "--- a/main.c\n+++ b/main.c\n"

GIT_URL = "https://github.com/acme/tool.git"
TARBALL_URL = "https://dl.example/tool-1.0.tar.gz"


def build_source(**kwargs):
    defaults = dict(release_url = GIT_URL, build_cmd = ["make"])
    defaults.update(kwargs)
    flags = defaults.pop("flags", runoptions.CallFlags())
    return sourcebuild.build_from_source(sourcebuild.SourceRecipe(**defaults), flags = flags)


def build_binary(builder, **kwargs):
    defaults = dict(
        release_url = GIT_URL,
        build_cmd = ["make"],
        output_file = "tool",
        install_name = "Tool",
        install_dir = builder["install_dir"])
    defaults.update(kwargs)
    return sourcebuild.build_binary_from_source(**programsetup.group_arguments("binary_build", defaults))


def build_appimage(builder, **kwargs):
    defaults = dict(
        release_url = GIT_URL,
        build_cmd = ["make"],
        output_file = "Tool-x86_64.AppImage",
        install_name = "Tool",
        install_dir = builder["install_dir"])
    defaults.update(kwargs)
    return sourcebuild.build_appimage_from_source(**programsetup.group_arguments("appimage_build", defaults))
