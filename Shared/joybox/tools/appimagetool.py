# Local imports
from joybox import config
from joybox import logger
from joybox import paths
from joybox import programs
from joybox import environment
from joybox import fileops
from joybox import toolbase
from joybox import platform_info


# AppImageTool tool
class AppImageTool(toolbase.ToolBase):

    NAME = "AppImageTool"

    # On Linux, copy the default icon into its install dir and write its config files under the tools root
    def configure(self, setup_params = None):
        if not setup_params:
            setup_params = config.SetupParams()

        # Copy icon
        if platform_info.is_linux_platform():
            success = fileops.copy_file_or_directory(
                src = paths.join_paths(environment.get_scripts_icons_dir(), "BostonIcons", "128", "mimes", "application-x-executable-script.svg"),
                dest = paths.join_paths(programs.get_program_install_dir("AppImageTool", "linux"), "icon.svg"),
                flags = setup_params.flags)
            if not success:
                logger.log_error("Could not copy AppImageTool icons")
                return False

        # Create config files
        if platform_info.is_linux_platform():
            return self.write_config_files(setup_params)
        return True
