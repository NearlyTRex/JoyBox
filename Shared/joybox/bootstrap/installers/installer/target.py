# Local imports
from joybox import systemtools as tools
from joybox.connection import ConnectionSSH
from joybox import runoptions
from joybox import logger
from joybox import platform_info
from joybox import programs

# The connection to the machine an installer works on, and the tools it runs there
class InstallerTarget:
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):

        # Copy inputs
        self.connection = connection.copy()
        self.flags = flags.copy()
        self.options = options.copy()

        # Setup tools
        if platform_info.is_windows_platform():
            self.winget_tool = tools.get_winget_tool()
        else:
            self.aptget_tool = tools.get_aptget_tool()
            self.aptgetinstall_tool = tools.get_aptget_install_tool()
            self.flatpak_tool = tools.get_flatpak_tool()
        self.python_tool = tools.get_python_tool()
        self.python_venv_pip_tool = tools.get_python_venv_pip_tool()
        self.gpg_tool = programs.get_tool_program("Gpg")
        self.git_tool = programs.get_tool_program("Git")
        self.tar_tool = programs.get_tool_program("Tar")
        self.cmake_tool = programs.get_tool_program("Cmake")
        self.unzip_tool = programs.get_tool_program("Unzip")
        self.docker_tool = tools.get_docker_tool()
        self.docker_compose_tool = tools.get_docker_compose_tool()

        # Compose v2 is invoked as "docker compose" (two words). The v1
        # "docker-compose" binary that get_docker_compose_tool() resolves has
        # been end-of-life since July 2023; docker-compose-v2 is already
        # installed by serverpackages.txt.
        self.docker_compose_command = [self.docker_tool, "compose"]
        self.remote_home = None
        self.nginx_manager_tool = "/usr/local/bin/manager_nginx.sh"
        self.cert_manager_tool = "/usr/local/bin/manager_certbot.sh"
        self.cockpit_manager_tool = "/usr/local/bin/manager_cockpit.sh"

    # The target's home directory, asked of its shell once and cached; a literal $HOME when it cannot say
    def get_remote_home(self):

        # Resolve the remote home directory once and cache it.
        # Command lists are shlex-quoted, so a literal "$HOME" in a path
        # argument is never expanded by the remote shell.
        if not self.remote_home:
            resolved = self.connection.run_output('printf %s "$HOME"').strip()
            if not resolved:
                logger.log_warning("Unable to resolve remote home, falling back to $HOME")
                resolved = "$HOME"
            self.remote_home = resolved
        return self.remote_home

    # Whether the target is reached over SSH rather than being this machine
    def is_remote_target(self):
        return isinstance(self.connection, ConnectionSSH)
