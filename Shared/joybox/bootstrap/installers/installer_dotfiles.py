# Imports
import os

# Local imports
from joybox import bootstrap
from joybox.bootstrap import constants
from joybox import serialization
from joybox import fileops
from joybox import runoptions
from joybox import logger
from joybox import environment
from . import installer

# Managed block markers
BLOCK_BEGIN = "# >>> JOYBOX MANAGED BLOCK >>>"
BLOCK_END = "# <<< JOYBOX MANAGED BLOCK <<<"
BLOCK_NOTE = "# Managed by JoyBox Bootstrap (dotfiles). Edits inside this block are overwritten."

# Installs the JoyBox shell files into ~/.joybox, a managed block in .bashrc and
# .bash_profile that sources them, and the captured top-level dotfiles
class Dotfiles(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)

        # JoyBox paths
        self.joybox_root = environment.get_repo_root()

        # Bash paths
        self.skel_bashrc_path = "/etc/skel/.bashrc"

        # Template + capture directories
        self.template_dir = os.path.join(bootstrap.get_data_dir(), "dotfiles")
        self.captured_dir = os.path.join(self.template_dir, "captured")

        # Shell config files installed into ~/.joybox and sourced by the managed block
        self.joybox_shell_files = [
            ("shell.sh", "shell.sh"),
            ("joybox_aliases.sh", "aliases.sh"),
            ("joybox_functions.sh", "functions.sh"),
            ("joybox_completions.sh", "completions.sh"),
        ]

        # Additional top-level dotfiles managed (deployed from captured/, captured on backup).
        # repo name is the home name without the leading dot.
        self.managed_dotfiles = [
            ".gitconfig",
            ".tmux.conf",
            ".vimrc",
            ".inputrc",
        ]

    # A path under the target's home, resolved through the connection when used
    # since a remote home is only known once connected
    def get_home_path(self, name):
        return self.connection.resolve_home_path(f"~/{name}")

    # The target's ~/.joybox, where the shell files go
    @property
    def joybox_config_dir(self):
        return self.get_home_path(".joybox")

    # The target's ~/.bashrc, which holds the managed block
    @property
    def bashrc_path(self):
        return self.get_home_path(".bashrc")

    # The target's ~/.bash_profile, whose managed block sources .bashrc
    @property
    def bash_profile_path(self):
        return self.get_home_path(".bash_profile")

    # Local and remote Ubuntu
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
            constants.EnvironmentType.REMOTE_UBUNTU,
        ]

    # Whether .bashrc holds the JoyBox managed block
    def is_installed(self):
        if not self.connection.does_file_or_directory_exist(self.bashrc_path):
            return False
        content = self.connection.read_file(self.bashrc_path)
        if content is None:
            return False
        return BLOCK_BEGIN in content

    # A file's text from the bootstrap dotfiles data dir; None, logged, when unreadable
    def get_template(self, template_name):
        template_path = os.path.join(self.template_dir, template_name)
        contents = serialization.read_text_file(template_path)
        if contents is None:
            logger.log_error(f"Failed to read template: {template_path}")
        return contents

    # The name a home dotfile is captured under, its leading dot dropped
    def get_repo_name(self, home_name):
        return home_name[1:] if home_name.startswith(".") else home_name

    # Write each captured dotfile from this checkout over its home copy on the
    # target, saving the first original as .joybox.backup; dotfiles with no capture
    # are skipped, and False, logged, when a write fails
    def deploy_managed_dotfiles(self):
        for home_name in self.managed_dotfiles:
            repo_path = os.path.join(self.captured_dir, self.get_repo_name(home_name))
            home_path = self.get_home_path(home_name)
            if not os.path.exists(repo_path):
                continue
            contents = serialization.read_text_file(repo_path)
            if contents is None:
                continue
            if self.connection.does_file_or_directory_exist(home_path):
                backup_path = f"{home_path}.joybox.backup"
                if not self.connection.does_file_or_directory_exist(backup_path):
                    self.connection.copy_file_or_directory(home_path, backup_path)
            logger.log_info(f"Deploying {home_name} from captured dotfiles")
            if not self.connection.write_file(home_path, contents):
                logger.log_error(f"Unable to write {home_path}")
                return False
        return True

    # The text with the block between the begin and end markers removed; unchanged
    # when either marker is missing
    def strip_managed_block(self, content, begin, end):
        if begin not in content or end not in content:
            return content
        before, _, rest = content.partition(begin)
        _, _, after = rest.partition(end)
        return (before.rstrip() + "\n" + after.lstrip("\n")).strip() + "\n"

    # Rewrite a file with its marked block replaced by the given body, saving an
    # unmanaged original as a backup first; False when the write fails
    def inject_managed_block(self, path, body, begin, end, note = None, backup_suffix = ".joybox.backup"):
        existing = ""
        if self.connection.does_file_or_directory_exist(path):
            existing = self.connection.read_file(path) or ""
        if begin not in existing and existing.strip():
            backup_path = f"{path}{backup_suffix}"
            if not self.connection.does_file_or_directory_exist(backup_path):
                logger.log_info(f"Backing up original {path} to {backup_path}")
                self.connection.copy_file_or_directory(path, backup_path)
        base = self.strip_managed_block(existing, begin, end).rstrip()
        parts = [begin] + ([note] if note else []) + [body.rstrip(), end]
        block = "\n".join(parts)
        new_content = (base + "\n\n" + block + "\n") if base else (block + "\n")
        logger.log_info(f"Updating managed block in {path}")
        return self.connection.write_file(path, new_content)

    # The .bashrc block body: JOYBOX_ROOT as this checkout on a local target
    # (remote targets have no checkout, so none there), then the ~/.joybox sources
    def build_bashrc_block(self):
        lines = [] if self.is_remote_target() else [f'export JOYBOX_ROOT="{self.joybox_root}"']
        return "\n".join(lines + [
            "case $- in",
            "    *i*)",
            "        for __jb_f in shell aliases functions completions; do",
            '            [ -f "$HOME/.joybox/$__jb_f.sh" ] && source "$HOME/.joybox/$__jb_f.sh"',
            "        done",
            "        unset __jb_f",
            "        ;;",
            "esac",
        ])

    # Write the shell files to ~/.joybox, seed .bashrc from /etc/skel when absent,
    # inject the managed blocks, then deploy the captured dotfiles; False when a write fails
    def install(self):
        logger.log_info("Installing JoyBox dotfiles")

        # Create ~/.joybox directory
        logger.log_info("Creating JoyBox config directory")
        self.connection.make_directory(self.joybox_config_dir)

        # Install the shell config files into ~/.joybox
        if not self._install_shell_files():
            return False

        # A home with no .bashrc gets the distribution's default, as useradd -m would
        # have made; that default enables programmable completion
        if (not self.connection.does_file_or_directory_exist(self.bashrc_path)
                and self.connection.does_file_or_directory_exist(self.skel_bashrc_path)):
            logger.log_info(f"Creating {self.bashrc_path} from {self.skel_bashrc_path}")
            if not self.connection.copy_file_or_directory(self.skel_bashrc_path, self.bashrc_path):
                return False

        # Inject the managed block into .bashrc (sources ~/.joybox/*.sh when interactive)
        if not self.inject_managed_block(
                self.bashrc_path, self.build_bashrc_block(), BLOCK_BEGIN, BLOCK_END, BLOCK_NOTE):
            return False

        # Inject the managed block into .bash_profile (sources .bashrc)
        bash_profile_block = '[ -f "$HOME/.bashrc" ] && source "$HOME/.bashrc"'
        if not self.inject_managed_block(
                self.bash_profile_path, bash_profile_block, BLOCK_BEGIN, BLOCK_END, BLOCK_NOTE):
            return False

        # Restore any captured top-level dotfiles (.gitconfig, .tmux.conf, ...)
        if not self.deploy_managed_dotfiles():
            return False

        # All done
        logger.log_info("Dotfiles installation complete")
        return True

    # Write each shell template into ~/.joybox; False when one is missing or unwritable
    def _install_shell_files(self):
        for template_name, dest_name in self.joybox_shell_files:
            dest_path = f"{self.joybox_config_dir}/{dest_name}"
            logger.log_info(f"Installing {dest_path}")
            content = self.get_template(template_name)
            if content is None:
                return False
            if not self.connection.write_file(dest_path, content):
                return False
        return True

    # Strip the managed blocks, put back the dotfile backups and delete ~/.joybox
    def uninstall(self):
        logger.log_info("Uninstalling JoyBox dotfiles")

        # Remove just the managed block from .bashrc / .bash_profile (leave the rest)
        for path in [self.bashrc_path, self.bash_profile_path]:
            if not self.connection.does_file_or_directory_exist(path):
                continue
            content = self.connection.read_file(path)
            if content is None:
                continue
            if BLOCK_BEGIN in content:
                logger.log_info(f"Removing managed block from {path}")
                if not self.connection.write_file(
                        path, self.strip_managed_block(content, BLOCK_BEGIN, BLOCK_END)):
                    return False

        # Restore any managed-dotfile backups we created
        for home_name in self.managed_dotfiles:
            home_path = self.get_home_path(home_name)
            backup_path = f"{home_path}.joybox.backup"
            if self.connection.does_file_or_directory_exist(backup_path):
                logger.log_info(f"Restoring {home_path} from backup")
                self.connection.move_file_or_directory(backup_path, home_path)

        # Remove JoyBox config directory
        logger.log_info("Removing JoyBox config directory")
        self.connection.remove_file_or_directory(self.joybox_config_dir)

        # All done
        logger.log_info("Dotfile uninstallation complete")
        return True

    # Read the target's home copies of the managed dotfiles into the captured dir
    # in this checkout
    def backup(self, tag = ""):
        logger.log_info("Capturing dotfiles into the repo")

        # Make captures dir
        fileops.make_directory(self.captured_dir, flags = runoptions.CallFlags(verbose = self.flags.verbose, pretend_run = self.flags.pretend_run))

        # Build capture list
        # Only the genuinely-custom dotfiles are captured. The shell files
        # (.bashrc/.bash_profile) are managed by the block + ~/.joybox/shell.sh
        # masters, so capturing whole copies would duplicate them.
        capture_list = [
            (self.get_home_path(home_name), self.get_repo_name(home_name))
            for home_name in self.managed_dotfiles
        ]

        # Capture files
        captured = 0
        for src_path, repo_name in capture_list:
            if not self.connection.does_file_or_directory_exist(src_path):
                continue
            contents = self.connection.read_file(src_path)
            if contents is None:
                continue
            dest_path = os.path.join(self.captured_dir, repo_name)
            logger.log_info(f"Capturing {src_path} -> dotfiles/captured/{repo_name}")
            if serialization.write_text_file(dest_path, contents, flags = runoptions.CallFlags(verbose = self.flags.verbose, pretend_run = self.flags.pretend_run)):
                captured += 1

        # All done
        logger.log_info(f"Captured {captured} dotfile(s) into {self.captured_dir}")
        logger.log_info("Review and commit Bootstrap/dotfiles/captured/ to version them")
        return True
