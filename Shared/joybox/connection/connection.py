# Imports
from abc import ABC

# Local imports
from joybox import logger
from joybox import platform_info
from . import hostoperations

# Base for running commands and file operations on a host, local or remote, under shared run flags and options
class Connection(hostoperations.HostOperations, ABC):

    # Replace the user's whole crontab with the given text, staged through a temporary file
    def install_crontab(self, contents):
        temp_dir = self.make_temporary_directory()
        if not temp_dir:
            raise OSError("Unable to stage the crontab")
        try:
            tmp_crontab = temp_dir + "/crontab"
            if not self.write_file(tmp_crontab, contents):
                raise OSError("Unable to write %s" % tmp_crontab)
            self.run_checked(["crontab", tmp_crontab], throw_exception = True)
        finally:
            self.remove_file_or_directory(temp_dir)

    # Append a line to the user's crontab unless an identical line is already there
    def add_to_crontab(self, pattern):
        try:
            if self.flags.verbose:
                logger.log_info(f"Adding to crontab: {pattern}")
            if not self.flags.pretend_run:
                output = self.run_output(["crontab", "-l"])
                if output is None or "no crontab for" in output.lower():
                    output = ""
                lines = output.splitlines()
                pattern = pattern.strip()
                if pattern not in [line.strip() for line in lines]:
                    new_cron = f"{output.strip()}\n{pattern}" if output.strip() else pattern
                    self.install_crontab(new_cron + "\n")
            return True
        except (OSError, ValueError) as e:
            return self.handle_error(f"Unable to add to crontab: {pattern}", e, return_value = False)

    # Drop every crontab line equal to the pattern; True when nothing matched too
    def remove_from_crontab(self, pattern):
        try:
            if self.flags.verbose:
                logger.log_info(f"Removing from crontab: {pattern}")
            if not self.flags.pretend_run:
                output = self.run_output(["crontab", "-l"])
                if output is None or "no crontab for" in output.lower():
                    output = ""
                lines = output.splitlines() if output else []
                new_lines = [line for line in lines if line.strip() != pattern.strip()]
                if lines == new_lines:
                    return True
                self.install_crontab("\n".join(new_lines) + "\n")
            return True
        except (OSError, ValueError) as e:
            return self.handle_error(f"Unable to remove from crontab: {pattern}", e, return_value = False)

    # Add a directory to the user's PATH, by the Windows or Unix route for this machine
    def add_to_path(self, src):
        if platform_info.is_windows_platform():
            return self.add_to_windows_path(src)
        return self.add_to_unix_path(src)

    # Append a directory to the user-level Windows PATH via PowerShell, unless already listed
    def add_to_windows_path(self, src):
        try:
            if self.flags.verbose:
                logger.log_info(f"Adding {src} to path")
            if not self.flags.pretend_run:

                # Get current path
                current_path = self.run_output([
                    "powershell",
                    "-Command",
                    '[Environment]::GetEnvironmentVariable("PATH", "User")'
                ])
                current_paths = []
                if current_path:
                    current_paths = [p.strip() for p in current_path.split(";") if p.strip()]
                if src.strip() in current_paths:
                    return True

                # Append path
                new_paths = ";".join(current_paths + [src])
                new_paths_escaped = new_paths.replace("`", "``").replace('"', '`"').replace("$", "`$")
                code = self.run_return_code([
                    "powershell",
                    "-Command",
                    f'[Environment]::SetEnvironmentVariable("PATH", "{new_paths_escaped}", "User")'
                ])
                return code == 0
            return True
        except (OSError, ValueError) as e:
            return self.handle_error(f"Unable to add {src} to path", e, return_value = False)

    # Append a PATH export to the first existing shell profile, defaulting to ~/.bash_profile
    def add_to_unix_path(self, src):
        try:
            if self.flags.verbose:
                logger.log_info(f"Adding {src} to path")
            if not self.flags.pretend_run:

                # Get possible profiles
                profile_candidates = [
                    "~/.bash_profile",
                    "~/.bashrc",
                    "~/.zshrc",
                    "~/.profile"
                ]

                # Get profile
                profile_file = self._find_shell_profile(profile_candidates)

                # Read current profile
                existing_content = self.read_file(profile_file)
                if not existing_content:
                    existing_content = ""

                # Add to profile
                escaped = "".join("\\" + char if char in '"\\$`' else char for char in src)
                export_line = f'export PATH="{escaped}:$PATH"\n'
                if export_line not in existing_content:
                    new_content = existing_content + "\n" + export_line + "\n"
                    return self.write_file(profile_file, new_content)
            return True
        except (OSError, ValueError) as e:
            return self.handle_error(f"Unable to add {src} to path", e, return_value = False)

    # First existing profile among the candidates, else the first one; ValueError when home is unknown
    def _find_shell_profile(self, profile_candidates):
        profile_candidates = [
            self.resolve_home_path(candidate) for candidate in profile_candidates]
        if profile_candidates[0].startswith("~"):
            raise ValueError("the home directory is unknown, so no profile can be found")
        for candidate in profile_candidates:
            if self.does_file_or_directory_exist(candidate):
                return candidate
        return profile_candidates[0]
