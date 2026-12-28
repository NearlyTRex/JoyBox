# Local imports
from joybox import logger
from joybox.bootstrap.installers.installer.target import InstallerTarget

# Puts secrets and downloaded scripts on the target
class InstallerFiles(InstallerTarget):

    # Write a file only its owner can read, created that way before anything is
    # in it so the contents are never readable by anyone else
    def write_secret_file(self, path, contents):
        if self.connection.run_return_code(["install", "-m", "600", "/dev/null", path]) != 0:
            return False
        return self.connection.write_file(path, contents)

    # Download an installer script to /tmp, run it with the given runner and
    # arguments, then delete it; False on a nonzero exit
    def install_from_script(self, url, tmp_name, runner = "sh", args = None):
        tmp_path = f"/tmp/{tmp_name}"
        logger.log_info(f"Downloading installer from {url}")
        self.connection.download_file(url, tmp_path)
        logger.log_info("Running installer script")
        code = self.connection.run_blocking([runner, tmp_path] + list(args or []))
        self.connection.remove_file_or_directory(tmp_path)
        if code != 0:
            logger.log_error(f"Installer script failed (exit {code}): {url}")
            return False
        return True
