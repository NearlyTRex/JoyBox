# Local imports
from joybox import logger
from joybox.bootstrap.installers.installer.target import InstallerTarget

# Puts secrets, nginx configs and downloaded scripts on the target
class InstallerFiles(InstallerTarget):

    # Write a file only its owner can read, created that way before anything is
    # in it so the contents are never readable by anyone else
    def write_secret_file(self, path, contents):
        if self.connection.run_return_code(["install", "-m", "600", "/dev/null", path]) != 0:
            return False
        return self.connection.write_file(path, contents)

    # Write the contents to /tmp/<file_name>, run the nginx manager action on it
    # and delete it; False, logged, when that file cannot be written
    def run_nginx_manager_on_file(self, action, file_name, contents):
        tmp_path = f"/tmp/{file_name}"
        if not self.connection.write_file(tmp_path, contents):
            logger.log_error(f"Unable to write {tmp_path} for the nginx manager")
            return False
        self.connection.run_checked([self.nginx_manager_tool, action, tmp_path], sudo = True)
        self.connection.remove_file_or_directory(tmp_path)
        return True

    # Have the nginx manager install and enable a site config; False, logged,
    # when its staging file cannot be written
    def install_nginx_conf(self, conf_name, contents):
        if not self.run_nginx_manager_on_file("install_conf", conf_name, contents):
            return False
        self.connection.run_checked([self.nginx_manager_tool, "link_conf", conf_name], sudo = True)
        return True

    # Have the nginx manager install a snippet; False, logged, when its staging
    # file cannot be written. Snippets are included by server blocks owned by
    # other components, so ownership can move without a second server_name.
    def install_nginx_snippet(self, snippet_name, contents):
        return self.run_nginx_manager_on_file("install_snippet", snippet_name, contents)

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
