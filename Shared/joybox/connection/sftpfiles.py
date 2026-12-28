# Imports
from abc import ABC
import os
import posixpath
import threading
import uuid
import concurrent.futures

# Local imports
from joybox import logger
from joybox import paths
from . import connection
from . import sshsession
from . import sshlibrary

# Reads, writes and uploads files on an SSH host over SFTP, as root through a /tmp copy
class SftpFilesMixin(sshsession.SSHSession, connection.Connection, ABC):

    # Whether the remote path exists, by an SFTP stat
    def does_file_or_directory_exist(self, src):
        try:
            if self.flags.verbose:
                logger.log_info(f"Checking existence of {src}")
            if not self.flags.pretend_run:
                sftp = self._open_sftp()
                try:
                    sftp.stat(src)
                finally:
                    sftp.close()
            return True
        except FileNotFoundError:
            return False
        except sshlibrary.get_ssh_errors() as e:
            return self.handle_error(f"Error checking existence of {src}", e)

    # Upload a local file or tree over SFTP, eight files at a time; under sudo, upload to /tmp then cp into place as root
    def transfer_files(self, src, dest, excludes = None, sudo = False):
        excludes = [] if excludes is None else excludes
        sudo = sudo or self.sudo_password is not None
        try:
            if self.flags.verbose:
                logger.log_info(f"Transferring {src} to {dest}")
            if self.flags.pretend_run:
                return True
            upload_dest = "/tmp/transfer_" + uuid.uuid4().hex if sudo else dest
            try:
                sftp = self._open_sftp()
                try:
                    uploaded = self._upload_files(sftp, self._plan_upload(sftp, src, upload_dest, excludes))
                finally:
                    sftp.close()
                if not all(uploaded):
                    return self.handle_error(f"Failed to transfer {src} to {dest}", "%d file(s) failed" % uploaded.count(False))
                if sudo:
                    return self._copy_upload_as_root(src, upload_dest, dest)
                return True
            finally:
                if sudo:
                    self.run_blocking(["rm", "-rf", "--", upload_dest])
        except sshlibrary.get_ssh_errors() + (ValueError,) as e:
            return self.handle_error(f"Failed to transfer {src} to {dest}", e)

    # Copy an upload staged in /tmp into dest as root, recursively when src is a directory
    def _copy_upload_as_root(self, src, upload_dest, dest):
        if os.path.isdir(src):
            cmds = [["mkdir", "-p", dest], ["cp", "-r", upload_dest + "/.", dest]]
        else:
            cmds = [["cp", upload_dest, dest]]
        for cmd in cmds:
            if self.run_blocking(cmd, sudo = True) != 0:
                return self.handle_error(f"Failed to transfer {src} to {dest}", "copy failed")
        return True

    def _plan_upload(self, sftp, src, dest, excludes):
        if not os.path.isdir(src):
            return [(src, dest)]
        file_tasks = []
        for dirpath, dirnames, filenames in os.walk(src):
            relative = os.path.relpath(dirpath, src)
            dirnames[:] = [name for name in dirnames
                if not paths.is_exclude_path(os.path.join(relative, name), excludes = excludes)]
            remote_dir = dest if dirpath == src else posixpath.join(dest, *relative.split(os.sep))
            if self.flags.verbose:
                logger.log_info(f"Making remote directory: {remote_dir}")
            try:
                sftp.stat(remote_dir)
            except FileNotFoundError:
                sftp.mkdir(remote_dir)
            for filename in filenames:
                if not paths.is_exclude_path(filename, excludes = excludes):
                    file_tasks.append((os.path.join(dirpath, filename), posixpath.join(remote_dir, filename)))
        return file_tasks

    def _upload_files(self, sftp, file_tasks):
        sftp_lock = threading.Lock()

        def upload_file(task):
            local_file, remote_file = task
            try:
                with sftp_lock:
                    if self.flags.verbose:
                        logger.log_info(f"Transferring file: {local_file} to {remote_file}")
                    sftp.put(local_file, remote_file)
                return True
            except sshlibrary.get_ssh_errors() as e:
                logger.log_error(f"Failed to transfer file {local_file} to {remote_file}: {e}")
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers = 8) as executor:
            return list(executor.map(upload_file, file_tasks))

    # Read a remote file over SFTP, or by sudo cat when sudo is set
    def read_file(self, src, sudo = False):
        try:
            if self.flags.verbose:
                logger.log_info(f"Reading remote file {src}")
            if self.flags.pretend_run:
                return None
            if sudo:
                return self.run_output(["cat", src], sudo = True)
            sftp = self._open_sftp()
            try:
                with sftp.file(src, "r") as f:
                    return f.read().decode()
            finally:
                sftp.close()
        except sshlibrary.get_ssh_errors() + (ValueError,) as e:
            self.handle_error(f"Unable to read file from {src}", e)
            return None

    # Write a remote file over SFTP; under sudo, write to /tmp then cp into place as root
    def write_file(self, src, contents, sudo = False):
        try:
            if self.flags.verbose:
                logger.log_info(f"Writing remote file {src}")
            if self.flags.pretend_run:
                return True
            if sudo or self.sudo_password is not None:
                code = self._write_file_as_root(src, contents)
                if code != 0:
                    return self.handle_error(f"Failed to write file {src}", "copy failed")
            else:
                sftp = self._open_sftp()
                try:
                    self._write_sftp_file(sftp, src, contents)
                finally:
                    sftp.close()
            return True
        except sshlibrary.get_ssh_errors() + (ValueError,) as e:
            return self.handle_error(f"Failed to write file {src}", e)

    # Write and flush text to a path through an open SFTP session
    def _write_sftp_file(self, sftp, path, contents):
        with sftp.file(path, "w") as remote_file:
            remote_file.write(contents)
            remote_file.flush()

    # Upload contents to a /tmp file only the account can read, cp it to dest as root, then remove it; the cp exit code
    def _write_file_as_root(self, dest, contents):
        temp_path = "/tmp/tmp_write_file_" + uuid.uuid4().hex
        sftp = self._open_sftp()
        try:
            with sftp.file(temp_path, "w") as remote_file:
                remote_file.chmod(0o600)
                remote_file.write(contents)
            code = self.run_blocking(["cp", temp_path, dest], sudo = True)
        finally:
            sftp.remove(temp_path)
            sftp.close()
        return code
