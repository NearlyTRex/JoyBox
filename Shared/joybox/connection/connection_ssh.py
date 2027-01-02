# Imports
import shlex
import time

# Local imports
from joybox import runtime, cmdline
from joybox import logger
from . import sftpfiles
from . import sshlibrary

# Connection to a remote host over paramiko: commands via exec_command, file contents and uploads via SFTP
class ConnectionSSH(sftpfiles.SftpFilesMixin):

    # Remote home, as SFTP resolves the login directory; cached after the first lookup, None when not connected
    def get_home_directory(self):
        if self.remote_home_directory:
            return self.remote_home_directory
        try:
            if not self.shared_client.client:
                return None
            sftp = self._open_sftp()
            try:
                self.remote_home_directory = sftp.normalize(".")
            finally:
                sftp.close()
        except sshlibrary.get_ssh_errors() as e:
            self.handle_error("Unable to resolve remote home directory", e)
            return None
        return self.remote_home_directory

    # Run every command and file write from here on as root, giving sudo the account's password;
    # False, changing nothing, when sudo refuses it. Not for run_interactive
    def become_root(self, password):
        self.sudo_password = password
        if self.run_return_code(["true"]) == 0:
            return True
        self.sudo_password = None
        return False

    # Prefix sudo -n, so a password prompt fails instead of hanging the remote command; with a
    # password to give, sudo -S, ignoring any earlier login so it always reads the password
    def mark_command_as_sudo(self, cmd):
        prefix = "sudo -n" if self.sudo_password is None else "sudo -k -S -p ''"
        if isinstance(cmd, str):
            return f"{prefix} {cmd}"
        if isinstance(cmd, list):
            return shlex.split(prefix) + cmd
        return cmd

    # Start a prepared command, answering sudo on its input; its stdout and stderr
    def _start_command(self, ssh_client, cmd):
        stdin, stdout, stderr = ssh_client.exec_command(command = cmd, get_pty = self.options.shell)
        if self.sudo_password is not None:
            stdin.write(self.sudo_password + "\n")
            stdin.flush()
            stdin.channel.shutdown_write()
        return stdout, stderr

    # Add a directory to PATH by the Unix route, as SSH targets are Unix hosts whatever this machine runs
    def add_to_path(self, src):
        return self.add_to_unix_path(src)

    # Wrap a command string with exports for the option env and a cd to the option cwd, ~ mapped to $HOME
    def process_command(self, cmd):
        parts = []
        if self.options.env:
            env_vars = " ".join([f"export {key}={shlex.quote(value)}" for key, value in self.options.env.items()])
            parts.append(env_vars)
        if self.options.cwd:
            cwd = self.options.cwd
            if cwd == "~":
                cwd = "\"$HOME\""
            elif cwd.startswith("~/"):
                cwd = "\"$HOME\"/" + shlex.quote(cwd[2:])
            else:
                cwd = shlex.quote(cwd)
            parts.append(f"cd {cwd}")
        parts.append(cmd)
        return " && ".join(parts)

    # Prepare the command and hand it to run; pretend_result on a pretend run, error_result on error
    def _run_prepared_command(self, cmd, sudo, run, pretend_result, error_result):
        try:
            if not self.shared_client.client:
                raise ConnectionError("SSH client not initialized")
            cmd = cmdline.create_command_string(cmd, style = "posix")
            if sudo or self.sudo_password is not None:
                cmd = self.mark_command_as_sudo(cmd)
            if self.flags.verbose:
                self.print_command(cmd)
            if self.flags.pretend_run:
                return pretend_result
            return run(self.shared_client.client, self.process_command(cmd))
        except sshlibrary.get_ssh_errors() as e:
            logger.log_error(e)
            if self.flags.exit_on_failure:
                runtime.quit_program()
            return error_result

    # Run over exec_command and return stripped stdout, plus stderr when the options ask; empty on error
    def run_output(self, cmd, sudo = False):
        def run(ssh_client, cmd):
            stdout, stderr = self._start_command(ssh_client, cmd)
            output = stdout.read()
            error = stderr.read()
            output = cmdline.clean_command_output(output.strip())
            error = cmdline.clean_command_output(error.strip())
            if self.options.include_stderr and error:
                return output + "\n" + error
            return output
        return self._run_prepared_command(cmd, sudo, run, pretend_result = "", error_result = "")

    # Run over exec_command and return the remote exit status; 1 on error
    def run_return_code(self, cmd, sudo = False):
        def run(ssh_client, cmd):
            stdout, _ = self._start_command(ssh_client, cmd)
            return stdout.channel.recv_exit_status()
        return self._run_prepared_command(cmd, sudo, run, pretend_result = 0, error_result = 1)

    # Run over exec_command, streaming its stdout and stderr to the log; returns the exit status, 1 on error
    def run_blocking(self, cmd, sudo = False):
        def run(ssh_client, cmd):
            stdout, _ = self._start_command(ssh_client, cmd)
            channel = stdout.channel
            channel.set_combine_stderr(True)
            self.stream_command_output(iter(lambda: channel.recv(4096), b""))
            return channel.recv_exit_status()
        return self._run_prepared_command(cmd, sudo, run, pretend_result = 0, error_result = 1)

    # Run inside a remote login shell, logging its output when verbose; returns the exit status, 1 on error
    def run_interactive(self, cmd, sudo = False):
        def run(ssh_client, cmd):
            channel = ssh_client.invoke_shell()
            try:
                channel.settimeout(5.0)
                channel.send(cmd + "\nexit $?\n")
                self._drain_shell_channel(channel)
                return channel.recv_exit_status()
            finally:
                channel.close()
        return self._run_prepared_command(cmd, sudo, run, pretend_result = 0, error_result = 1)

    # Read shell output until the exit status is ready, logging each chunk when verbose
    def _drain_shell_channel(self, channel):
        while True:
            if channel.recv_ready():
                data = channel.recv(1024).decode("utf-8", errors="ignore")
                if self.flags.verbose:
                    logger.log_info(data.strip())
            elif channel.exit_status_ready():
                break
            else:
                time.sleep(0.1)

    def _run_operation(self, cmd, sudo, message):
        try:
            self.run_checked(cmd, sudo = sudo, throw_exception = True)
            return True
        except sshlibrary.get_ssh_errors() + (ValueError,) as e:
            return self.handle_error(message, e)

    # Create the remote directory and parents by mkdir -p
    def make_directory(self, src, sudo = False):
        return self._run_operation(["mkdir", "-p", src], sudo, f"Unable to make directory {src}")

    # Delete the remote path by rm -rf
    def remove_file_or_directory(self, src, sudo = False):
        return self._run_operation(["rm", "-rf", "--", src], sudo, f"Unable to remove {src}")

    # Copy within the remote host by cp -r
    def copy_file_or_directory(self, src, dest, sudo = False):
        return self._run_operation(["cp", "-r", src, dest], sudo, f"Unable to copy {src} to {dest}")

    # Move within the remote host by mv
    def move_file_or_directory(self, src, dest, sudo = False):
        return self._run_operation(["mv", src, dest], sudo, f"Unable to move {src} to {dest}")

    # Symlink on the remote host by ln -sf
    def link_file_or_directory(self, src, dest, sudo = False):
        return self._run_operation(["ln", "-sf", src, dest], sudo, f"Unable to link {src} to {dest}")

    # Fetch the URL on the remote host by curl -fL, failing on HTTP errors
    def download_file(self, url, dest, sudo = False):
        return self._run_operation(["curl", "-fL", "-o", dest, url], sudo, f"Unable to download {url} to {dest}")

    # Unpack a tar archive already on the remote host by tar -xf
    def extract_tar_archive(self, src, dest, sudo = False):
        return self._run_operation(["tar", "-xf", src, "-C", dest], sudo, f"Unable to extract {src} to {dest}")

    # Recursive chown on the remote host
    def change_owner(self, src, owner, sudo = False):
        return self._run_operation(["chown", "-R", owner, src], sudo, f"Unable to change owner of {src}")

    # Recursive chmod on the remote host
    def change_permission(self, src, permission, sudo = False):
        return self._run_operation(["chmod", "-R", permission, src], sudo, f"Unable to change permissions of {src}")
