# Imports
import importlib

# Local imports

# Get paramiko, imported on first use since only SSH connections need it
def get_paramiko():
    return importlib.import_module("paramiko")

# The errors an SSH session or SFTP transfer fails with
def get_ssh_errors():
    return (get_paramiko().SSHException, OSError, EOFError)
