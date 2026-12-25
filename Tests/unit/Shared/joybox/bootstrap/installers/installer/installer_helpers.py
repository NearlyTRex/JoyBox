# Local imports
from joybox.bootstrap.installers import installer
from joybox import runoptions
from fakes import RecordingConnection


REMOTE_HOME = "/home/deploy"


def build():
    connection = RecordingConnection(command_output = {"printf": REMOTE_HOME})
    base = installer.Installer(connection, runoptions.RunFlags(verbose = False))
    return base, connection
