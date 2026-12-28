# Imports

# Third-party imports

# Local imports
from joybox import runoptions
from joybox.bootstrap.installers import installer_dockerapp
from fakes import RecordingConnection, TAILNET_STATUS


DEMO_RUNNING = "demo-app-1\trunning\tUp 1 minute\n"


class DemoApp(installer_dockerapp.DockerAppInstaller):
    def __init__(self, connection, flags = runoptions.RunFlags(verbose = False)):
        super().__init__(connection, flags)
        self.app_name = "demo"
        self.app_subdirs = ["data", "config"]
        self.docker_compose_template = "services: {}\n"
        self.env_template = "DOMAIN={domain}\n"
        self.env_values = {"domain": "joybox.test"}
        self.port_tailnet = "8450"
        self.port_local = "8080"
        self.required_settings = ["domain"]


class FailingWrites(RecordingConnection):
    def __init__(self, failing_fragment, **kwargs):
        super().__init__(**kwargs)
        self.failing_fragment = failing_fragment

    def write_file(self, src, contents, sudo = False):
        if self.failing_fragment in src:
            self._record("write_file", src, contents, sudo = sudo)
            return False
        return super().write_file(src, contents, sudo = sudo)


# Leave the marker a finished install writes
def mark_installed(app):
    app.connection.existing_paths.add(app.get_install_marker())
    app.connection.written_files[app.get_install_marker()] = app.get_marker_contents()


def build_demo(connection = None, installed = False, flags = None, **items):
    if connection is None:
        connection = RecordingConnection(command_output = {"docker ps -a": DEMO_RUNNING, "tailscale status": TAILNET_STATUS})
    app = DemoApp(connection, flags if flags is not None else runoptions.RunFlags(verbose = False))
    for name, value in items.items():
        setattr(app, name, value)
    if installed:
        mark_installed(app)
    return app


REMOTE_HOME = "/home/deploy"


def docker_app(purge_data = False, app_name = "testapp"):
    connection = RecordingConnection(command_output = {"printf": REMOTE_HOME})
    app = installer_dockerapp.DockerAppInstaller(connection, runoptions.RunFlags(verbose = False, purge_data = purge_data))
    app.app_name = app_name
    return app, connection
