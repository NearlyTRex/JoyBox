# Imports
import datetime
import hashlib
import inspect
import os

# Local imports
import joybox
from joybox.bootstrap import constants
from joybox.bootstrap import packages
from joybox import serverupdates
from joybox import serialization
from joybox import settings
from joybox import runoptions
from joybox import logger
from joybox.bootstrap.installers.installer_dockerapp import backup

# Shared skeleton for the Docker Compose apps: a subclass sets its name, its
# compose/env templates and their values, and the tailnet port it is reached on; this
# handles directories, staging, publishing to the tailnet and the compose lifecycle
class DockerAppInstaller(backup.DockerBackupInstaller):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)

        # App identity
        self.app_subdirs = []

        # Templates
        self.docker_compose_template = ""
        self.env_template = ""

        # Template values
        self.env_values = {}

        # Behavior
        self.port_tailnet = None
        self.port_local = None
        self.tailnet_protocol = "https"
        self.tailnet_name = ""
        self.required_settings = []
        self.quoted_settings = []

        # The files the app is set up from; its installer is always one
        self.source_files = [inspect.getfile(type(self))]

    # Stop the compose project, deleting its volumes only with --purge-data
    def compose_down(self):

        # Stop the compose project. Volumes are preserved unless --purge-data
        # was passed; "down -v" destroys databases and app data.
        app_dir = self.get_app_dir()
        down_command = self.docker_compose_command + ["--env-file", f"{app_dir}/.env", "down"]
        if self.flags.purge_data:
            logger.log_warning(f"Purging data: deleting container volumes for {self.app_name}")
            down_command += ["-v"]
        else:
            logger.log_info(f"Keeping container volumes for {self.app_name} (use --purge-data to delete)")
        self.connection.set_current_working_directory(app_dir)
        self.connection.run_checked(down_command)
        self.connection.set_current_working_directory(None)
        return True

    # Rename the app directory aside with a timestamp, or delete it with --purge-data
    def retire_app_dir(self):

        # Bind-mounted app data lives inside the app directory, so removing it
        # destroys that data even when the volumes were kept. Rename instead.
        app_dir = self.get_app_dir()
        if self.flags.purge_data:
            logger.log_warning(f"Purging data: removing {app_dir}")
            self.connection.remove_file_or_directory(app_dir)
            return True
        retired_dir = "%s.removed-%s" % (app_dir, datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
        logger.log_info(f"Preserving app directory, moving to {retired_dir}")
        self.connection.move_file_or_directory(app_dir, retired_dir)
        return True

    # Remote Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.REMOTE_UBUNTU,
        ]

    # Path of the marker file a completed install writes in the app directory
    def get_install_marker(self):
        return f"{self.get_app_dir()}/.joybox-installed"

    # What the marker of an install published the way the settings ask for holds
    def get_marker_contents(self):
        return f"{self.app_name} {self.tailnet_protocol} {self.port_tailnet}\n"

    # Whether the install marker matches the settings and every container named for
    # the app is running and not unhealthy
    def is_installed(self):
        marker = self.get_install_marker()
        if not self.connection.does_file_or_directory_exist(marker):
            return False
        if (self.connection.read_file(marker) or "").strip() != self.get_marker_contents().strip():
            return False
        containers = self.connection.run_output("docker ps -a --format '{{.Names}}\t{{.State}}\t{{.Status}}'")
        mine = [line.split("\t") for line in containers.splitlines() if self.app_name in line.split("\t")[0]]
        return bool(mine) and all(
            len(fields) == 3 and fields[1] == "running" and "(unhealthy)" not in fields[2]
            for fields in mine)

    # Env name to image ref for the app, from the pins in packages with any
    # [UserData.Images] override applied
    def get_app_images(self):

        # Central pins from packages/images.py, optionally overridden
        # per-server by the same name lowercased under [UserData.Images].
        pins = packages.docker_images.get(self.app_name, {})
        return {env_name: self.get_image_override(env_name) or pin for env_name, pin in pins.items()}

    # The [UserData.Images] setting that replaces a pin; empty without one
    def get_image_override(self, env_name):
        return settings.get_optional_text("UserData.Images", env_name.lower())

    # Whether the server runs a later version than this checkout would put on it, whose data
    # the older one may not read; logs it. A version chosen in the settings is taken as meant.
    def is_downgrade(self):
        env_path = f"{self.get_app_dir()}/.env"
        if not self.connection.does_file_or_directory_exist(env_path):
            return False
        current = serverupdates.parse_env(self.connection.read_file(env_path) or "")
        newer = [current[env_name] for env_name, pin in self.get_app_images().items()
            if serverupdates.is_newer(current.get(env_name, ""), pin) and not self.get_image_override(env_name)]
        if newer:
            logger.log_error(f"The server already runs a later version of {self.app_name}: {', '.join(newer)}")
            logger.log_error("Update this checkout of JoyBox with git pull, and re-run")
        return bool(newer)

    # A page on the server itself that answers when the app works
    def get_health_url(self):
        return f"http://127.0.0.1:{self.port_local}/"

    # What the server's nightly updates go by: the pins they may move, the files a merged
    # version must not come with changes to, the volumes to keep a copy of, and the health page
    def get_update_manifest(self):
        root = os.path.dirname(os.path.dirname(joybox.__file__))
        sources = {}
        for source_file in self.source_files:
            path = "Shared/" + os.path.relpath(source_file, root).replace(os.sep, "/")
            sources[path] = hashlib.sha256(serialization.read_binary_file(source_file) or b"").hexdigest()
        return {
            "pins": [env_name for env_name in self.get_app_images() if not self.get_image_override(env_name)],
            "sources": sources,
            "volumes": [f"{self.app_name}_{volume}" for volume in self.backup_volumes],
            "helper": self.get_helper_image(),
            "url": self.get_health_url(),
        }

    # The image pins as NAME=ref lines to append to the .env file
    def get_image_env_lines(self):

        # Compose substitutes ${VAR} from the env file, so pins reach the
        # compose template through .env rather than Python formatting.
        lines = ""
        for env_name, image_ref in self.get_app_images().items():
            lines += f"{env_name}={image_ref}\n"
        return lines

    # Whether every required setting is present and non-blank, and no quoted
    # setting holds a single quote or newline; logs the offenders
    def check_required_settings(self):

        # A missing key resolves to None and formats into templates as the
        # string "None", producing a config that looks valid and is not.
        values = dict(self.env_values, port_tailnet = self.port_tailnet, port_local = self.port_local)
        missing = [key for key in ["port_tailnet", "port_local"] + self.required_settings
            if str(values.get(key)).strip() in ["", "None"]]
        if missing:
            logger.log_error(f"Missing required settings for {self.app_name}: {', '.join(missing)}")
            logger.log_error(f"Set them in {settings.get_settings_file()} and re-run")
            return False

        # Quoted settings are written to .env inside single quotes, which keep
        # compose from expanding $ or treating " #" as a comment
        unquotable = [key for key in self.quoted_settings
            if any(char in str(self.env_values.get(key) or "") for char in ["'", "\n"])]
        if unquotable:
            logger.log_error(f"Settings for {self.app_name} cannot contain a single quote or newline: {', '.join(unquotable)}")
            return False
        return True

    # Write the compose file and a 600 .env, bring the project up, run post_install,
    # add it to the nightly backup and the tailnet, then write the install marker
    def install(self):

        # Check required settings
        logger.log_info("Checking settings")
        if not self.check_required_settings() or self.is_downgrade():
            return False
        self.tailnet_name = self.get_tailnet_name()
        if not self.tailnet_name:
            return False
        self.env_values["tailnet_name"] = self.tailnet_name

        # Create directories
        logger.log_info("Creating directories")
        app_dir = self.get_app_dir()
        self.connection.make_directory(app_dir)
        self.connection.change_permission(app_dir, "700")
        self.connection.remove_file_or_directory(self.get_install_marker())
        for subdir in self.app_subdirs:
            self.connection.make_directory(f"{app_dir}/{subdir}")

        # Write docker compose and env
        if not self._write_compose_files(app_dir):
            return False

        # Start docker
        logger.log_info("Starting docker")
        self.connection.set_current_working_directory(app_dir)
        self.connection.run_checked(self.docker_compose_command + ["--env-file", f"{app_dir}/.env", "up", "-d", "--build"])
        self.connection.set_current_working_directory(None)

        # Finish up
        return self.post_install() and self._publish()

    # Add the running app to the nightly backup and updates and to the tailnet, then write the
    # install marker
    def _publish(self):

        # Include it in the nightly backup and updates
        if not self.write_nightly_script():
            return False
        manifest_path = f"{self.get_app_dir()}/{serverupdates.MANIFEST_NAME}"
        if not self.connection.write_file(manifest_path, serialization.format_json_string(self.get_update_manifest(), indent = 4) + "\n"):
            logger.log_error(f"Unable to write {manifest_path}")
            return False

        # Publish last, so nobody meets an app before its login is set
        self.serve_to_tailnet(self.port_tailnet, self.port_local, self.tailnet_protocol)
        logger.log_info(f"{self.app_name} is at {self.get_tailnet_address()} on your tailnet")
        return self.connection.write_file(self.get_install_marker(), self.get_marker_contents())

    # Refresh the nightly backup script, which holds the backup settings
    def update(self):
        return self.write_nightly_script()

    # Stage the compose file and the 600 .env in /tmp and move them into app_dir;
    # False when either cannot be written
    def _write_compose_files(self, app_dir):

        # Write docker compose
        logger.log_info("Writing docker compose")
        compose_tmp_path = f"/tmp/{self.app_name}.docker-compose.yml"
        if not self.connection.write_file(compose_tmp_path, self.docker_compose_template):
            logger.log_error(f"Unable to write docker compose for {self.app_name}")
            return False
        self.connection.move_file_or_directory(compose_tmp_path, f"{app_dir}/docker-compose.yml")

        # Write docker env
        logger.log_info("Writing docker env")
        env_tmp_path = f"/tmp/{self.app_name}.env"
        env_contents = self.env_template.format(**self.env_values) + self.get_image_env_lines()
        if not self.connection.write_file(env_tmp_path, env_contents):
            logger.log_error(f"Unable to write docker env for {self.app_name}")
            return False

        # The env file holds database and admin passwords, so lock it down
        # while it is still staged in a world-readable /tmp.
        self.connection.change_permission(env_tmp_path, "600")
        self.connection.move_file_or_directory(env_tmp_path, f"{app_dir}/.env")
        self.connection.change_permission(f"{app_dir}/.env", "600")
        return True

    # Where the app is reached on the tailnet, known once an install has looked up the name
    def get_tailnet_address(self):
        address = f"{self.tailnet_name}:{self.port_tailnet}"
        return f"https://{address}" if self.tailnet_protocol == "https" else address

    # Setup an app runs once its containers are up; the base has none and returns True
    def post_install(self) -> bool:
        return True

    # Send a JSON payload to a URL with curl from the server via a private file;
    # the HTTP status code as a string, empty when staging fails
    def call_local_api(self, method, url, payload):

        # The payload carries a password, so it goes through a private file
        # rather than the command line
        payload_path = f"{self.get_app_dir()}/.api-payload.json"
        if not self.write_secret_file(payload_path, serialization.format_json_string(payload)):
            logger.log_error(f"Unable to stage the API request for {self.app_name}")
            return ""
        status = self.connection.run_output([
            "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-X", method,
            "-H", "Content-Type: application/json", "--data-binary", f"@{payload_path}", url])
        self.connection.remove_file_or_directory(payload_path)
        return (status or "").strip()

    # Whether the URL answers with any HTTP status within the timeout, in seconds
    def wait_for_http(self, url, timeout_seconds = 180):
        logger.log_info(f"Waiting for {self.app_name} to answer at {url}")
        script = ('for i in $(seq 1 %d); do '
                  '[ "$(curl -s -o /dev/null -w %%{http_code} %s)" != "000" ] && exit 0; '
                  'sleep 1; done; exit 1') % (timeout_seconds, url)
        return self.connection.run_return_code(["sh", "-c", script]) == 0

    # Whether the service's container reports healthy, or running when it has no
    # healthcheck, within the timeout in seconds
    def wait_for_service_health(self, service, timeout_seconds = 300):

        # Compose only guarantees the container started; an app behind it may
        # still be initialising.
        logger.log_info(f"Waiting for {service} to become healthy")
        lookup = self.get_container_lookup(service)
        script = """set -eu
for i in $(seq 1 %d); do
    CID="$(%s)"
    if [ -n "$CID" ]; then
        STATUS="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$CID" 2>/dev/null || echo starting)"
        if [ "$STATUS" = "healthy" ] || [ "$STATUS" = "running" ]; then
            echo "%s is $STATUS"
            exit 0
        fi
    fi
    sleep 1
done
echo "Timed out waiting for %s"
exit 1
""" % (timeout_seconds, lookup, service, service)
        return self.connection.run_return_code(["sh", "-c", script]) == 0

    # Stop publishing the app, stop the project and retire its directory
    def uninstall(self):
        logger.log_info("Removing it from the tailnet")
        self.unserve_from_tailnet(self.port_tailnet, self.tailnet_protocol)

        # Take it out of the nightly backup and updates
        for path in [self.get_nightly_script_path(), f"{self.get_app_dir()}/{serverupdates.MANIFEST_NAME}"]:
            if self.connection.does_file_or_directory_exist(path):
                self.connection.remove_file_or_directory(path)

        # Stop docker
        logger.log_info("Stopping docker")
        self.compose_down()

        # Retire directory
        logger.log_info("Retiring directory")
        self.retire_app_dir()
        return True
