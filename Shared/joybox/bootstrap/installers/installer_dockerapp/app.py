# Imports
import datetime
import json

# Local imports
from joybox.bootstrap import constants
from joybox.bootstrap import packages
from joybox import settings
from joybox import runoptions
from joybox import logger
from joybox.bootstrap.installers.installer_dockerapp import backup
from joybox.bootstrap.installers import installer_nginx

# Nginx http config template
NGINX_HTTP_CONFIG_TEMPLATE = installer_nginx.build_https_site_template("""
    location / {{
        proxy_pass http://localhost:{port_http};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Cookie $http_cookie;
    }}
}}
""")

# Nginx http websocket config template
NGINX_HTTP_WEBSOCKET_CONFIG_TEMPLATE = installer_nginx.build_https_site_template("""
    location / {{
        proxy_pass http://localhost:{port_http};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Cookie $http_cookie;
    }}
}}
""")

# Shared skeleton for the Docker Compose apps: a subclass sets its name, its
# compose/env/nginx templates and their values; this handles directories,
# staging, nginx wiring and the compose lifecycle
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
        self.nginx_config_template = NGINX_HTTP_CONFIG_TEMPLATE

        # Template values
        self.env_values = {}
        self.nginx_config_values = {}

        # Behavior
        self.nginx_config_mode = "http"
        self.nginx_ports = []
        self.required_settings = []
        self.quoted_settings = []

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

    # Whether the install marker exists and every container named for the app is
    # running and not unhealthy
    def is_installed(self):
        if not self.connection.does_file_or_directory_exist(self.get_install_marker()):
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
        images = {}
        for env_name, pinned_image in packages.docker_images.get(self.app_name, {}).items():
            override = settings.get_value("UserData.Images", env_name.lower(),
                default_value = "", throw_exception = False)
            if override and override.strip():
                images[env_name] = override.strip()
            else:
                images[env_name] = pinned_image
        return images

    # The image pins as NAME=ref lines to append to the .env file
    def get_image_env_lines(self):

        # Compose substitutes ${VAR} from the env file, so pins reach the
        # compose template through .env rather than Python formatting.
        lines = ""
        for env_name, image_ref in self.get_app_images().items():
            lines += f"{env_name}={image_ref}\n"
        return lines

    # The nginx manager subcommand for an action, the stream variant in stream mode
    def get_nginx_action(self, action):
        if self.nginx_config_mode == "stream":
            return f"{action}_stream_conf"
        return f"{action}_conf"

    # Whether every required setting is present and non-blank, and no quoted
    # setting holds a single quote or newline; logs the offenders
    def check_required_settings(self):

        # A missing key resolves to None and formats into templates as the
        # string "None", producing a config that looks valid and is not.
        # Check every source holding a key so one cannot mask another's blank.
        sources = [self.env_values, self.nginx_config_values]
        def is_blank(value):
            return value is None or str(value).strip() in ["", "None"]
        missing = [key for key in self.required_settings
            if not any(key in source for source in sources)
            or any(key in source and is_blank(source[key]) for source in sources)]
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

    # Render the nginx template and have the nginx manager install and enable it
    def install_nginx_config(self):
        nginx_tmp_path = f"/tmp/{self.app_name}.conf"
        if not self.connection.write_file(nginx_tmp_path, self.nginx_config_template.format(**self.nginx_config_values)):
            logger.log_error(f"Unable to write nginx config for {self.app_name}")
            return False
        self.connection.run_checked([self.nginx_manager_tool, self.get_nginx_action("install"), nginx_tmp_path], sudo = True)
        self.connection.run_checked([self.nginx_manager_tool, self.get_nginx_action("link"), f"{self.app_name}.conf"], sudo = True)
        self.connection.remove_file_or_directory(nginx_tmp_path)
        return True

    # Have the nginx manager remove the app's nginx config
    def uninstall_nginx_config(self) -> bool:
        self.connection.run_checked([self.nginx_manager_tool, self.get_nginx_action("remove"), f"{self.app_name}.conf"], sudo = True)
        return True

    # Write the compose file and a 600 .env, add the nginx config and firewall ports,
    # bring the project up, run post_install, then write the install marker
    def install(self):

        # Check required settings
        logger.log_info("Checking settings")
        if not self.check_required_settings():
            return False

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

        # Create Nginx entry, open its ports and restart it
        if not self._configure_nginx():
            return False

        # Start docker
        logger.log_info("Starting docker")
        self.connection.set_current_working_directory(app_dir)
        self.connection.run_checked(self.docker_compose_command + ["--env-file", f"{app_dir}/.env", "up", "-d", "--build"])
        self.connection.set_current_working_directory(None)

        # Post install
        if not self.post_install():
            return False
        return self.connection.write_file(self.get_install_marker(), f"{self.app_name}\n")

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

    # Install the app's nginx config, open its firewall ports and restart nginx
    def _configure_nginx(self):

        # Create Nginx entry
        logger.log_info("Creating Nginx entry")
        if not self.install_nginx_config():
            return False

        # Open firewall ports
        if self.nginx_ports:
            logger.log_info("Opening firewall ports")
            for port in self.nginx_ports:
                self.connection.run_checked([self.nginx_manager_tool, "open_port", port], sudo = True)

        # Restart Nginx
        logger.log_info("Restarting Nginx")
        self.connection.run_checked([self.nginx_manager_tool, "systemctl", "restart"], sudo = True)
        return True

    # Setup an app runs once its containers are up; the base has none and returns True
    def post_install(self) -> bool:
        return True

    # Send a JSON payload to a URL with curl from the server via a private file;
    # the HTTP status code as a string, empty when staging fails
    def call_local_api(self, method, url, payload):

        # The payload carries a password, so it goes through a private file
        # rather than the command line
        payload_path = f"{self.get_app_dir()}/.api-payload.json"
        if not self.write_secret_file(payload_path, json.dumps(payload)):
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

    # Stop the project, retire its directory, remove the nginx config, close its
    # firewall ports and restart nginx; False when the nginx config step fails
    def uninstall(self):

        # Stop docker
        logger.log_info("Stopping docker")
        self.compose_down()

        # Retire directory
        logger.log_info("Retiring directory")
        self.retire_app_dir()

        # Remove Nginx entry
        logger.log_info("Removing Nginx entry")
        nginx_removed = self.uninstall_nginx_config()
        if not nginx_removed:
            logger.log_error(f"Removing the nginx config for {self.app_name} failed")

        # Close firewall ports
        if self.nginx_ports:
            logger.log_info("Closing firewall ports")
            for port in self.nginx_ports:
                self.connection.run_checked([self.nginx_manager_tool, "close_port", port], sudo = True)

        # Restart Nginx
        logger.log_info("Restarting Nginx")
        self.connection.run_checked([self.nginx_manager_tool, "systemctl", "restart"], sudo = True)
        return nginx_removed
