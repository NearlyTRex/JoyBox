# Imports
import secrets
import urllib.parse

# Local imports
from joybox import aimecho
from joybox import serialization
from joybox import settings
from joybox import runoptions
from joybox import logger
from . import installer_dockerapp

# Lengths the server accepts for a password
PASSWORD_LENGTHS = range(4, 17)

# Dockerfile template
#
# Upstream publishes no container image, so the server is built from a pinned
# git tag. The sqlite driver is pure Go (modernc.org/sqlite), so the binary can
# be built without cgo and shipped on a bare runtime image.
DOCKERFILE_TEMPLATE = """
ARG OSCAR_BUILDER_IMAGE
ARG OSCAR_RUNTIME_IMAGE
ARG OSCAR_ECHO_IMAGE

FROM ${OSCAR_BUILDER_IMAGE} AS builder
ARG OSCAR_VERSION
RUN apk add --no-cache git
WORKDIR /src
RUN git clone --depth 1 --branch ${OSCAR_VERSION} https://github.com/mk6i/open-oscar-server.git .
RUN CGO_ENABLED=0 go build -trimpath -o open_oscar_server ./cmd/server

FROM ${OSCAR_ECHO_IMAGE} AS echo
WORKDIR /app
COPY --chmod=644 aimecho.py /app/aimecho.py
USER 65534:65534
CMD ["python3", "-I", "/app/aimecho.py"]

FROM ${OSCAR_RUNTIME_IMAGE} AS server
RUN adduser -D -u 10000 oscar && mkdir -p /data && chown oscar:oscar /data
WORKDIR /app
COPY --from=builder /src/open_oscar_server /app/open_oscar_server
USER oscar
EXPOSE 5190 8080
CMD ["/app/open_oscar_server"]
"""

# Docker compose template
#
# The server speaks a decades-old binary protocol, so the container is kept to what
# that needs: nothing writable but its data, no privileges, and no way out, since
# without masquerading its own connections never get an answer.
DOCKER_COMPOSE_TEMPLATE = """
services:
  oscar:
    build:
      context: .
      dockerfile: Dockerfile
      target: server

      # Each target needs every image named, even those it does not use
      args: &images
        OSCAR_BUILDER_IMAGE: ${OSCAR_BUILDER_IMAGE}
        OSCAR_ECHO_IMAGE: ${OSCAR_ECHO_IMAGE}
        OSCAR_RUNTIME_IMAGE: ${OSCAR_RUNTIME_IMAGE}
        OSCAR_VERSION: ${OSCAR_VERSION}
    container_name: oscar
    restart: always
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 256m
    pids_limit: 128
    ports:
      - "127.0.0.1:${OSCAR_PORT_BOS}:5190"
      - "127.0.0.1:${OSCAR_PORT_API}:8080"
    volumes:
      - oscar_data:/data
    environment:
      # Bind inside the container; Tailscale publishes the port.
      OSCAR_LISTENERS: WAN://0.0.0.0:5190

      # The hostname clients are redirected to after auth. This must be
      # reachable by the client or sign-in succeeds and then hangs.
      OSCAR_ADVERTISED_LISTENERS_PLAIN: WAN://${OSCAR_TAILNET_NAME}:${OSCAR_PORT_TAILNET}

      # Required by the server, but bound to loopback so it is not reachable.
      TOC_LISTENERS: 127.0.0.1:9898

      # Published to host loopback only: it has no login of its own.
      API_LISTENER: 0.0.0.0:8080

      # Unused protocols
      WEBAPI_ENABLED: "false"
      ICQ_LEGACY_ENABLED: "false"

      DB_PATH: /data/oscar.sqlite

      # Screen names are created through the management API. With this true,
      # anyone who reaches the port claims any name, password unchecked.
      DISABLE_AUTH: "false"

      DISABLE_MULTI_LOGIN_NOTIF: "false"
      LOG_LEVEL: ${OSCAR_LOG_LEVEL}
    healthcheck:
      test: ["CMD", "nc", "-z", "127.0.0.1", "5190"]
      interval: 30s
      timeout: 5s
      retries: 5

  # Answers every message with the same message, so AIM can be tried alone
  oscar_echo:
    build:
      context: .
      dockerfile: Dockerfile
      target: echo
      args: *images
    container_name: oscar_echo
    restart: always

    # Python as a container's first process ignores the signal to stop
    init: true
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 64m
    pids_limit: 16
    depends_on:
      - oscar
    environment:
      AIM_ECHO_HOST: oscar
      AIM_ECHO_PORT: "5190"
      AIM_ECHO_USER: ${OSCAR_ECHO_USER}
      AIM_ECHO_PASS: ${OSCAR_ECHO_PASS}

volumes:
  oscar_data:

networks:
  default:
    driver_opts:
      com.docker.network.bridge.enable_ip_masquerade: "false"
"""

# Env template
ENV_TEMPLATE = """
OSCAR_TAILNET_NAME={tailnet_name}
OSCAR_PORT_TAILNET={port_tailnet}
OSCAR_PORT_BOS={port_bos}
OSCAR_PORT_API={port_api}
OSCAR_LOG_LEVEL={log_level}
OSCAR_ECHO_USER={echo_user}
OSCAR_ECHO_PASS={echo_pass}
"""

# Runs the Open OSCAR AIM server in docker, its port published to the tailnet and its
# management API left on the server's loopback, with a user beside it that echoes messages
class Oscar(installer_dockerapp.DockerAppInstaller):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.app_name = "oscar"
        self.port_tailnet = settings.get_value("UserData.Oscar", "oscar_port_tailnet",
            default_value = "5190", throw_exception = False)
        self.port_local = settings.get_value("UserData.Oscar", "oscar_port_bos",
            default_value = "15190", throw_exception = False)
        self.tailnet_protocol = "tcp"
        self.echo_user = settings.get_value("UserData.Oscar", "oscar_echo_user",
            default_value = "EchoBot", throw_exception = False)
        self.env_values = self._get_env_values()
        self.api_url = "http://127.0.0.1:%s" % self.env_values["port_api"]

        # Templates
        self.docker_compose_template = DOCKER_COMPOSE_TEMPLATE
        self.env_template = ENV_TEMPLATE

        # Screen name created on install
        self.screen_name = settings.get_value("UserData.Oscar", "oscar_user",
            default_value = "", throw_exception = False)
        self.screen_name_pass = settings.get_value("UserData.Oscar", "oscar_pass",
            default_value = "", throw_exception = False)

        # Behavior
        self.required_settings = ["port_bos", "port_api", "echo_user"]
        self.source_files.append(aimecho.__file__)

        # Backup
        # A single SQLite file holding accounts, buddy lists and offline messages.
        self.backup_label = "Oscar"
        self.backup_volumes = ["oscar_data"]

    # The .env template values
    def _get_env_values(self):
        return {
            "port_tailnet": self.port_tailnet,
            "port_bos": self.port_local,
            "port_api": settings.get_value("UserData.Oscar", "oscar_port_api",
                default_value = "18080", throw_exception = False),
            "log_level": settings.get_value("UserData.Oscar", "oscar_log_level",
                default_value = "info", throw_exception = False),
            "echo_user": self.echo_user,

            # Nobody else signs in as the echo user, so each deploy gives it a new password
            "echo_pass": secrets.token_hex(8)
        }

    # The echo user's session, which is there while it is signed in
    def get_health_url(self):
        return f"{self.api_url}/session/{urllib.parse.quote(str(self.echo_user))}"

    # An install made before the echo user, or with another one, is out of date
    def get_marker_contents(self):
        return f"{super().get_marker_contents().strip()} {self.echo_user}\n"

    # Whether the echo user is somebody else than the configured screen name, whose password
    # it would replace; AIM ignores case and spaces in names
    def _is_echo_user_separate(self):
        names = [(name or "").replace(" ", "").lower() for name in (self.echo_user, self.screen_name)]
        return names[0] != names[1]

    # Whether the password is unset or a length the server accepts
    def _is_password_usable(self):
        return not self.screen_name_pass or len(self.screen_name_pass) in PASSWORD_LENGTHS

    # Stage a file in /tmp and move it into the app dir; False when it cannot be written
    def _write_app_file(self, name, contents):
        tmp_path = f"/tmp/{self.app_name}.{name}"
        if not self.connection.write_file(tmp_path, contents):
            logger.log_error(f"Unable to write {name} for {self.app_name}")
            return False
        self.connection.move_file_or_directory(tmp_path, f"{self.get_app_dir()}/{name}")
        return True

    # Write the Dockerfile and the echo client into the app dir, then run the docker app
    # install; False when a screen name's settings are ones the server would refuse
    def install(self):
        if not self._is_password_usable():
            logger.log_error("oscar_pass must be %d to %d characters long, which is all AIM allows" % (
                PASSWORD_LENGTHS.start, PASSWORD_LENGTHS.stop - 1))
            return False
        if not self._is_echo_user_separate():
            logger.log_error("oscar_echo_user must be a different screen name than oscar_user")
            return False

        # Write what the containers are made from before the base class runs compose build
        logger.log_info("Writing dockerfile and echo client")
        self.connection.make_directory(self.get_app_dir())
        if not self._write_app_file("Dockerfile", DOCKERFILE_TEMPLATE):
            return False
        if not self._write_app_file("aimecho.py", serialization.read_text_file(aimecho.__file__)):
            return False
        return super().install()

    # Create the configured screen name, then the echo user, and wait for it to sign in, which
    # shows that AIM works; False when any of them fails
    def post_install(self):
        if self.flags.pretend_run:
            return True
        if not self.wait_for_http(f"{self.api_url}/user"):
            logger.log_error("The Oscar management API did not answer, so no screen names were created")
            return False

        # Screen names are otherwise created through the management API by hand
        if not self.screen_name or not self.screen_name_pass:
            logger.log_info("Set oscar_user and oscar_pass to create a screen name on install")
        elif not self._set_screen_name(self.screen_name, self.screen_name_pass):
            return False
        return self._set_screen_name(self.echo_user, self.env_values["echo_pass"]) and self._wait_for_echo_user()

    # Create a screen name through the management API, or reset its password when it exists
    def _set_screen_name(self, screen_name, password):
        logger.log_info(f"Creating the Oscar screen name {screen_name}")
        payload = {"screen_name": screen_name, "password": password}
        status = self.call_local_api("POST", f"{self.api_url}/user", payload)
        if status == "409":
            logger.log_info(f"{screen_name} already exists; setting its password")
            status = self.call_local_api("PUT", f"{self.api_url}/user/password", payload)
        if status not in ["201", "204"]:
            logger.log_error(f"Unable to create the Oscar screen name {screen_name} (HTTP {status})")
            return False
        return True

    # Whether the echo user signs in within a minute
    def _wait_for_echo_user(self):
        logger.log_info(f"Waiting for {self.echo_user} to sign in")
        script = f"for i in $(seq 1 60); do curl -sf -o /dev/null {self.get_health_url()} && exit 0; sleep 1; done; exit 1"
        if self.connection.run_return_code(["sh", "-c", script]) != 0:
            logger.log_error(f"{self.echo_user} did not sign in; see 'docker logs oscar_echo' on the server")
            return False
        return True
