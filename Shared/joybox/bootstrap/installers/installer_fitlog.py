# Local imports
from joybox import settings
from joybox import runoptions
from joybox import logger
from . import installer_dockerapp

# Docker compose template
#
# Compose builds straight from the git tag, so FitLog's own Dockerfile is the
# one that runs. Named volumes rather than bind mounts: with userns-remap the
# container cannot write host directories, while a new volume takes the
# ownership the image gives its mount point. On first start the app clones the
# catalog into its volume, then pulls it on a timer.
DOCKER_COMPOSE_TEMPLATE = """
services:
  fitlog:
    build:
      context: ${FITLOG_REPOSITORY}#${FITLOG_VERSION}
    image: fitlog:${FITLOG_VERSION}
    container_name: fitlog
    restart: always
    ports:
      - "127.0.0.1:${FITLOG_PORT_HTTP}:8000"
    volumes:
      - fitlog_state:/data
      - fitlog_catalog:/catalog
    environment:
      FITLOG_CATALOG_URL: ${FITLOG_REPOSITORY}
      FITLOG_CATALOG_BRANCH: ${FITLOG_CATALOG_BRANCH}
      FITLOG_TIMEZONE: ${FITLOG_TIMEZONE}
      FITLOG_PULL_MINUTES: ${FITLOG_PULL_MINUTES}

      # The image trusts X-Real-IP unless told otherwise, and Tailscale passes on
      # whatever a client puts in it.
      FITLOG_TRUST_PROXY: "0"

volumes:
  fitlog_state:
  fitlog_catalog:
"""

# Env template
ENV_TEMPLATE = """
FITLOG_REPOSITORY={repository}
FITLOG_CATALOG_BRANCH={catalog_branch}
FITLOG_PORT_HTTP={port_http}
FITLOG_TIMEZONE={timezone}
FITLOG_PULL_MINUTES={pull_minutes}
"""

# FitLog Installer
class FitLog(installer_dockerapp.DockerAppInstaller):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.app_name = "fitlog"
        self.port_tailnet = settings.get_value("UserData.FitLog", "fitlog_port_tailnet")
        self.port_local = settings.get_value("UserData.FitLog", "fitlog_port_http")
        self.env_values = self._get_env_values()

        # Templates
        self.docker_compose_template = DOCKER_COMPOSE_TEMPLATE
        self.env_template = ENV_TEMPLATE

        # Behavior
        self.required_settings = ["timezone"]

        # Login
        self.login_user = settings.get_value("UserData.FitLog", "fitlog_user",
            default_value = "", throw_exception = False)
        self.login_pass = settings.get_value("UserData.FitLog", "fitlog_pass",
            default_value = "", throw_exception = False)
        self.login_totp_secret = ""
        if self.login_user and self.login_pass:
            self.login_totp_secret = (settings.get_value("UserData.FitLog", "fitlog_totp_secret",
                throw_exception = False) or "").strip()

        # Backup
        # The SQLite database: food log, workout plans, settings and the login.
        # The catalog volume is a clone of the repo, so it is not backed up.
        self.backup_label = "FitLog"
        self.backup_volumes = ["fitlog_state"]

    # The .env template values, from UserData.FitLog with defaults for the optional ones
    def _get_env_values(self):
        return {
            "repository": "https://github.com/NearlyTRex/FitLog.git",
            "catalog_branch": settings.get_value("UserData.FitLog", "fitlog_catalog_branch",
                default_value = "main", throw_exception = False),
            "port_http": self.port_local,
            "timezone": settings.get_value("UserData.FitLog", "fitlog_timezone",
                default_value = "Etc/UTC", throw_exception = False),
            "pull_minutes": settings.get_value("UserData.FitLog", "fitlog_pull_minutes",
                default_value = "10", throw_exception = False)
        }

    # The base checks, plus an authenticator secret for a configured login
    def check_required_settings(self):
        if not super().check_required_settings():
            return False
        if self.login_user and self.login_pass and not self.login_totp_secret:
            logger.log_error("fitlog_totp_secret is missing; FitLog asks for an authenticator code at every login")
            logger.log_error(f"Set it in {settings.get_settings_file()} as Docs/remote-server/services.md#fitlog explains, and re-run")
            return False
        return True

    # Create the configured FitLog login through the app's CLI once it is healthy;
    # skipped when no login is set
    def post_install(self):

        # Without a login in the ini, it is created by hand
        create_command = f"cd {self.get_app_dir()} && docker compose exec fitlog fitlog user create <name>"
        if not self.login_user or not self.login_pass:
            logger.log_info("FitLog is running. Set fitlog_user and fitlog_pass, or create the login once, on the server:")
            logger.log_info(f"  {create_command}")
            return True
        if self.flags.pretend_run:
            return True
        if not self.wait_for_service_health("fitlog"):
            logger.log_error("FitLog did not start, so the login was not created")
            return False
        return self._create_login()

    # Create the configured login; an existing one keeps its password and takes the
    # configured authenticator secret
    def _create_login(self):
        logger.log_info(f"Creating the FitLog login for {self.login_user}")
        output = self._run_user_command("create", [self.login_pass, self.login_pass, self.login_totp_secret])
        if "A user already exists" in output:
            logger.log_info("FitLog already has its login; change its password with fitlog user reset-password")
            output = self._run_user_command("reset-totp", [self.login_totp_secret])
        if "exit=0" not in output:
            logger.log_error("Unable to set up the FitLog login:")
            logger.log_error(output)
            return False
        logger.log_info("FitLog login is ready, with the authenticator secret from fitlog_totp_secret")
        return True

    # Run one of the app's user commands with the answers to its prompts, which it reads
    # from stdin; its output, ending in its exit code
    def _run_user_command(self, action, answers):
        answers_path = f"{self.get_app_dir()}/.login-answers"
        if not self.write_secret_file(answers_path, "".join(f"{answer}\n" for answer in answers)):
            return "Unable to stage the answers"
        output = self.connection.run_output(["sh", "-c",
            'docker exec -i fitlog fitlog user "$1" "$2" --totp-secret < "$3" 2>&1; echo "exit=$?"',
            "sh", action, self.login_user, answers_path])
        self.connection.remove_file_or_directory(answers_path)
        return output or ""
