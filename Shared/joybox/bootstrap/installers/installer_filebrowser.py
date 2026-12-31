# Imports
import base64
import binascii
import posixpath
import re

# Local imports
from joybox import lockerinfo
from joybox import settings
from joybox import runoptions
from joybox import logger
from . import installer_dockerapp

# Docker compose template
#
# Login throttling is keyed by client IP, read from X-Forwarded-For, which Tailscale
# always overwrites. It arrives through Docker's own gateway, an address in the ranges
# Docker gives its networks.
#
# Public is for working in. The locker is writable so its files can be deleted,
# with read-only empty directories over the server's backups and over .ssh, whose
# authorized_keys would otherwise let a break-in here log in to the Storage Box.
# It is listed as it is opened rather than indexed, since walking the whole locker
# over sshfs would never finish.
#
# The admin account is synced from JoyBox.ini on every start: created on the
# first, its password reset on the rest, so the ini stays the source of truth.
# Other accounts are managed in the app. Every account must add an
# authenticator code, whose seeds are encrypted with the TOTP encryption key. The config is inline so compose fills
# it from .env like the rest of the file.
DOCKER_COMPOSE_TEMPLATE = """
services:
  filebrowser:
    image: ${FILEBROWSER_IMAGE}
    container_name: filebrowser
    restart: always
    ports:
      - "127.0.0.1:${FILEBROWSER_PORT_HTTP}:80"
    volumes:
      - ${FILEBROWSER_ROOT}:/srv
      - ${FILEBROWSER_LOCKER_ROOT}:/locker
      - data:/home/filebrowser/data
    tmpfs:
      - ${FILEBROWSER_BACKUPS_MASK}:ro,size=4k
      - /locker/.ssh:ro,size=4k
    environment:
      FILEBROWSER_CONFIG: /home/filebrowser/config.yaml
      FILEBROWSER_ADMIN_PASSWORD: ${FILEBROWSER_ADMIN_PASS}
      FILEBROWSER_TOTP_SECRET: ${FILEBROWSER_TOTP_SECRET}
    configs:
      - source: config
        target: /home/filebrowser/config.yaml
configs:
  config:
    content: |
      server:
        disableUpdateCheck: true
        sources:
          - path: /srv
            name: Public
            config:
              defaultEnabled: true
          - path: /locker
            name: Locker
            config:
              defaultEnabled: true
              private: true
              rules:
                - folderPath: "/"
                  viewable: true
      http:
        port: 80
        externalUrl: "https://${FILEBROWSER_HOST}:${FILEBROWSER_PORT_TAILNET}"
        trustProxyHeaders: true
        trustedProxies:
          - 172.16.0.0/12
          - 192.168.0.0/16
      auth:
        methods:
          password:
            enabled: true
            adminUsername: "${FILEBROWSER_ADMIN_USER}"
            minLength: 12
            signup: false
            enforcedOtp: true
volumes:
  data: {}
"""

# .env template
ENV_TEMPLATE = """
FILEBROWSER_PORT_HTTP={port_http}
FILEBROWSER_ROOT={user_root}
FILEBROWSER_LOCKER_ROOT={locker_root}
FILEBROWSER_BACKUPS_MASK={backups_mask}
FILEBROWSER_HOST={tailnet_name}
FILEBROWSER_PORT_TAILNET={port_tailnet}
FILEBROWSER_ADMIN_USER='{admin_user}'
FILEBROWSER_ADMIN_PASS='{admin_pass}'
FILEBROWSER_TOTP_SECRET='{totp_encryption_key}'
"""

# Where the locker is mounted in the container
LOCKER_MOUNT_PATH = "/locker"

# FileBrowser refuses shorter passwords
MINIMUM_ADMIN_PASS_LENGTH = 12

# Key sizes FileBrowser uses as given; anything else it stretches from a passphrase
TOTP_KEY_SIZES = [16, 24, 32]

# What the admin name may hold; it lands inside a double-quoted YAML string
ADMIN_USER_PATTERN = re.compile(r"^[A-Za-z0-9._@-]+$")

# Check a TOTP encryption key is a base64 key of a size FileBrowser uses as given
def is_totp_encryption_key(value):
    try:
        return len(base64.b64decode(str(value), validate = True)) in TOTP_KEY_SIZES
    except binascii.Error:
        return False

# FileBrowser Installer
class FileBrowser(installer_dockerapp.DockerAppInstaller):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.app_name = "filebrowser"
        self.port_tailnet = settings.get_value("UserData.FileBrowser", "filebrowser_port_tailnet")
        self.port_local = settings.get_value("UserData.FileBrowser", "filebrowser_port_http")
        self.env_values = {
            "port_tailnet": self.port_tailnet,
            "port_http": self.port_local,
            "user_root": settings.get_value("UserData.FileBrowser", "filebrowser_user_root"),
            "locker_root": settings.get_value("UserData.FileBrowser", "filebrowser_locker_root"),
            "backups_mask": "",
            "admin_user": settings.get_value("UserData.FileBrowser", "filebrowser_admin_user"),
            "admin_pass": settings.get_value("UserData.FileBrowser", "filebrowser_admin_pass"),
            "totp_encryption_key": settings.get_value("UserData.FileBrowser", "filebrowser_totp_encryption_key")
        }

        # Templates
        self.docker_compose_template = DOCKER_COMPOSE_TEMPLATE
        self.env_template = ENV_TEMPLATE

        # Behavior
        self.required_settings = ["user_root", "locker_root", "admin_user", "admin_pass", "totp_encryption_key"]
        self.quoted_settings = ["admin_user", "admin_pass", "totp_encryption_key"]

        # Backup
        self.backup_label = "FileBrowser"
        self.backup_volumes = ["data"]
        self.env_values["backups_mask"] = self.get_backups_mask()

    # Where the server's backups would show in the container's view of the locker, to be
    # covered by an empty directory; somewhere harmless when they are not in the locker
    def get_backups_mask(self):
        locker_root = posixpath.normpath(posixpath.join("/", str(self.env_values["locker_root"])))
        backup_root = posixpath.normpath(posixpath.join("/", str(self.get_backup_root())))
        if posixpath.commonpath([locker_root, backup_root]) != locker_root or locker_root == backup_root:
            return "/run/no-backups"
        return posixpath.join(LOCKER_MOUNT_PATH, posixpath.relpath(backup_root, locker_root))

    # Whether the writable folder is, or holds, the server's own backups
    def does_root_hold_backups(self):
        user_root = posixpath.normpath(posixpath.join("/", str(self.env_values["user_root"])))
        backup_root = posixpath.normpath(posixpath.join("/", str(self.get_backup_root())))
        return posixpath.commonpath([user_root, backup_root]) == user_root

    # The base checks, plus a root without the backups in it, an admin user of safe
    # characters, a long enough admin password and a valid TOTP encryption key
    def check_required_settings(self):
        if not super().check_required_settings():
            return False
        if self.does_root_hold_backups():
            logger.log_error("filebrowser_user_root holds the server's backups; use the sub-account's mount, /mnt/public")
            return False
        if not ADMIN_USER_PATTERN.match(str(self.env_values["admin_user"])):
            logger.log_error("filebrowser_admin_user may only hold letters, digits and . _ @ -")
            return False
        if len(str(self.env_values["admin_pass"])) < MINIMUM_ADMIN_PASS_LENGTH:
            logger.log_error(f"filebrowser_admin_pass must be at least {MINIMUM_ADMIN_PASS_LENGTH} characters")
            return False
        if not is_totp_encryption_key(self.env_values["totp_encryption_key"]):
            logger.log_error("filebrowser_totp_encryption_key must be a key from: openssl rand -base64 32")
            return False
        return True

    # Install as the base does, once the settings are good
    def install(self):
        if not self.check_required_settings():
            return False

        # Each cover needs a directory to sit on, which the container's own user
        # may not be allowed to make
        self.connection.make_directory(self.get_backup_root())
        self.connection.make_directory(posixpath.join(str(self.env_values["locker_root"]), lockerinfo.SSH_FOLDER))
        return super().install()
