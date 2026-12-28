# Imports
import os
from xml.etree import ElementTree

# Local imports
from joybox.bootstrap import constants
from joybox import runoptions
from joybox import logger
from joybox import pidginaccounts
from joybox import serialization
from joybox import serverinfo
from joybox import settings
from . import installer

# Pidgin AIM/ICQ plugins
# Pidgin itself comes from apt. Upstream dropped the OSCAR protocol after
# 2.14.2, so its AIM and ICQ plugins are compiled from that release against the
# installed libpurple headers (the 2.x plugin ABI is stable) and placed in the
# per-user plugin directory.
OSCAR_SOURCES = [
    "authorization.c",
    "bstream.c",
    "clientlogin.c",
    "kerberos.c",
    "encoding.c",
    "family_admin.c",
    "family_alert.c",
    "family_auth.c",
    "family_bart.c",
    "family_bos.c",
    "family_buddy.c",
    "family_chat.c",
    "family_chatnav.c",
    "family_icq.c",
    "family_icbm.c",
    "family_locate.c",
    "family_oservice.c",
    "family_popup.c",
    "family_feedbag.c",
    "family_stats.c",
    "family_userlookup.c",
    "flap_connection.c",
    "misc.c",
    "msgcookie.c",
    "odc.c",
    "oft.c",
    "oscar.c",
    "oscar_data.c",
    "peer.c",
    "peer_proxy.c",
    "rxhandlers.c",
    "snac.c",
    "tlv.c",
    "userinfo.c",
    "util.c",
    "visibility.c",
]

OSCAR_PROTOCOLS = ["aim", "icq"]

# Stands in for the config.h that upstream's configure would generate
OSCAR_CONFIG_HEADER = """\
#define PACKAGE "pidgin"
#define VERSION "{version}"
#define DISPLAY_VERSION "{version}"
#define ENABLE_NLS 1
#define HAVE_ENDIAN_H 1
#define HAVE_ICONV 1
#define HAVE_LANGINFO_CODESET 1
#define HAVE_TM_GMTOFF 1
#define SIZEOF_TIME_T 8
"""

# How an AIM account signs in to our own server. Pidgin's defaults go through AOL's
# website, which is gone, and ask for encryption, which Tailscale already provides.
AIM_SIGN_IN_SETTINGS = [
    ("login_type", "string", "md5_login"),
    ("encryption", "string", "no_encryption"),
]

# Builds Pidgin 2.14.2's AIM and ICQ plugins from source against the installed
# libpurple, puts them in ~/.purple/plugins, and sets up the account on our AIM server
class Pidgin(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.oscar_version = "2.14.2"
        self.oscar_sha256 = "19654ad276b149646371fbdac21bc7620742f2975f7399fed0ffc1a18fbaf603"
        self.archive_path = f"/tmp/pidgin-{self.oscar_version}.tar.bz2"
        self.build_dir = "/tmp/pidgin_oscar_build"

    # Local Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
        ]

    # SourceForge URL of the pinned Pidgin source tarball
    def get_source_url(self):
        return (
            f"https://downloads.sourceforge.net/project/pidgin/Pidgin/"
            f"{self.oscar_version}/pidgin-{self.oscar_version}.tar.bz2")

    # The per-user plugin directory, ~/.purple/plugins
    def get_plugin_dir(self):
        return os.path.join(os.path.expanduser("~"), ".purple", "plugins")

    # Where each protocol's lib<protocol>.so goes in the plugin directory
    def get_plugin_paths(self):
        return [os.path.join(self.get_plugin_dir(), f"lib{protocol}.so") for protocol in OSCAR_PROTOCOLS]

    # Pidgin's accounts file, ~/.purple/accounts.xml, which holds saved passwords
    def get_accounts_file(self):
        return os.path.join(os.path.expanduser("~"), ".purple", "accounts.xml")

    # Whether both the AIM and ICQ plugin files exist
    def are_plugins_installed(self):
        return all(self.connection.does_file_or_directory_exist(path) for path in self.get_plugin_paths())

    # Whether the plugins are built and an AIM account is set up for our server. The screen
    # name is not looked at, since reading it can ask to unlock 1Password.
    def is_installed(self):
        return self.are_plugins_installed() and self.has_server_account()

    # pidgin-aim and pidgin-icq as installed or missing, by their plugin files
    def get_package_status(self):
        installed = []
        missing = []
        for protocol, path in zip(OSCAR_PROTOCOLS, self.get_plugin_paths(), strict=True):
            if self.connection.does_file_or_directory_exist(path):
                installed.append(f"pidgin-{protocol}")
            else:
                missing.append(f"pidgin-{protocol}")
        return {"installed": installed, "missing": missing}

    # Whether the downloaded tarball matches its pinned sha256; always True in a pretend run
    def is_archive_verified(self):
        if self.flags.pretend_run:
            return True
        output = self.connection.run_output(["sha256sum", self.archive_path])
        return output.split(" ")[0] == self.oscar_sha256

    # Delete the downloaded tarball and the build directory in /tmp
    def clean_build(self):
        self.connection.remove_file_or_directory(self.archive_path)
        self.connection.remove_file_or_directory(self.build_dir)

    # Compile one protocol's shared library with gcc from the OSCAR sources; its
    # path, or None when gcc fails
    def build_plugin(self, protocol, source_dir, include_dir, cflags, libs):
        output_path = os.path.join(self.build_dir, f"lib{protocol}.so")
        sources = [os.path.join(source_dir, name) for name in OSCAR_SOURCES + [f"lib{protocol}.c"]]
        code = self.connection.run_blocking(
            ["gcc", "-shared", "-fPIC", "-O2", "-fvisibility=hidden",
             "-DHAVE_CONFIG_H", "-DPURPLE_PLUGINS"] +
            cflags + ["-I", source_dir, "-I", include_dir] +
            sources + ["-o", output_path] + libs)
        if code != 0:
            logger.log_error(f"Failed to build the {protocol} plugin")
            return None
        return output_path

    # Build the plugins unless they are there already, then set up the AIM account
    def install(self):
        if not self.are_plugins_installed() or self.flags.force:
            if not self.install_plugins():
                return False
        return self.set_up_account()

    # The accounts file's contents as an XML tree, a new one when there is none; None, logged,
    # when it cannot be read
    def read_accounts(self):
        path = self.get_accounts_file()
        if not self.connection.does_file_or_directory_exist(path):
            return ElementTree.Element("account", version = "1.0")
        try:
            return ElementTree.fromstring(self.connection.read_file(path) or "")
        except ElementTree.ParseError as e:
            logger.log_error(f"Unable to read Pidgin's accounts in {path}: {e}")
            return None

    # Whether an AIM account signs in to the real server the way it needs
    def has_server_account(self):
        if not self.connection.does_file_or_directory_exist(self.get_accounts_file()):
            return False
        accounts = self.read_accounts()
        if accounts is None:
            return False
        for account in accounts.findall("account"):
            values = {setting.get("name"): setting.text for setting in account.findall("settings/setting")}
            server = (values.get("server") or "").split(".")[0]
            if (account.findtext("protocol") == pidginaccounts.AIM_PROTOCOL and server == serverinfo.DEFAULT_TAILNET_HOSTNAME
                    and all(values.get(name) == value for name, _, value in AIM_SIGN_IN_SETTINGS)):
                return True
        return False

    # The real server's name on this computer's tailnet; None when the computer is not on one
    def get_server_name(self):
        output = self.connection.run_output(["tailscale", "status", "--json", "--peers=false"])
        status = serialization.parse_json_or_none(output or "")
        suffix = status.get("MagicDNSSuffix") if isinstance(status, dict) else None
        return f"{serverinfo.DEFAULT_TAILNET_HOSTNAME}.{suffix}" if suffix else None

    # Point Pidgin's account for oscar_user at the server, adding it when there is none; Pidgin
    # asks for its password. False when the account is needed but cannot be written.
    def set_up_account(self):
        if self.flags.pretend_run:
            return True
        screen_name = settings.get_value("UserData.Oscar", "oscar_user", default_value = "", throw_exception = False)
        server = self.get_server_name()
        if not screen_name or not server:
            logger.log_warning("No AIM account was set up in Pidgin; that needs oscar_user in the ini and Tailscale signed in")
            return True

        # A running Pidgin writes its own accounts back over ours
        if self.connection.run_return_code(["pgrep", "-x", "pidgin"]) == 0:
            logger.log_error("Quit Pidgin and run this again, so its AIM account can be set up")
            return False
        accounts = self.read_accounts()
        if accounts is None:
            return False
        port = settings.get_value("UserData.Oscar", "oscar_port_tailnet", default_value = "5190", throw_exception = False)
        account = pidginaccounts.find_aim_account(accounts, screen_name)
        if account is None:
            account = pidginaccounts.add_aim_account(accounts, screen_name)
        pidginaccounts.set_account_settings(account, [("server", "string", server), ("port", "int", port), *AIM_SIGN_IN_SETTINGS])

        # Write it back, readable only by the user
        path = self.get_accounts_file()
        self.connection.make_directory(os.path.dirname(path))
        contents = "<?xml version='1.0' encoding='UTF-8' ?>\n\n" + ElementTree.tostring(accounts, encoding = "unicode") + "\n"
        if not self.write_secret_file(path, contents):
            logger.log_error(f"Unable to write Pidgin's accounts to {path}")
            return False
        logger.log_info(f"Pidgin's AIM account {screen_name} signs in to {server}")
        return True

    # Download and verify the source, compile both plugins against libpurple's
    # headers and move them into the plugin dir; False when libpurple-dev is missing or a step fails
    def install_plugins(self):

        # Start install
        logger.log_info(f"Installing Pidgin AIM/ICQ plugins from Pidgin {self.oscar_version}")

        # Libpurple headers come from the aptget component
        if self.connection.run_return_code(["pkg-config", "--exists", "purple"]) != 0:
            logger.log_error("libpurple headers not found; install pidgin and libpurple-dev with the aptget component")
            return False

        # Download, verify and extract the source
        if not self._fetch_source():
            return False

        # Private headers that libpurple-dev does not ship
        source_root = os.path.join(self.build_dir, f"pidgin-{self.oscar_version}")
        source_dir = os.path.join(source_root, "libpurple", "protocols", "oscar")
        include_dir = os.path.join(self.build_dir, "include")
        if not self._write_private_headers(source_root, include_dir):
            return False

        # Build each protocol plugin
        built = self._build_plugins(source_dir, include_dir)
        if built is None:
            return False

        # Install into the per-user plugin directory
        self._install_plugins(built)

        # Verify installation
        logger.log_info("Verifying installation")
        if not self.are_plugins_installed():
            logger.log_error("Pidgin plugin installation verification failed")
            return False

        # All done
        logger.log_info("Pidgin AIM/ICQ plugins installed successfully")
        return True

    # Download the source archive, check its checksum and extract it into the build
    # dir; False after cleaning the build when a step fails
    def _fetch_source(self):
        self.clean_build()
        self.connection.download_file(self.get_source_url(), self.archive_path)
        if not self.is_archive_verified():
            logger.log_error("Pidgin source archive failed its checksum")
            self.clean_build()
            return False

        # Extract
        self.connection.make_directory(self.build_dir)
        code = self.connection.run_blocking(
            [self.tar_tool, "-xjf", self.archive_path, "-C", self.build_dir])
        if code != 0:
            logger.log_error("Failed to extract the Pidgin source archive")
            self.clean_build()
            return False
        return True

    # Copy internal.h and write config.h into include_dir; False after cleaning the build when the write fails
    def _write_private_headers(self, source_root, include_dir):
        self.connection.make_directory(include_dir)
        self.connection.copy_file_or_directory(
            os.path.join(source_root, "libpurple", "internal.h"),
            os.path.join(include_dir, "internal.h"))
        config_header_path = os.path.join(include_dir, "config.h")
        if not self.connection.write_file(config_header_path, OSCAR_CONFIG_HEADER.format(version = self.oscar_version)):
            logger.log_error(f"Unable to write {config_header_path}")
            self.clean_build()
            return False
        return True

    # Compile each protocol plugin against libpurple; their paths, None after cleaning the build on a failure
    def _build_plugins(self, source_dir, include_dir):
        cflags = self.connection.run_output(["pkg-config", "--cflags", "purple"]).split()
        libs = self.connection.run_output(["pkg-config", "--libs", "glib-2.0"]).split()
        built = []
        for protocol in OSCAR_PROTOCOLS:
            output_path = self.build_plugin(protocol, source_dir, include_dir, cflags, libs)
            if not output_path:
                self.clean_build()
                return None
            built.append(output_path)
        return built

    # Move the built plugins into the per-user plugin dir as 644, then clean the build
    def _install_plugins(self, built):
        self.connection.make_directory(self.get_plugin_dir())
        for output_path, plugin_path in zip(built, self.get_plugin_paths(), strict=True):
            self.connection.move_file_or_directory(output_path, plugin_path)
            self.connection.change_permission(plugin_path, "644")
        self.clean_build()

    # Delete the AIM and ICQ plugin files
    def uninstall(self):

        # Start uninstall
        logger.log_info("Uninstalling Pidgin AIM/ICQ plugins")

        # Remove plugins
        for plugin_path in self.get_plugin_paths():
            if self.connection.does_file_or_directory_exist(plugin_path):
                self.connection.remove_file_or_directory(plugin_path)

        # All done
        logger.log_info("Pidgin AIM/ICQ plugins uninstalled")
        return True
