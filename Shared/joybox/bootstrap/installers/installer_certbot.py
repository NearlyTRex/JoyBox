# Imports
import os
import uuid

# Local imports
from joybox.bootstrap import constants
from joybox import settings
from joybox import serverinfo
from joybox.connection import ConnectionLocal
from joybox import runoptions
from joybox import logger
from . import installer

# Nginx config template
NGINX_CONFIG_TEMPLATE = """
server {{
    listen 80;
    listen [::]:80;

    server_name {domain};

    location /.well-known/acme-challenge/ {{
        root /var/www/html;
    }}

    location / {{
        return 301 https://$host$request_uri;
    }}
}}

server {{
    listen 443 ssl;
    listen [::]:443 ssl;

    server_name {domain};

    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;

    # Shared TLS policy and security headers
    include /etc/nginx/snippets/ssl-params.conf;

    # Whatever serves the apex owns this snippet: nginx installs a static
    # fallback, wordpress replaces it with a proxy block.
    include /etc/nginx/snippets/apex-root.conf;
}}
"""

# Installs certbot and the TLS certificate for the domain and its app subdomains,
# from Let's Encrypt, mkcert or a self-signed cert as tls_mode says
class Certbot(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.domain_name = serverinfo.get_domain_name()
        self.domain_contact = serverinfo.get_domain_contact()
        self.tls_mode = serverinfo.get_tls_mode()
        self.subdomains = [
            settings.get_value("UserData.Cockpit", "cockpit_subdomain"),
            settings.get_value("UserData.Wordpress", "wordpress_subdomain"),
            settings.get_value("UserData.Jenkins", "jenkins_subdomain"),
            settings.get_value("UserData.Audiobookshelf", "audiobookshelf_subdomain"),
            settings.get_value("UserData.Navidrome", "navidrome_subdomain"),
            settings.get_value("UserData.Kanboard", "kanboard_subdomain"),
            settings.get_value("UserData.Oscar", "oscar_subdomain"),
            settings.get_value("UserData.FitLog", "fitlog_subdomain"),
        ]
        self.fully_qualified_domains = [self.domain_name] + [f"{sub}.{self.domain_name}" for sub in self.subdomains]
        self.nginx_config_values = {
            "domain": self.domain_name
        }

    # Remote Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.REMOTE_UBUNTU,
        ]

    # Whether /usr/bin/certbot exists, the certbot manager finds a cert for the domain and
    # the default entry is the one serving it rather than nginx's own
    def is_installed(self):
        if not self.connection.does_file_or_directory_exist("/usr/bin/certbot"):
            return False
        if self.connection.run_return_code([self.cert_manager_tool, "check", self.domain_name], sudo = True) != 0:
            return False
        return self.connection.run_return_code(
            ["grep", "-q", self.get_cert_dir(), "/etc/nginx/sites-available/default"]) == 0

    # The letsencrypt live directory the domain's certificate goes in
    def get_cert_dir(self):
        return f"/etc/letsencrypt/live/{self.domain_name}"

    # Issue a cert for every domain with mkcert on the workstation and copy it to
    # the target; False when mkcert fails or produces nothing
    def install_mkcert_cert(self):

        # mkcert has to run on the workstation, not the target: it signs with the
        # local CA that "mkcert -install" put in this machine's trust store, which
        # is what stops the browser warning. The target only receives the leaf.
        logger.log_info("Issuing a mkcert certificate on the local machine")
        local_connection = ConnectionLocal(self.flags, self.options)
        local_dir = local_connection.make_temporary_directory()
        if not local_dir:
            logger.log_error("Could not create a temporary directory for mkcert")
            return False

        local_cert = os.path.join(local_dir, "fullchain.pem")
        local_key = os.path.join(local_dir, "privkey.pem")
        code = local_connection.run_return_code([
            "mkcert",
            "-cert-file", local_cert,
            "-key-file", local_key] + self.fully_qualified_domains)
        if code != 0:
            logger.log_error("mkcert failed. Is it installed, and has 'mkcert -install' been run?")
            local_connection.remove_file_or_directory(local_dir)
            return False

        cert_contents = local_connection.read_file(local_cert)
        key_contents = local_connection.read_file(local_key)
        local_connection.remove_file_or_directory(local_dir)
        if not cert_contents or not key_contents:
            logger.log_error("mkcert produced no certificate")
            return False
        return self.write_cert_pair(cert_contents, key_contents)

    # Have the certbot manager self-sign a cert for every domain on the target
    def install_selfsigned_cert(self):

        # No local dependency, but nothing trusts the result - browsers warn once.
        # The certbot manager makes it, under the account's sudo grant.
        logger.log_info("Generating a self-signed certificate on the target")
        self.connection.run_checked(
            [self.cert_manager_tool, "selfsign"] + self.fully_qualified_domains, sudo = True)
        return True

    # Stage a cert and key in a private /tmp dir on the target and have the certbot
    # manager install them; False when staging fails
    def write_cert_pair(self, cert_contents, key_contents):

        # Staged in a directory only the account can enter, then installed by the
        # certbot manager, which the account's sudo grant covers
        staging_dir = f"/tmp/joybox-cert-{uuid.uuid4().hex[:8]}"
        if not self.connection.make_directory(staging_dir):
            logger.log_error("Could not stage the certificate on the target")
            return False
        try:
            self.connection.change_permission(staging_dir, "700")
            staged = {}
            for filename, contents in [("fullchain.pem", cert_contents), ("privkey.pem", key_contents)]:
                staged[filename] = f"{staging_dir}/{filename}"
                if not self.connection.write_file(staged[filename], contents):
                    logger.log_error(f"Could not stage {filename} on the target")
                    return False
            self.connection.run_checked([
                self.cert_manager_tool, "install_pair", self.domain_name,
                staged["fullchain.pem"], staged["privkey.pem"]], sudo = True)
        finally:
            self.connection.remove_file_or_directory(staging_dir)
        logger.log_info(f"Installed certificate to {self.get_cert_dir()}")
        return True

    # apt-get install certbot and its nginx plugin, issue the cert per tls_mode
    # (adding a renew cron for Let's Encrypt), write the default nginx entry, restart nginx;
    # False when a step fails
    def install(self):

        # Install certbot
        logger.log_info("Installing certbot")
        self.connection.run_checked([self.aptget_tool, "update"], sudo = True)
        self.connection.run_checked([self.aptget_tool, "install", "-y", "certbot"], sudo = True)
        self.connection.run_checked([self.aptget_tool, "install", "-y", "python3-certbot-nginx"], sudo = True)

        # Issue the certificate
        if not self._issue_certificate():
            return False

        # Update default entry
        logger.log_info("Creating default entry")
        if not self.install_nginx_conf("default", NGINX_CONFIG_TEMPLATE.format(**self.nginx_config_values)):
            return False

        # Restart nginx
        logger.log_info("Restarting nginx")
        self.connection.run_checked([self.nginx_manager_tool, "systemctl", "restart"], sudo = True)
        return True

    # Issue the cert the tls_mode asks for; False on a failure or an unknown mode
    def _issue_certificate(self):

        # Let's Encrypt cannot validate a domain that only resolves on this
        # workstation, so the local modes substitute a cert at the same path
        # rather than changing what the app templates point at.
        if self.tls_mode == "letsencrypt":
            if not self.domain_contact:
                logger.log_error("Let's Encrypt needs a contact address (server_N_domain_contact)")
                return False
            logger.log_info("Registering cert")
            self.connection.run_checked([self.cert_manager_tool, "register", self.domain_contact] + self.fully_qualified_domains, sudo = True)

            # Add cert renewal
            logger.log_info("Adding cert renewal")
            self.connection.add_to_crontab(f"0 3 * * * {self.cert_manager_tool} renew")
            return True
        if self.tls_mode == "mkcert":
            return self.install_mkcert_cert()
        if self.tls_mode == "selfsigned":
            return self.install_selfsigned_cert()
        logger.log_error(f"Unknown tls_mode '{self.tls_mode}' (expected letsencrypt, mkcert or selfsigned)")
        return False

    # Drop the renew cron in letsencrypt mode, then apt-get remove certbot and its nginx plugin
    def uninstall(self):

        # Remove cert renewal (only the letsencrypt mode ever adds one)
        if self.tls_mode == "letsencrypt":
            logger.log_info("Removing cert renewal")
            self.connection.remove_from_crontab(f"0 3 * * * {self.cert_manager_tool} renew")

        # Uninstall certbot
        logger.log_info("Uninstalling certbot")
        self.connection.run_checked([self.aptget_tool, "remove", "-y", "certbot"], sudo = True)
        self.connection.run_checked([self.aptget_tool, "remove", "-y", "python3-certbot-nginx"], sudo = True)
        return True
