# Local imports
from joybox import runoptions
from joybox import secretstore
from joybox import serialization
from joybox import platform_info

###########################################################
# Ini defaults
###########################################################
ini_defaults = {}

# 1Password reference for a secret or personal value, by section and field
def get_secret_reference(section, field):
    return "%sPersonal/JoyBox/%s/%s" % (secretstore.SECRET_REFERENCE_PREFIX, section, field)

# UserData.Dirs
ini_defaults["UserData.Dirs"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.Dirs"]["tools_dir"] = "%USERPROFILE%\\Tools"
    ini_defaults["UserData.Dirs"]["emulators_dir"] = "%USERPROFILE%\\Emulators"
    ini_defaults["UserData.Dirs"]["cache_dir"] = "%USERPROFILE%\\Cache"
    ini_defaults["UserData.Dirs"]["repositories_dir"] = "C:\\Repositories"
    ini_defaults["UserData.Dirs"]["game_metadata_dir"] = "C:\\Repositories\\GameMetadata"
    ini_defaults["UserData.Dirs"]["file_metadata_dir"] = "C:\\Repositories\\FileMetadata"
    ini_defaults["UserData.Dirs"]["scripts_dir"] = "C:\\Repositories\\JoyBox\\Scripts"
else:
    ini_defaults["UserData.Dirs"]["tools_dir"] = "$HOME/Tools"
    ini_defaults["UserData.Dirs"]["emulators_dir"] = "$HOME/Emulators"
    ini_defaults["UserData.Dirs"]["cache_dir"] = "$HOME/Cache"
    ini_defaults["UserData.Dirs"]["repositories_dir"] = "$HOME/Repositories"
    ini_defaults["UserData.Dirs"]["game_metadata_dir"] = "$HOME/Repositories/GameMetadata"
    ini_defaults["UserData.Dirs"]["file_metadata_dir"] = "$HOME/Repositories/FileMetadata"
    ini_defaults["UserData.Dirs"]["scripts_dir"] = "$HOME/Repositories/JoyBox/Scripts"

# UserData.Protection
ini_defaults["UserData.Protection"] = {}
ini_defaults["UserData.Protection"]["general_passphrase"] = get_secret_reference("UserData.Protection", "general_passphrase")
ini_defaults["UserData.Protection"]["locker_passphrase"] = get_secret_reference("UserData.Protection", "locker_passphrase")

# UserData.Share
ini_defaults["UserData.Share"] = {}
ini_defaults["UserData.Share"]["primary_remote_locker"] = "Hetzner"
if platform_info.is_windows_platform():
    ini_defaults["UserData.Share"]["locker_local_mount_path"] = "%USERPROFILE%\\Locker"
else:
    ini_defaults["UserData.Share"]["locker_local_mount_path"] = "$HOME/Locker"
ini_defaults["UserData.Share"]["locker_local_encrypted"] = "False"
ini_defaults["UserData.Share"]["locker_local_excluded_dirs"] = ""
ini_defaults["UserData.Share"]["locker_local_passphrase"] = ""
for share_type, remote_type, remote_name in [("gdrive", "drive", "Gdrive"), ("hetzner", "sftp", "Hetzner")]:
    ini_defaults["UserData.Share"][f"locker_{share_type}_type"] = remote_type
    ini_defaults["UserData.Share"][f"locker_{share_type}_name"] = remote_name
    ini_defaults["UserData.Share"][f"locker_{share_type}_remote_path"] = "/"
    ini_defaults["UserData.Share"][f"locker_{share_type}_token"] = ""
    ini_defaults["UserData.Share"][f"locker_{share_type}_config"] = ""
    ini_defaults["UserData.Share"][f"locker_{share_type}_mount_flags"] = "no_checksum,no_modtime"
    if platform_info.is_windows_platform():
        ini_defaults["UserData.Share"][f"locker_{share_type}_mount_path"] = f"%USERPROFILE%\\Locker{share_type.title()}"
    else:
        ini_defaults["UserData.Share"][f"locker_{share_type}_mount_path"] = f"$HOME/Locker{share_type.title()}"
    if share_type == "gdrive":
        ini_defaults["UserData.Share"][f"locker_{share_type}_excluded_dirs"] = "Gaming/Roms/**,Gaming/DLC/**,Gaming/Updates/**,Development/Models/**"
        ini_defaults["UserData.Share"][f"locker_{share_type}_encrypted"] = "False"
    else:
        ini_defaults["UserData.Share"][f"locker_{share_type}_excluded_dirs"] = ""
        ini_defaults["UserData.Share"][f"locker_{share_type}_encrypted"] = "True"
    ini_defaults["UserData.Share"][f"locker_{share_type}_passphrase"] = ""
ini_defaults["UserData.Share"]["locker_hetzner_config"] = get_secret_reference("UserData.Share", "locker_hetzner_config")
ini_defaults["UserData.Share"]["locker_gdrive_config"] = get_secret_reference("UserData.Share", "locker_gdrive_config")
for share_type in ["external"]:
    if platform_info.is_windows_platform():
        ini_defaults["UserData.Share"][f"locker_{share_type}_mount_path"] = "E:\\"
    else:
        ini_defaults["UserData.Share"][f"locker_{share_type}_mount_path"] = "/media/$USER/Locker"
    ini_defaults["UserData.Share"][f"locker_{share_type}_excluded_dirs"] = ""
    ini_defaults["UserData.Share"][f"locker_{share_type}_encrypted"] = "False"
    ini_defaults["UserData.Share"][f"locker_{share_type}_passphrase"] = ""

# UserData.Cockpit
ini_defaults["UserData.Cockpit"] = {}
ini_defaults["UserData.Cockpit"]["cockpit_subdomain"] = "admin"
ini_defaults["UserData.Cockpit"]["cockpit_port_http"] = "9090"

# UserData.Wordpress
ini_defaults["UserData.Wordpress"] = {}
ini_defaults["UserData.Wordpress"]["wordpress_subdomain"] = "www"
ini_defaults["UserData.Wordpress"]["wordpress_port_http"] = "8080"
ini_defaults["UserData.Wordpress"]["wordpress_db_user"] = get_secret_reference("UserData.Wordpress", "wordpress_db_user")
ini_defaults["UserData.Wordpress"]["wordpress_db_pass"] = get_secret_reference("UserData.Wordpress", "wordpress_db_pass")
ini_defaults["UserData.Wordpress"]["wordpress_db_name"] = get_secret_reference("UserData.Wordpress", "wordpress_db_name")
ini_defaults["UserData.Wordpress"]["wordpress_db_root_pass"] = get_secret_reference("UserData.Wordpress", "wordpress_db_root_pass")
ini_defaults["UserData.Wordpress"]["wordpress_site_title"] = "JoyBox"
ini_defaults["UserData.Wordpress"]["wordpress_site_tagline"] = ""
ini_defaults["UserData.Wordpress"]["wordpress_admin_user"] = get_secret_reference("UserData.Wordpress", "wordpress_admin_user")
ini_defaults["UserData.Wordpress"]["wordpress_admin_pass"] = get_secret_reference("UserData.Wordpress", "wordpress_admin_pass")
ini_defaults["UserData.Wordpress"]["wordpress_admin_email"] = get_secret_reference("UserData.Wordpress", "wordpress_admin_email")
ini_defaults["UserData.Wordpress"]["wordpress_seed_enabled"] = "True"

# UserData.Audiobookshelf
ini_defaults["UserData.Audiobookshelf"] = {}
ini_defaults["UserData.Audiobookshelf"]["audiobookshelf_subdomain"] = "audio"
ini_defaults["UserData.Audiobookshelf"]["audiobookshelf_port_http"] = "8084"
ini_defaults["UserData.Audiobookshelf"]["audiobookshelf_audio_dir"] = "/mnt/storage/Music/Audiobook"
ini_defaults["UserData.Audiobookshelf"]["audiobookshelf_admin_user"] = get_secret_reference("UserData.Audiobookshelf", "audiobookshelf_admin_user")
ini_defaults["UserData.Audiobookshelf"]["audiobookshelf_admin_pass"] = get_secret_reference("UserData.Audiobookshelf", "audiobookshelf_admin_pass")

# UserData.Navidrome
ini_defaults["UserData.Navidrome"] = {}
ini_defaults["UserData.Navidrome"]["navidrome_subdomain"] = "music"
ini_defaults["UserData.Navidrome"]["navidrome_port_http"] = "8085"
ini_defaults["UserData.Navidrome"]["navidrome_music_dir"] = "/mnt/storage/Music"
ini_defaults["UserData.Navidrome"]["navidrome_admin_user"] = get_secret_reference("UserData.Navidrome", "navidrome_admin_user")
ini_defaults["UserData.Navidrome"]["navidrome_admin_pass"] = get_secret_reference("UserData.Navidrome", "navidrome_admin_pass")

# UserData.FileBrowser
ini_defaults["UserData.FileBrowser"] = {}
ini_defaults["UserData.FileBrowser"]["filebrowser_port_http"] = "8082"
ini_defaults["UserData.FileBrowser"]["filebrowser_port_tailnet"] = "8443"
ini_defaults["UserData.FileBrowser"]["filebrowser_user_root"] = "/mnt/public"
ini_defaults["UserData.FileBrowser"]["filebrowser_locker_root"] = "/mnt/storage"
ini_defaults["UserData.FileBrowser"]["filebrowser_admin_user"] = get_secret_reference("UserData.FileBrowser", "filebrowser_admin_user")
ini_defaults["UserData.FileBrowser"]["filebrowser_admin_pass"] = get_secret_reference("UserData.FileBrowser", "filebrowser_admin_pass")
ini_defaults["UserData.FileBrowser"]["filebrowser_totp_secret"] = get_secret_reference("UserData.FileBrowser", "filebrowser_totp_secret")

# UserData.Jenkins
ini_defaults["UserData.Jenkins"] = {}
ini_defaults["UserData.Jenkins"]["jenkins_subdomain"] = "tools"
ini_defaults["UserData.Jenkins"]["jenkins_port_http"] = "8083"
ini_defaults["UserData.Jenkins"]["jenkins_port_agent"] = "50000"
ini_defaults["UserData.Jenkins"]["jenkins_repositories_dir"] = "/mnt/repositories"
ini_defaults["UserData.Jenkins"]["jenkins_admin_user"] = get_secret_reference("UserData.Jenkins", "jenkins_admin_user")
ini_defaults["UserData.Jenkins"]["jenkins_admin_pass"] = get_secret_reference("UserData.Jenkins", "jenkins_admin_pass")

# UserData.Streaming
ini_defaults["UserData.Streaming"] = {}
ini_defaults["UserData.Streaming"]["sunshine_user"] = get_secret_reference("UserData.Streaming", "sunshine_user")
ini_defaults["UserData.Streaming"]["sunshine_pass"] = get_secret_reference("UserData.Streaming", "sunshine_pass")

# UserData.Kanboard
ini_defaults["UserData.Kanboard"] = {}
ini_defaults["UserData.Kanboard"]["kanboard_subdomain"] = "tasks"
ini_defaults["UserData.Kanboard"]["kanboard_port_http"] = "8086"
ini_defaults["UserData.Kanboard"]["kanboard_admin_user"] = get_secret_reference("UserData.Kanboard", "kanboard_admin_user")
ini_defaults["UserData.Kanboard"]["kanboard_admin_pass"] = get_secret_reference("UserData.Kanboard", "kanboard_admin_pass")

# UserData.FitLog
ini_defaults["UserData.FitLog"] = {}
ini_defaults["UserData.FitLog"]["fitlog_subdomain"] = "fit"
ini_defaults["UserData.FitLog"]["fitlog_port_http"] = "8087"
ini_defaults["UserData.FitLog"]["fitlog_timezone"] = "America/Los_Angeles"
ini_defaults["UserData.FitLog"]["fitlog_pull_minutes"] = "10"
ini_defaults["UserData.FitLog"]["fitlog_catalog_branch"] = "main"
ini_defaults["UserData.FitLog"]["fitlog_user"] = get_secret_reference("UserData.FitLog", "fitlog_user")
ini_defaults["UserData.FitLog"]["fitlog_pass"] = get_secret_reference("UserData.FitLog", "fitlog_pass")

# UserData.Backup
ini_defaults["UserData.Backup"] = {}
ini_defaults["UserData.Backup"]["backup_root"] = "/mnt/storage/Backups"
ini_defaults["UserData.Backup"]["backup_keep"] = "7"
# Public key (age1...) that backup archives are encrypted to. Leave empty to write
# plain gzip. The server only ever holds the public half, so a compromised box
# cannot read its own backup history. Kept in 1Password beside its private half.
ini_defaults["UserData.Backup"]["backup_age_recipient"] = get_secret_reference("UserData.Backup", "backup_age_recipient")
# Local path to the matching private key, used only during restore. Never written
# to the server's disk - restore stages it on tmpfs and removes it afterwards.
# Lose this and every encrypted backup is unrecoverable.
if platform_info.is_windows_platform():
    ini_defaults["UserData.Backup"]["backup_age_identity"] = "%USERPROFILE%\\.joybox-age.key"
else:
    ini_defaults["UserData.Backup"]["backup_age_identity"] = "$HOME/.joybox-age.key"
# The private key itself, kept in 1Password so every machine restores with the
# same one; the bootstrap's keys component writes it to backup_age_identity.
ini_defaults["UserData.Backup"]["backup_age_identity_key"] = get_secret_reference("UserData.Backup", "backup_age_identity_key")

# UserData.VM
# Local machines used to rehearse an install before it is run on hardware.
ini_defaults["UserData.VM"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.VM"]["vm_dir"] = "%USERPROFILE%\\VirtualMachines"
else:
    ini_defaults["UserData.VM"]["vm_dir"] = "$HOME/VirtualMachines"
ini_defaults["UserData.VM"]["vm_memory"] = "6144"
ini_defaults["UserData.VM"]["vm_vcpus"] = "4"
ini_defaults["UserData.VM"]["vm_disk_size"] = "60"
ini_defaults["UserData.VM"]["vm_ssh_port"] = "2222"

# UserData.Images
# Per-server overrides for the container image pins in packages/images.py.
# Leave commented out to track the pinned version.
ini_defaults["UserData.Images"] = {}
ini_defaults["UserData.Images"]["audiobookshelf_image"] = ""
ini_defaults["UserData.Images"]["filebrowser_image"] = ""
ini_defaults["UserData.Images"]["fitlog_version"] = ""
ini_defaults["UserData.Images"]["jenkins_image"] = ""
ini_defaults["UserData.Images"]["kanboard_image"] = ""
ini_defaults["UserData.Images"]["navidrome_image"] = ""
ini_defaults["UserData.Images"]["wordpress_image"] = ""
ini_defaults["UserData.Images"]["wordpress_cli_image"] = ""
ini_defaults["UserData.Images"]["wordpress_db_image"] = ""

# UserData.Oscar
ini_defaults["UserData.Oscar"] = {}
ini_defaults["UserData.Oscar"]["oscar_subdomain"] = "aim"
ini_defaults["UserData.Oscar"]["oscar_port_public"] = "5190"
ini_defaults["UserData.Oscar"]["oscar_port_bos"] = "15190"
ini_defaults["UserData.Oscar"]["oscar_port_api"] = "18080"
ini_defaults["UserData.Oscar"]["oscar_log_level"] = "info"
ini_defaults["UserData.Oscar"]["oscar_user"] = get_secret_reference("UserData.Oscar", "oscar_user")
ini_defaults["UserData.Oscar"]["oscar_pass"] = get_secret_reference("UserData.Oscar", "oscar_pass")

# UserData.Servers
ini_defaults["UserData.Servers"] = {}
# Server 0: the real host
ini_defaults["UserData.Servers"]["server_0_host"] = get_secret_reference("UserData.Servers", "server_0_host")
ini_defaults["UserData.Servers"]["server_0_port"] = get_secret_reference("UserData.Servers", "server_0_port")
ini_defaults["UserData.Servers"]["server_0_user"] = get_secret_reference("UserData.Servers", "server_0_user")
ini_defaults["UserData.Servers"]["server_0_pass"] = get_secret_reference("UserData.Servers", "server_0_pass")
ini_defaults["UserData.Servers"]["server_0_key_filepath"] = ""
ini_defaults["UserData.Servers"]["server_0_domain_name"] = get_secret_reference("UserData.Servers", "domain_name")
ini_defaults["UserData.Servers"]["server_0_domain_contact"] = get_secret_reference("UserData.Servers", "domain_contact")
# How the TLS certificate is obtained:
#   letsencrypt - real cert via certbot (the only option for a public server)
#   mkcert      - locally trusted cert, signed on the workstation (local testing)
#   selfsigned  - openssl cert generated on the target (local testing, browsers warn)
# All three land the cert at /etc/letsencrypt/live/<domain>/, so nothing downstream changes.
ini_defaults["UserData.Servers"]["server_0_tls_mode"] = "letsencrypt"
# Local test guest this entry points at (testvm's name, e.g. joybox-test); empty for a real host
ini_defaults["UserData.Servers"]["server_0_vm"] = ""
# Login for the admin pages, set up by provision_server
ini_defaults["UserData.Servers"]["server_0_htpasswd_user"] = get_secret_reference("UserData.Servers", "htpasswd_user")
ini_defaults["UserData.Servers"]["server_0_htpasswd_pass"] = get_secret_reference("UserData.Servers", "htpasswd_pass")
# Storage Box mounted at /mnt/storage; leave empty to use local storage instead
ini_defaults["UserData.Servers"]["server_0_storage_user"] = ""
ini_defaults["UserData.Servers"]["server_0_storage_host"] = ""
ini_defaults["UserData.Servers"]["server_0_storage_pass"] = ""
# Storage Box sub-account mounted at /mnt/public for FileBrowser, limited to its own folder
ini_defaults["UserData.Servers"]["server_0_files_user"] = ""
ini_defaults["UserData.Servers"]["server_0_files_host"] = ""
ini_defaults["UserData.Servers"]["server_0_files_pass"] = ""
# Auth key joining the server to the tailnet FileBrowser is served on
ini_defaults["UserData.Servers"]["server_0_tailscale_auth_key"] = get_secret_reference("UserData.Servers", "tailscale_auth_key")
# Server 1: the local test guest, at the address reserved for its fixed MAC on libvirt's default network
ini_defaults["UserData.Servers"]["server_1_host"] = "192.168.122.10"
ini_defaults["UserData.Servers"]["server_1_port"] = "22"
ini_defaults["UserData.Servers"]["server_1_user"] = get_secret_reference("UserData.Servers", "server_1_user")
ini_defaults["UserData.Servers"]["server_1_pass"] = get_secret_reference("UserData.Servers", "server_1_pass")
if platform_info.is_windows_platform():
    ini_defaults["UserData.Servers"]["server_1_key_filepath"] = "%USERPROFILE%\\.ssh\\id_ed25519"
else:
    ini_defaults["UserData.Servers"]["server_1_key_filepath"] = "$HOME/.ssh/id_ed25519"
ini_defaults["UserData.Servers"]["server_1_domain_name"] = get_secret_reference("UserData.Servers", "domain_name")
ini_defaults["UserData.Servers"]["server_1_tls_mode"] = "mkcert"
ini_defaults["UserData.Servers"]["server_1_vm"] = "joybox-test"
ini_defaults["UserData.Servers"]["server_1_htpasswd_user"] = get_secret_reference("UserData.Servers", "htpasswd_user")
ini_defaults["UserData.Servers"]["server_1_htpasswd_pass"] = get_secret_reference("UserData.Servers", "htpasswd_pass")
ini_defaults["UserData.Servers"]["server_1_tailscale_auth_key"] = get_secret_reference("UserData.Servers", "tailscale_auth_key")

# UserData.Scraping
ini_defaults["UserData.Scraping"] = {}
ini_defaults["UserData.Scraping"]["web_driver_type"] = "brave"
ini_defaults["UserData.Scraping"]["element_wait_seconds"] = "15"
ini_defaults["UserData.Scraping"]["fetch_retries"] = "3"
ini_defaults["UserData.Scraping"]["fetch_retry_delay_seconds"] = "2"
ini_defaults["UserData.Scraping"]["min_match_score"] = "50"
ini_defaults["UserData.Scraping"]["page_load_interval_seconds"] = "3"
ini_defaults["UserData.Scraping"]["steamgriddb_api_key"] = get_secret_reference("UserData.Scraping", "steamgriddb_api_key")
ini_defaults["UserData.Scraping"]["google_search_engine_id"] = get_secret_reference("UserData.Scraping", "google_search_engine_id")
ini_defaults["UserData.Scraping"]["google_search_engine_api_key"] = get_secret_reference("UserData.Scraping", "google_search_engine_api_key")

# UserData.Autoinstall
ini_defaults["UserData.Autoinstall"] = {}
ini_defaults["UserData.Autoinstall"]["autoinstall_version"] = "26.04"
ini_defaults["UserData.Autoinstall"]["autoinstall_username"] = get_secret_reference("UserData.Autoinstall", "autoinstall_username")
ini_defaults["UserData.Autoinstall"]["autoinstall_realname"] = get_secret_reference("UserData.Autoinstall", "autoinstall_realname")
ini_defaults["UserData.Autoinstall"]["autoinstall_hostname"] = "ubuntu"
ini_defaults["UserData.Autoinstall"]["autoinstall_password_hash"] = ""
ini_defaults["UserData.Autoinstall"]["autoinstall_ssh_keys"] = get_secret_reference("UserData.Autoinstall", "autoinstall_ssh_keys")
ini_defaults["UserData.Autoinstall"]["autoinstall_locale"] = "en_US.UTF-8"
ini_defaults["UserData.Autoinstall"]["autoinstall_keyboard"] = "us"
ini_defaults["UserData.Autoinstall"]["autoinstall_timezone"] = "Etc/UTC"
ini_defaults["UserData.Autoinstall"]["autoinstall_packages"] = "qemu-guest-agent"
ini_defaults["UserData.Autoinstall"]["autoinstall_serial_console"] = "false"
if platform_info.is_windows_platform():
    ini_defaults["UserData.Autoinstall"]["autoinstall_overlay_file"] = "C:\\Repositories\\JoyBox\\Scripts\\autoinstall\\homelab_llm.yaml"
else:
    ini_defaults["UserData.Autoinstall"]["autoinstall_overlay_file"] = "$HOME/Repositories/JoyBox/Scripts/autoinstall/homelab_llm.yaml"
ini_defaults["UserData.Autoinstall"]["autoinstall_signing_keyring"] = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
ini_defaults["UserData.Autoinstall"]["autoinstall_signing_fingerprint"] = "843938DF228D22F7B3742BC0D94AA3F0EFE21092"

# UserData.Resolution
ini_defaults["UserData.Resolution"] = {}
ini_defaults["UserData.Resolution"]["screen_resolution_w"] = "1920"
ini_defaults["UserData.Resolution"]["screen_resolution_h"] = "1080"
ini_defaults["UserData.Resolution"]["screen_resolution_c"] = "32"

# UserData.Capture
ini_defaults["UserData.Capture"] = {}
ini_defaults["UserData.Capture"]["capture_duration"] = "300"
ini_defaults["UserData.Capture"]["capture_interval"] = "1"
ini_defaults["UserData.Capture"]["capture_origin_x"] = "0"
ini_defaults["UserData.Capture"]["capture_origin_y"] = "0"
ini_defaults["UserData.Capture"]["capture_resolution_w"] = "1920"
ini_defaults["UserData.Capture"]["capture_resolution_h"] = "1080"
ini_defaults["UserData.Capture"]["capture_framerate"] = "30"
ini_defaults["UserData.Capture"]["overwrite_screenshots"] = "False"
ini_defaults["UserData.Capture"]["overwrite_videos"] = "False"

# UserData.GameMic
ini_defaults["UserData.GameMic"] = {}
ini_defaults["UserData.GameMic"]["game_mic_mode"] = "silent"
ini_defaults["UserData.GameMic"]["game_mic_allow"] = ""
ini_defaults["UserData.GameMic"]["game_mic_protect"] = "Discord,WEBRTC VoiceEngine,obs,firefox,chrome,brave,zoom,teams-for-linux"
ini_defaults["UserData.GameMic"]["game_mic_lock_output"] = "False"

# UserData.GitHub
ini_defaults["UserData.GitHub"] = {}
ini_defaults["UserData.GitHub"]["github_username"] = get_secret_reference("UserData.GitHub", "github_username")
ini_defaults["UserData.GitHub"]["github_access_token"] = get_secret_reference("UserData.GitHub", "github_access_token")

# UserData.HuggingFace
ini_defaults["UserData.HuggingFace"] = {}
ini_defaults["UserData.HuggingFace"]["huggingface_publishers"] = "unsloth,ggml-org,lmstudio-community,bartowski"

# UserData.Anthropic
ini_defaults["UserData.Anthropic"] = {}
ini_defaults["UserData.Anthropic"]["anthropic_api_key"] = get_secret_reference("UserData.Anthropic", "anthropic_api_key")

# UserData.Audible
ini_defaults["UserData.Audible"] = {}
ini_defaults["UserData.Audible"]["audible_activation_bytes"] = get_secret_reference("UserData.Audible", "audible_activation_bytes")

# UserData.Amazon
ini_defaults["UserData.Amazon"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.Amazon"]["amazon_install_dir"] = "C:\\Program Files (x86)\\Amazon Games"
else:
    ini_defaults["UserData.Amazon"]["amazon_install_dir"] = "$HOME/Games/Amazon"

# UserData.Disc
ini_defaults["UserData.Disc"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.Disc"]["disc_install_dir"] = "C:\\Games\\Disc"
else:
    ini_defaults["UserData.Disc"]["disc_install_dir"] = "$HOME/Games/Disc"

# UserData.Epic
ini_defaults["UserData.Epic"] = {}
ini_defaults["UserData.Epic"]["epic_username"] = get_secret_reference("UserData.Epic", "epic_username")
if platform_info.is_windows_platform():
    ini_defaults["UserData.Epic"]["epic_install_dir"] = "C:\\Program Files\\Epic Games"
else:
    ini_defaults["UserData.Epic"]["epic_install_dir"] = "$HOME/Games/Epic"

# UserData.GOG
ini_defaults["UserData.GOG"] = {}
ini_defaults["UserData.GOG"]["gog_username"] = get_secret_reference("UserData.GOG", "gog_username")
ini_defaults["UserData.GOG"]["gog_email"] = get_secret_reference("UserData.GOG", "gog_email")
ini_defaults["UserData.GOG"]["gog_password"] = get_secret_reference("UserData.GOG", "gog_password")
ini_defaults["UserData.GOG"]["gog_platform"] = "windows"
ini_defaults["UserData.GOG"]["gog_includes"] = "i,e"
ini_defaults["UserData.GOG"]["gog_excludes"] = ""
if platform_info.is_windows_platform():
    ini_defaults["UserData.GOG"]["gog_install_dir"] = "C:\\GOG Games"
else:
    ini_defaults["UserData.GOG"]["gog_install_dir"] = "$HOME/Games/GOG"

# UserData.HumbleBundle
ini_defaults["UserData.HumbleBundle"] = {}
ini_defaults["UserData.HumbleBundle"]["humblebundle_username"] = get_secret_reference("UserData.HumbleBundle", "humblebundle_username")
ini_defaults["UserData.HumbleBundle"]["humblebundle_email"] = get_secret_reference("UserData.HumbleBundle", "humblebundle_email")
ini_defaults["UserData.HumbleBundle"]["humblebundle_platform"] = "windows"
if platform_info.is_windows_platform():
    ini_defaults["UserData.HumbleBundle"]["humblebundle_install_dir"] = "C:\\Program Files (x86)\\Humble Bundle"
else:
    ini_defaults["UserData.HumbleBundle"]["humblebundle_install_dir"] = "$HOME/Games/Humble"

# UserData.Itchio
ini_defaults["UserData.Itchio"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.Itchio"]["itchio_install_dir"] = "%USERPROFILE%\\AppData\\Local\\itch\\apps"
else:
    ini_defaults["UserData.Itchio"]["itchio_install_dir"] = "$HOME/Games/Itchio"

# UserData.Legacy
ini_defaults["UserData.Legacy"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.Legacy"]["legacy_install_dir"] = "C:\\Program Files (x86)\\Legacy Games"
else:
    ini_defaults["UserData.Legacy"]["legacy_install_dir"] = "$HOME/Games/LegacyGames"

# UserData.PuppetCombo
ini_defaults["UserData.PuppetCombo"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.PuppetCombo"]["puppetcombo_install_dir"] = "C:\\Games\\PuppetCombo"
else:
    ini_defaults["UserData.PuppetCombo"]["puppetcombo_install_dir"] = "$HOME/Games/PuppetCombo"

# UserData.RedCandle
ini_defaults["UserData.RedCandle"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.RedCandle"]["redcandle_install_dir"] = r"C:\Program Files (x86)\Red Candle Games"
else:
    ini_defaults["UserData.RedCandle"]["redcandle_install_dir"] = "$HOME/Games/RedCandle"

# UserData.SquareEnix
ini_defaults["UserData.SquareEnix"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.SquareEnix"]["squareenix_install_dir"] = "C:\\Program Files (x86)\\Square Enix"
else:
    ini_defaults["UserData.SquareEnix"]["squareenix_install_dir"] = "$HOME/Games/SquareEnix"

# UserData.Steam
ini_defaults["UserData.Steam"] = {}
ini_defaults["UserData.Steam"]["steam_accountname"] = get_secret_reference("UserData.Steam", "steam_accountname")
ini_defaults["UserData.Steam"]["steam_username"] = get_secret_reference("UserData.Steam", "steam_username")
ini_defaults["UserData.Steam"]["steam_userid"] = get_secret_reference("UserData.Steam", "steam_userid")
ini_defaults["UserData.Steam"]["steam_web_api_key"] = get_secret_reference("UserData.Steam", "steam_web_api_key")
ini_defaults["UserData.Steam"]["steam_platform"] = "windows"
ini_defaults["UserData.Steam"]["steam_arch"] = "64"
if platform_info.is_windows_platform():
    ini_defaults["UserData.Steam"]["steam_install_dir"] = "C:\\Program Files (x86)\\Steam"
else:
    ini_defaults["UserData.Steam"]["steam_install_dir"] = "$HOME/.steam/steam"

# UserData.Zoom
ini_defaults["UserData.Zoom"] = {}
if platform_info.is_windows_platform():
    ini_defaults["UserData.Zoom"]["zoom_install_dir"] = "C:\\Program Files (x86)\\Zoom Platform"
else:
    ini_defaults["UserData.Zoom"]["zoom_install_dir"] = "$HOME/Games/Zoom"

# UserData.Switch
ini_defaults["UserData.Switch"] = {}
ini_defaults["UserData.Switch"]["profile_user_id"] = "F6F389D41D6BC0BDD6BD928C526AE556"
ini_defaults["UserData.Switch"]["profile_account_name"] = "yuzu"

# Tools.WinGet/Apt
if platform_info.is_windows_platform():
    ini_defaults["Tools.WinGet"] = {}
    ini_defaults["Tools.WinGet"]["winget_exe"] = "winget.exe"
    ini_defaults["Tools.WinGet"]["winget_install_dir"] = "%USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps"
else:
    ini_defaults["Tools.Apt"] = {}
    ini_defaults["Tools.Apt"]["apt_exe"] = "apt-get"
    ini_defaults["Tools.Apt"]["dpkg_exe"] = "dpkg"
    ini_defaults["Tools.Apt"]["apt_install_dir"] = "/usr/bin"
    ini_defaults["Tools.Snap"] = {}
    ini_defaults["Tools.Snap"]["snap_exe"] = "snap"
    ini_defaults["Tools.Snap"]["snap_install_dir"] = "/usr/bin"
    ini_defaults["Tools.Flatpak"] = {}
    ini_defaults["Tools.Flatpak"]["flatpak_exe"] = "flatpak"
    ini_defaults["Tools.Flatpak"]["flatpak_install_dir"] = "/usr/bin"

# Tools.Python
ini_defaults["Tools.Python"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Python"]["python_exe"] = "python.exe"
    ini_defaults["Tools.Python"]["python_pip_exe"] = "pip.exe"
    ini_defaults["Tools.Python"]["python_install_dir"] = "C:\\Python311"
    ini_defaults["Tools.Python"]["python_venv_dir"] = "%USERPROFILE%\\.venv"
    ini_defaults["Tools.Python"]["python_tools_dir"] = "%USERPROFILE%\\.joybox\\pytools"
else:
    ini_defaults["Tools.Python"]["python_exe"] = "python3"
    ini_defaults["Tools.Python"]["python_pip_exe"] = "pip3"
    ini_defaults["Tools.Python"]["python_install_dir"] = "/usr/bin"
    ini_defaults["Tools.Python"]["python_venv_dir"] = "$HOME/.venv"
    ini_defaults["Tools.Python"]["python_tools_dir"] = "$HOME/.local/share/joybox/pytools"

# Tools.Ollama
ini_defaults["Tools.Ollama"] = {}
ini_defaults["Tools.Ollama"]["ollama_api_base"] = "http://localhost:11444"
ini_defaults["Tools.Ollama"]["ollama_gpu_vram_mb"] = ""
ini_defaults["Tools.Ollama"]["ollama_system_ram_mb"] = ""
ini_defaults["Tools.Ollama"]["ollama_ssh_host"] = get_secret_reference("UserData.Autoinstall", "autoinstall_ssh_host")
ini_defaults["Tools.Ollama"]["ollama_tunnel_port"] = "11444"

# Tools.Sunshine
ini_defaults["Tools.Sunshine"] = {}
ini_defaults["Tools.Sunshine"]["sunshine_streaming_host"] = "False"
ini_defaults["Tools.Sunshine"]["sunshine_allowed_subnet"] = "192.168.1.0/24"

# Tools.Moonlight
ini_defaults["Tools.Moonlight"] = {}
ini_defaults["Tools.Moonlight"]["moonlight_client"] = "False"
ini_defaults["Tools.Moonlight"]["moonlight_host"] = "192.168.1.12"
ini_defaults["Tools.Moonlight"]["moonlight_app"] = "Pegasus"
ini_defaults["Tools.Moonlight"]["moonlight_autostart"] = "False"

# Tools.HermesAgent
ini_defaults["Tools.HermesAgent"] = {}
ini_defaults["Tools.HermesAgent"]["hermes_agent_release"] = "v2026.9.24"
if platform_info.is_windows_platform():
    ini_defaults["Tools.HermesAgent"]["hermes_agent_dir"] = "%USERPROFILE%\\.joybox\\hermes-agent"
else:
    ini_defaults["Tools.HermesAgent"]["hermes_agent_dir"] = "$HOME/.local/share/joybox/hermes-agent"

# Tools.Perl
ini_defaults["Tools.Perl"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Perl"]["perl_exe"] = "perl.exe"
    ini_defaults["Tools.Perl"]["perl_install_dir"] = "C:\\Strawberry\\perl\\bin"
else:
    ini_defaults["Tools.Perl"]["perl_exe"] = "perl"
    ini_defaults["Tools.Perl"]["perl_install_dir"] = "/usr/bin"

# Tools.Steam
ini_defaults["Tools.Steam"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Steam"]["steam_exe"] = "steam.exe"
    ini_defaults["Tools.Steam"]["steam_install_dir"] = "C:\\Program Files (x86)\\Steam"
    ini_defaults["Tools.Steam"]["steamcmd_exe"] = "steamcmd.exe"
    ini_defaults["Tools.Steam"]["steamcmd_install_dir"] = "C:\\SteamCMD"
else:
    ini_defaults["Tools.Steam"]["steam_exe"] = "steam"
    ini_defaults["Tools.Steam"]["steam_install_dir"] = "/usr/games"
    ini_defaults["Tools.Steam"]["steamcmd_exe"] = "steamcmd"
    ini_defaults["Tools.Steam"]["steamcmd_install_dir"] = "/usr/games"

# Tools.Sandboxie/Wine
if platform_info.is_windows_platform():
    ini_defaults["Tools.Sandboxie"] = {}
    ini_defaults["Tools.Sandboxie"]["sandboxie_exe"] = "Start.exe"
    ini_defaults["Tools.Sandboxie"]["sandboxie_ini_exe"] = "SbieIni.exe"
    ini_defaults["Tools.Sandboxie"]["sandboxie_rpcss_exe"] = "SandboxieRpcSs.exe"
    ini_defaults["Tools.Sandboxie"]["sandboxie_dcomlaunch_exe"] = "SandboxieDcomLaunch.exe"
    ini_defaults["Tools.Sandboxie"]["sandboxie_install_dir"] = "%ProgramFiles%\\Sandboxie-Plus"
    ini_defaults["Tools.Sandboxie"]["sandboxie_sandbox_dir"] = "%USERPROFILE%\\Sandbox\\%USERNAME%"
else:
    ini_defaults["Tools.Wine"] = {}
    ini_defaults["Tools.Wine"]["wine_exe"] = "wine"
    ini_defaults["Tools.Wine"]["wine_boot_exe"] = "wineboot"
    ini_defaults["Tools.Wine"]["wine_server_exe"] = "wineserver"
    ini_defaults["Tools.Wine"]["wine_tricks_exe"] = "winetricks"
    ini_defaults["Tools.Wine"]["wine_install_dir"] = "/usr/bin"
    ini_defaults["Tools.Wine"]["wine_sandbox_dir"] = "$HOME/Sandbox"

# Tools.FuseISO
if platform_info.is_linux_platform():
    ini_defaults["Tools.FuseISO"] = {}
    ini_defaults["Tools.FuseISO"]["fuseiso_exe"] = "fuseiso"
    ini_defaults["Tools.FuseISO"]["fuseiso_install_dir"] = "/usr/bin"
    ini_defaults["Tools.FuseISO"]["fusermount_exe"] = "fusermount"
    ini_defaults["Tools.FuseISO"]["fusermount_install_dir"] = "/usr/bin"

# Tools.Cdrdao
if platform_info.is_linux_platform():
    ini_defaults["Tools.Cdrdao"] = {}
    ini_defaults["Tools.Cdrdao"]["cdrdao_exe"] = "cdrdao"
    ini_defaults["Tools.Cdrdao"]["cdrdao_install_dir"] = "/usr/bin"
    ini_defaults["Tools.Cdrdao"]["toc2cue_exe"] = "toc2cue"
    ini_defaults["Tools.Cdrdao"]["toc2cue_install_dir"] = "/usr/bin"

# Tools.DDRescue
if platform_info.is_linux_platform():
    ini_defaults["Tools.DDRescue"] = {}
    ini_defaults["Tools.DDRescue"]["ddrescue_exe"] = "ddrescue"
    ini_defaults["Tools.DDRescue"]["ddrescue_install_dir"] = "/usr/bin"

# Tools.Curl
ini_defaults["Tools.Curl"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Curl"]["curl_exe"] = "curl.exe"
    ini_defaults["Tools.Curl"]["curl_install_dir"] = "C:\\Windows\\System32"
else:
    ini_defaults["Tools.Curl"]["curl_exe"] = "curl"
    ini_defaults["Tools.Curl"]["curl_install_dir"] = "/usr/bin"

# Tools.Tar
ini_defaults["Tools.Tar"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Tar"]["tar_exe"] = "tar.exe"
    ini_defaults["Tools.Tar"]["tar_install_dir"] = "C:\\Windows\\System32"
else:
    ini_defaults["Tools.Tar"]["tar_exe"] = "tar"
    ini_defaults["Tools.Tar"]["tar_install_dir"] = "/usr/bin"

# Tools.Cmake
ini_defaults["Tools.Cmake"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Cmake"]["cmake_exe"] = "cmake.exe"
    ini_defaults["Tools.Cmake"]["cmake_install_dir"] = "%ProgramFiles%\\CMake\\bin"
else:
    ini_defaults["Tools.Cmake"]["cmake_exe"] = "cmake"
    ini_defaults["Tools.Cmake"]["cmake_install_dir"] = "/usr/bin"

# Tools.Unzip
ini_defaults["Tools.Unzip"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Unzip"]["unzip_exe"] = "unzip.exe"
    ini_defaults["Tools.Unzip"]["unzip_install_dir"] = "%ProgramFiles%\\Git\\usr\\bin"
else:
    ini_defaults["Tools.Unzip"]["unzip_exe"] = "unzip"
    ini_defaults["Tools.Unzip"]["unzip_install_dir"] = "/usr/bin"

# Tools.Git
ini_defaults["Tools.Git"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Git"]["git_exe"] = "git.exe"
    ini_defaults["Tools.Git"]["git_install_dir"] = "%ProgramFiles%\\Git\\bin"
else:
    ini_defaults["Tools.Git"]["git_exe"] = "git"
    ini_defaults["Tools.Git"]["git_install_dir"] = "/usr/bin"

# Tools.Gpg
ini_defaults["Tools.Gpg"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Gpg"]["gpg_exe"] = "gpg.exe"
    ini_defaults["Tools.Gpg"]["gpg_install_dir"] = "%ProgramFiles(x86)%\\gnupg\\bin"
else:
    ini_defaults["Tools.Gpg"]["gpg_exe"] = "gpg"
    ini_defaults["Tools.Gpg"]["gpg_install_dir"] = "/usr/bin"

# Tools.7Zip
ini_defaults["Tools.7Zip"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.7Zip"]["7z_exe"] = "7z.exe"
    ini_defaults["Tools.7Zip"]["7z_install_dir"] = "%ProgramFiles%\\7-Zip-Zstandard"
else:
    ini_defaults["Tools.7Zip"]["7z_exe"] = "7zz"
    ini_defaults["Tools.7Zip"]["7z_install_dir"] = "/usr/bin"

# Tools.Unrar
ini_defaults["Tools.Unrar"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Unrar"]["unrar_exe"] = "UnRAR.exe"
    ini_defaults["Tools.Unrar"]["unrar_install_dir"] = "%ProgramFiles%\\WinRAR"
else:
    ini_defaults["Tools.Unrar"]["unrar_exe"] = "unrar"
    ini_defaults["Tools.Unrar"]["unrar_install_dir"] = "/usr/bin"

# Tools.Unar
ini_defaults["Tools.Unar"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Unar"]["unar_exe"] = "unar.exe"
    ini_defaults["Tools.Unar"]["unar_install_dir"] = "%ProgramFiles%\\unar"
else:
    ini_defaults["Tools.Unar"]["unar_exe"] = "unar"
    ini_defaults["Tools.Unar"]["unar_install_dir"] = "/usr/bin"

# Tools.Bchunk
ini_defaults["Tools.Bchunk"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Bchunk"]["bchunk_exe"] = "bchunk.exe"
    ini_defaults["Tools.Bchunk"]["bchunk_install_dir"] = "%ProgramFiles%\\bchunk"
else:
    ini_defaults["Tools.Bchunk"]["bchunk_exe"] = "bchunk"
    ini_defaults["Tools.Bchunk"]["bchunk_install_dir"] = "/usr/bin"

# Tools.Docker
ini_defaults["Tools.Docker"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Docker"]["docker_exe"] = "docker.exe"
    ini_defaults["Tools.Docker"]["docker_compose_exe"] = "docker-compose.exe"
    ini_defaults["Tools.Docker"]["docker_install_dir"] = "%ProgramFiles%\\Docker\\Docker\\resources\\bin"
else:
    ini_defaults["Tools.Docker"]["docker_exe"] = "docker"
    ini_defaults["Tools.Docker"]["docker_compose_exe"] = "docker-compose"
    ini_defaults["Tools.Docker"]["docker_install_dir"] = "/usr/bin"

# Tools.Firefox
ini_defaults["Tools.Firefox"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Firefox"]["firefox_exe"] = "firefox.exe"
    ini_defaults["Tools.Firefox"]["firefox_install_dir"] = "%ProgramFiles%\\Mozilla Firefox"
    ini_defaults["Tools.Firefox"]["firefox_download_dir"] = "%USERPROFILE%\\Downloads"
else:
    ini_defaults["Tools.Firefox"]["firefox_exe"] = "firefox"
    ini_defaults["Tools.Firefox"]["firefox_install_dir"] = "/usr/bin"
    ini_defaults["Tools.Firefox"]["firefox_download_dir"] = "$HOME/Downloads"
ini_defaults["Tools.Firefox"]["firefox_profile_dir"] = ""

# Tools.Chrome
ini_defaults["Tools.Chrome"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Chrome"]["chrome_exe"] = "chrome.exe"
    ini_defaults["Tools.Chrome"]["chrome_install_dir"] = "%ProgramFiles%\\Google\\Chrome\\Application"
    ini_defaults["Tools.Chrome"]["chrome_download_dir"] = "%USERPROFILE%\\Downloads"
else:
    ini_defaults["Tools.Chrome"]["chrome_exe"] = "google-chrome"
    ini_defaults["Tools.Chrome"]["chrome_install_dir"] = "/usr/bin"
    ini_defaults["Tools.Chrome"]["chrome_download_dir"] = "$HOME/Downloads"

# Tools.Brave
ini_defaults["Tools.Brave"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.Brave"]["brave_exe"] = "brave.exe"
    ini_defaults["Tools.Brave"]["brave_install_dir"] = "%ProgramFiles%\\BraveSoftware\\Brave-Browser\\Application"
    ini_defaults["Tools.Brave"]["brave_download_dir"] = "%USERPROFILE%\\Downloads"
else:
    ini_defaults["Tools.Brave"]["brave_exe"] = "brave-browser"
    ini_defaults["Tools.Brave"]["brave_install_dir"] = "/usr/bin"
    ini_defaults["Tools.Brave"]["brave_download_dir"] = "$HOME/Downloads"

# Tools.System
ini_defaults["Tools.System"] = {}
if platform_info.is_windows_platform():
    ini_defaults["Tools.System"]["editor"] = "notepad.exe"
else:
    ini_defaults["Tools.System"]["editor"] = "/bin/nano"
    ini_defaults["Tools.System"]["cp"] = "/bin/cp"
    ini_defaults["Tools.System"]["mv"] = "/bin/mv"
    ini_defaults["Tools.System"]["rm"] = "/bin/rm"
    ini_defaults["Tools.System"]["ln"] = "/bin/ln"
    ini_defaults["Tools.System"]["mkdir"] = "/bin/mkdir"
    ini_defaults["Tools.System"]["chown"] = "/bin/chown"
    ini_defaults["Tools.System"]["chmod"] = "/bin/chmod"

###########################################################
# Default-file generation
###########################################################

CONFIG_HEADER = """; ============================================================
; JoyBox Configuration File
; Generated by JoyBox Bootstrap
; ============================================================

"""

# Values, as {section: {key: value}}, are written in place of the defaults, a
# blank one included, and keys the defaults do not know are kept after them.
def generate_default_config_content(sections = None, include_secret_references = True, values = None):
    values = values or {}
    sections_to_include = sections if sections else list(ini_defaults.keys()) + [
        section_name for section_name in values if section_name not in ini_defaults]
    content = CONFIG_HEADER
    for section_name in sections_to_include:
        if section_name not in ini_defaults and section_name not in values:
            continue
        section_values = values.get(section_name, {})
        content += f"[{section_name}]\n"
        defaults = ini_defaults.get(section_name, {})
        for key in list(defaults) + [key for key in section_values if key not in defaults]:
            if key in section_values:
                content += f"{key} = {section_values[key]}\n"
                continue
            value = defaults[key]
            if str(value) == "" or (not include_secret_references and secretstore.is_secret_reference(value)):
                content += f"; {key} = \n"
            else:
                content += f"{key} = {value}\n"
        content += "\n"
    return content

# Write the generated default ini, limited to the given sections and overlaid with values, to path
def create_default_config_file(path, sections = None, include_secret_references = True, values = None, flags = runoptions.CallFlags()):
    return serialization.write_text_file(
        src = path,
        contents = generate_default_config_content(sections, include_secret_references, values),
        flags = flags)
