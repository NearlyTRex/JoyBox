# Imports
import os

# Local imports
from joybox.bootstrap import packages
from joybox import settings
from joybox import serialization
from joybox import runoptions
from joybox import logger
from joybox.bootstrap.installers import installer

# Where each app's script for the nightly backup is kept, under the account's home
BACKUP_SCRIPTS_DIR = ".local/share/joybox/backup.d"

# Shell function restore scripts stream each archive through, decrypting .age siblings
_ARCHIVE_STREAM_FUNCTION = """archive_stream() {
    # $1 is the plain archive name; prefer its encrypted sibling when present so
    # backups taken before encryption was enabled still restore unchanged.
    if [ -f "$SRC/$1.age" ]; then
        if [ -z "${AGE_IDENTITY:-}" ]; then
            echo "Error: $1.age is encrypted but backup_age_identity is not set" >&2
            exit 1
        fi
        age -d -i "$AGE_IDENTITY" "$SRC/$1.age" | gzip -dc
    elif [ -f "$SRC/$1" ]; then
        gzip -dc "$SRC/$1"
    else
        echo "Error: neither $1 nor $1.age found in $SRC" >&2
        exit 1
    fi
}
"""

# Backs up and restores a Docker Compose app: its database, volumes and directories
class DockerBackupInstaller(installer.Installer):

    # Nothing to back up until a subclass names it
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.app_name = "dockerapp"
        self.backup_label = ""
        self.backup_database = ""
        self.backup_volumes = []
        self.backup_dirs = []
        self.backup_excludes = []

    # The app's compose directory, ~/apps/<app_name> on the remote host
    def get_app_dir(self):
        return "%s/apps/%s" % (self.get_remote_home(), self.app_name)

    # Backup root directory from UserData.Backup, /mnt/storage/Backups by default
    def get_backup_root(self):
        return settings.get_value("UserData.Backup", "backup_root",
            default_value = "/mnt/storage/Backups", throw_exception = False)

    # How many backups to retain, from UserData.Backup; at least 1, 7 when unset or invalid
    def get_backup_keep(self):
        keep = settings.get_value("UserData.Backup", "backup_keep",
            default_value = "7", throw_exception = False)
        try:
            return max(1, int(str(keep).strip()))
        except ValueError:
            return 7

    # The age public key backups are encrypted to; empty when backups stay plain
    def get_backup_age_recipient(self):
        return settings.get_optional_text("UserData.Backup", "backup_age_recipient")

    # Whether a recipient is configured but cannot be read, as when 1Password is locked
    def is_backup_age_recipient_unreadable(self):
        configured = settings.get_raw_value("UserData.Backup", "backup_age_recipient",
            default_value = "", throw_exception = False)
        return bool(str(configured or "").strip()) and not self.get_backup_age_recipient()

    # Local path of the age private key restores decrypt with; empty when unset
    def get_backup_age_identity(self):
        return settings.get_optional_text("UserData.Backup", "backup_age_identity")

    # The backup directory name: the backup label, or the app name without one
    def get_backup_label(self):
        return self.backup_label if self.backup_label else self.app_name

    # Where this app's backups go under the backup root
    def get_backup_dir(self):
        return "%s/%s" % (self.get_backup_root(), self.get_backup_label())

    # Whether the app has a database, volume or directory to back up
    def has_backup_items(self):
        return bool(self.backup_database or self.backup_volumes or self.backup_dirs)

    # Image used to tar volumes, the UserData.Images override or the pinned one
    def get_helper_image(self):
        return settings.get_optional_text("UserData.Images", "backup_helper_image") \
            or packages.docker_images["_backup"]["BACKUP_HELPER_IMAGE"]

    # Shell command printing the id of the compose service's container, found by label
    def get_container_lookup(self, service):

        # Resolve by compose label rather than container name: the services do
        # not set container_name, so the real name is <project>-<service>-1.
        return ("docker ps -q --filter label=com.docker.compose.project=%s "
                "--filter label=com.docker.compose.service=%s | head -n1") % (self.app_name, service)

    # Shell prologue that sets BACKUP_BASE, warns when the backup root is not on a mount
    # and fails when it is not writable
    def get_backup_preamble(self):

        # A silent backup onto an unmounted path fills the root disk instead.
        return """set -euo pipefail
STORAGE=%s
BACKUP_BASE=%s
ls "$BACKUP_BASE" >/dev/null 2>&1 || true
if ! mountpoint -q "$STORAGE" 2>/dev/null; then
    echo "Warning: $STORAGE is not a mount point"
fi
mkdir -p "$BACKUP_BASE"
if [ ! -w "$BACKUP_BASE" ]; then
    echo "Error: $BACKUP_BASE is not writable"
    exit 1
fi
""" % (os.path.dirname(os.path.dirname(self.get_backup_dir())), self.get_backup_dir())

    # Shell script that dumps the database and tars volumes and directories into a
    # timestamped dir, age-encrypted when a recipient is set, then prunes old backups
    def build_backup_script(self, tag = ""):

        # Everything is redirected server-side; archive bytes never travel
        # back through the SSH channel.
        suffix = ("_" + tag) if tag else ""
        recipient = self.get_backup_age_recipient()

        # Archives carry downstream secrets - database dumps, password hashes,
        # account stores - and land on third-party storage. Encrypting to a public
        # key means the server cannot read back what it wrote.
        enc = ('| age -r %s ' % recipient) if recipient else ""
        ext = ".age" if recipient else ""

        script = self._build_backup_start_script(recipient, suffix)
        script += self._build_backup_archive_script(enc, ext)
        script += self._build_backup_publish_script()
        return script

    # Preamble, age check, then the .partial dest dir and its manifest header
    def _build_backup_start_script(self, recipient, suffix):
        script = self.get_backup_preamble()
        if recipient:
            script += ('command -v age >/dev/null 2>&1 || '
                       '{ echo "Error: backup_age_recipient is set but age is not installed"; exit 1; }\n')
        script += 'STAMP="$(date -u +%Y%m%d_%H%M%S)' + suffix + '"\n'
        script += 'DEST="$BACKUP_BASE/$STAMP.partial"\n'
        script += 'mkdir -p "$DEST"\n'
        script += 'echo "# JoyBox backup" > "$DEST/backup_manifest.txt"\n'
        script += 'echo "# App: %s" >> "$DEST/backup_manifest.txt"\n' % self.get_backup_label()
        script += 'echo "# Project: %s" >> "$DEST/backup_manifest.txt"\n' % self.app_name
        script += 'echo "# Created: $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$DEST/backup_manifest.txt"\n'
        script += 'echo "# Host: $(hostname)" >> "$DEST/backup_manifest.txt"\n'
        return script

    # Dump the database and tar each volume and directory into $DEST, piped through enc
    def _build_backup_archive_script(self, enc, ext):
        script = ""

        # Backup databases
        if self.backup_database:
            script += 'CID="$(%s)"\n' % self.get_container_lookup(self.backup_database)
            script += 'if [ -z "$CID" ]; then echo "Error: database container for %s is not running"; exit 1; fi\n' % self.app_name
            script += ('docker exec "$CID" sh -c \'command -v mariadb-dump >/dev/null 2>&1 && D=mariadb-dump || D=mysqldump; '
                       'exec "$D" --single-transaction --quick --routines --triggers --default-character-set=utf8mb4 '
                       '-u root -p"${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}" '
                       '"${MYSQL_DATABASE:-$MARIADB_DATABASE}"\' | gzip -9 %s> "$DEST/db.sql.gz%s"\n') % (enc, ext)
            script += 'echo "db.sql.gz%s\tdatabase\t%s" >> "$DEST/backup_manifest.txt"\n' % (ext, self.backup_database)
        excludes = " ".join(['--exclude=%s' % e for e in self.backup_excludes])
        for volume in self.backup_volumes:
            full_volume = "%s_%s" % (self.app_name, volume)
            script += ('docker run --rm -v %s:/src:ro %s tar -C /src %s -cf - . '
                       '| gzip -9 %s> "$DEST/%s.tar.gz%s"\n') % (full_volume, self.get_helper_image(), excludes, enc, volume, ext)
            script += 'echo "%s.tar.gz%s\tvolume\t%s" >> "$DEST/backup_manifest.txt"\n' % (volume, ext, full_volume)
        for directory in self.backup_dirs:
            host_path = "%s/%s" % (self.get_app_dir(), directory)
            script += ('docker run --rm -v %s:/src:ro %s tar -C /src %s -cf - . '
                       '| gzip -9 %s> "$DEST/%s.tar.gz%s"\n') % (host_path, self.get_helper_image(), excludes, enc, directory, ext)
            script += 'echo "%s.tar.gz%s\tdirectory\t%s" >> "$DEST/backup_manifest.txt"\n' % (directory, ext, host_path)
        return script

    # Checksum and publish $DEST, repoint latest, then prune past the keep count
    def _build_backup_publish_script(self):

        # Checksums, then publish atomically so a partial write is never
        # mistaken for a finished backup.
        script = ('cd "$DEST" && find . -maxdepth 1 -type f \\( -name "*.gz" -o -name "*.age" \\) '
                   '-printf "%P\\n" | sort | xargs -r sha256sum > SHA256SUMS\n')
        script += 'mv "$DEST" "$BACKUP_BASE/$STAMP"\n'
        script += 'ln -sfn "$BACKUP_BASE/$STAMP" "$BACKUP_BASE/latest" || echo "Warning: could not update latest symlink"\n'
        script += 'echo "Backup complete: $BACKUP_BASE/$STAMP"\n'

        # Retention; the latest symlink matches */ too and must not use a slot
        script += ('{ ls -1d "$BACKUP_BASE"/*/ 2>/dev/null || true; } | grep -v -e "\\.partial/$" -e "/latest/$" '
                   '| sort | head -n -%d | xargs -r rm -rf || true\n') % self.get_backup_keep()
        script += 'rm -rf "$BACKUP_BASE"/*.partial 2>/dev/null || true\n'
        return script

    # Where the app's script for the nightly backup is kept on the server
    def get_nightly_script_path(self):
        return f"{self.get_remote_home()}/{BACKUP_SCRIPTS_DIR}/{self.app_name}.sh"

    # Whether archives would be left plain because a recipient is set but unread, logging it
    def is_backup_refused(self):
        if self.is_backup_age_recipient_unreadable():
            logger.log_error(f"Not backing up {self.app_name} unencrypted: backup_age_recipient is set but could not be read")
            return True
        return False

    # Leave the app's backup script on the server for the nightly timer; True without
    # doing anything when it has nothing to back up
    def write_nightly_script(self):
        if not self.has_backup_items():
            return True
        if self.is_backup_refused():
            return False
        path = self.get_nightly_script_path()
        self.connection.make_directory(os.path.dirname(path))
        if not self.connection.write_file(path, self.build_backup_script()):
            logger.log_error(f"Unable to write {path}")
            return False
        return True

    # Run the backup script on the server; True without doing anything when the
    # app has nothing to back up or is not installed
    def backup(self, tag = ""):

        # Nothing stateful to capture
        if not self.has_backup_items():
            return True
        if not self.is_installed():
            logger.log_info(f"Skipping backup of {self.app_name} - not installed")
            return True

        # An unread recipient would otherwise leave the archives plain
        if self.is_backup_refused():
            return False

        # Run backup
        logger.log_info(f"Backing up {self.app_name} to {self.get_backup_dir()}")
        code = self.connection.run_blocking(["bash", "-c", self.build_backup_script(tag)])
        if code != 0:
            logger.log_error(f"Backup of {self.app_name} failed (exit {code})")
            return False
        return True

    # Shell script that verifies a backup's checksums, then replaces volumes,
    # directories and the database from it, decrypting .age archives
    def build_restore_script(self, backup_id, identity_path = ""):
        script = self.get_backup_preamble()
        if identity_path:
            script += 'AGE_IDENTITY=%s\n' % identity_path
        script += _ARCHIVE_STREAM_FUNCTION
        script += 'SRC="$BACKUP_BASE/%s"\n' % backup_id
        script += 'if [ ! -d "$SRC" ]; then echo "Error: no backup at $SRC"; exit 1; fi\n'
        script += 'echo "Restoring from $SRC"\n'
        script += 'cd "$SRC" && sha256sum -c SHA256SUMS\n'
        for volume in self.backup_volumes:
            full_volume = "%s_%s" % (self.app_name, volume)
            script += ('archive_stream "%s.tar.gz" | docker run --rm -i -v %s:/dst %s '
                       'sh -c \'rm -rf /dst/..?* /dst/.[!.]* /dst/* 2>/dev/null; exec tar -C /dst -xf -\'\n') % (
                       volume, full_volume, self.get_helper_image())
        for directory in self.backup_dirs:
            host_path = "%s/%s" % (self.get_app_dir(), directory)
            script += ('archive_stream "%s.tar.gz" | docker run --rm -i -v %s:/dst %s '
                       'sh -c \'rm -rf /dst/..?* /dst/.[!.]* /dst/* 2>/dev/null; exec tar -C /dst -xf -\'\n') % (
                       directory, host_path, self.get_helper_image())
        if self.backup_database:
            script += 'CID="$(%s)"\n' % self.get_container_lookup(self.backup_database)
            script += 'if [ -z "$CID" ]; then echo "Error: database container for %s is not running"; exit 1; fi\n' % self.app_name
            script += ('archive_stream "db.sql.gz" | docker exec -i "$CID" sh -c '
                       '\'command -v mariadb >/dev/null 2>&1 && M=mariadb || M=mysql; '
                       'exec "$M" -u root -p"${MYSQL_ROOT_PASSWORD:-$MARIADB_ROOT_PASSWORD}" '
                       '"${MYSQL_DATABASE:-$MARIADB_DATABASE}"\'\n')
        script += 'echo "Restore complete from $SRC"\n'
        return script

    # Restore the --backup-id backup (latest by default) after a pre-restore snapshot,
    # staging the age key in /dev/shm for the run; False when not installed
    def restore(self):

        # Nothing stateful to restore
        if not self.has_backup_items():
            return True
        if not self.is_installed():
            logger.log_error(f"{self.app_name} is not installed; install it before restoring")
            return False

        # Resolve which backup to restore
        backup_id = self.flags.backup_id if self.flags.backup_id else "latest"

        # Snapshot current state first so the restore itself is undoable
        logger.log_info(f"Taking pre-restore snapshot of {self.app_name}")
        if not self.backup(tag = "prerestore"):
            logger.log_error("Pre-restore snapshot failed; aborting restore")
            return False

        # Stage the decryption key on tmpfs, never on disk
        identity_remote = self._stage_age_identity()
        if identity_remote is None:
            return False

        # Run restore
        logger.log_warning(f"Restoring {self.app_name} from {self.get_backup_dir()}/{backup_id}")
        try:
            code = self.connection.run_blocking(
                ["bash", "-c", self.build_restore_script(backup_id, identity_remote)])
        finally:
            if identity_remote:
                self.connection.remove_file_or_directory(identity_remote)
        if code != 0:
            logger.log_error(f"Restore of {self.app_name} failed (exit {code})")
            return False
        return True

    # Copy the age identity to a 600 file in /dev/shm on the server; its path,
    # empty when no identity is set, None when it cannot be staged
    def _stage_age_identity(self):
        identity_local = self.get_backup_age_identity()
        if not identity_local:
            return ""
        if not os.path.exists(identity_local):
            logger.log_error(f"backup_age_identity points at a missing file: {identity_local}; the bootstrap's keys component writes it")
            return None
        identity_contents = serialization.read_text_file(identity_local)
        if identity_contents is None:
            logger.log_error(f"Unable to read the age identity {identity_local}")
            return None
        identity_remote = f"/dev/shm/joybox_age_{self.app_name}.key"
        if not self.connection.write_file(identity_remote, identity_contents):
            logger.log_error("Could not stage the age identity on the server")
            return None
        self.connection.change_permission(identity_remote, "600")
        return identity_remote
