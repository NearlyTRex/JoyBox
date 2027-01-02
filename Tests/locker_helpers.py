# Imports
import json
import os
import shutil

# Local imports
from joybox import config
from joybox import cryption
from joybox import sync
from joybox import synclisting
from joybox import syncremotes
from joybox import synctransfers

SHARE = "UserData.Share"


###########################################################
# Lockers for the listing and swapping suites
#
# The Hetzner locker is a folder on disk behind stand-ins for rclone, and gpg
# is a stand-in that keeps the name and content readable, so what a swap leaves
# behind can be checked file by file.
###########################################################

def write(path, text = "data"):
    path.parent.mkdir(parents = True, exist_ok = True)
    path.write_text(text)


def stored(root):
    return {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}


# Set a locker's JSON settings, such as mount = {"local_path": "/locker"}
def set_locker(settings, locker, **configs):
    for name, values in configs.items():
        settings.set_value(SHARE, "locker_%s_%s_config" % (locker, name), json.dumps(values))


def configure_lockers(settings, tmp_path):
    settings.set_value(SHARE, "locker_hetzner_type", "sftp")
    settings.set_value(SHARE, "locker_hetzner_name", "Box")
    settings.set_value("UserData.Protection", "locker_passphrase", "example")
    set_locker(settings, "hetzner", mount = {"remote_path": ""}, encryption = {"encrypted": True})
    for locker in ("external", "local"):
        set_locker(settings, locker, mount = {"local_path": str(tmp_path / locker)})
    settings.set_value("UserData.Dirs", "cache_dir", str(tmp_path / "cache"))
    (tmp_path / "cache").mkdir()


# gpg stand-in: an encrypted file is its real name, a newline and the content
def install_fake_gpg(monkeypatch):
    def encrypt(src, passphrase, output_file = None, delete_original = False, real_name = None, flags = None):
        with open(src, "rb") as plain, open(output_file, "wb") as encrypted:
            encrypted.write((real_name or os.path.basename(src)).encode() + b"\n" + plain.read())
        return True

    def decrypt(src, passphrase, output_file = None, delete_original = False, flags = None):
        with open(src, "rb") as encrypted, open(output_file, "wb") as plain:
            plain.write(encrypted.read().split(b"\n", 1)[1])
        return True

    def read_name(src, passphrase, flags = None):
        with open(src, encoding = "utf-8") as encrypted:
            return encrypted.readline().strip()

    monkeypatch.setattr(cryption, "encrypt_file", encrypt)
    monkeypatch.setattr(cryption, "decrypt_file", decrypt)
    monkeypatch.setattr(cryption, "get_embedded_filename", read_name)


# rclone stand-in over a folder; a step named in failing fails without doing anything
class FakeBox:
    def __init__(self, monkeypatch, root):
        self.root = root
        self.failing = set()
        self.steps = []
        self.sidecar = []
        self.known = {}
        root.mkdir(parents = True, exist_ok = True)
        monkeypatch.setattr(syncremotes, "is_remote_configured", lambda remote_name, remote_type: True)
        monkeypatch.setattr(sync, "run_remote_query", self.query)
        monkeypatch.setattr(synclisting, "list_files_with_hashes", self.list_tree)
        monkeypatch.setattr(synctransfers, "download_files_from_remote", self.download)
        monkeypatch.setattr(synctransfers, "upload_files_to_remote", self.upload)
        monkeypatch.setattr(sync, "run_transfer", self.check)
        monkeypatch.setattr(sync, "recycle_files_on_remote", self.recycle)
        monkeypatch.setattr(synctransfers, "replace_hash_sidecar_entries", self.replace_sidecar)
        monkeypatch.setattr(synctransfers, "list_files_with_hashes_from_sidecar", lambda remote, flags: self.known)

    def step(self, name):
        self.steps.append(name)
        return name not in self.failing

    def query(self, remote, subcommand):
        folder = self.root / remote.path
        if not self.step("query") or not folder.is_dir():
            return ("", 3)
        return (json.dumps([{"Path": path.name, "Size": path.stat().st_size} for path in folder.iterdir() if path.is_file()]), 0)

    def list_tree(self, remote, excludes, flags):
        self.excludes = excludes
        folder = self.root / remote.path
        if not self.step("list"):
            return None
        return {path: {"size": (folder / path).stat().st_size} for path in stored(folder)}

    def download(self, remote, local_path, options, flags):
        return self.step("download") and self.move_listed(self.root, local_path, options.files_from, shutil.copyfile)

    def upload(self, remote, local_path, update_sidecar, flags):
        if self.step("upload"):
            shutil.copytree(local_path, self.root, dirs_exist_ok = True)
        return "upload" not in self.failing

    def check(self, subcommand, endpoints, options, extra_flags, flags):
        return self.step(subcommand)

    def recycle(self, remote, files_from, flags):
        return self.step("recycle") and self.move_listed(self.root, self.root / ".recycle_bin", files_from, shutil.move)

    def move_listed(self, src_root, dest_root, files_from, transfer):
        with open(files_from, encoding = "utf-8") as listed:
            for rel_path in listed.read().split("\n"):
                dest = os.path.join(dest_root, rel_path)
                os.makedirs(os.path.dirname(dest), exist_ok = True)
                transfer(os.path.join(src_root, rel_path), dest)
        return True

    def replace_sidecar(self, remote, removed, entries, flags):
        self.sidecar.append((removed, entries))
        return self.step("sidecar")


HETZNER = config.LockerType.HETZNER
EXTERNAL = config.LockerType.EXTERNAL
