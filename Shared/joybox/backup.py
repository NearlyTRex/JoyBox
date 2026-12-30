# Imports
import dataclasses
import itertools

# Local imports
from joybox import config
from joybox import logger
from joybox import paths
from joybox import prompts
from joybox import environment
from joybox import fileops
from joybox import filebulk
from joybox import archive
from joybox import cryption
from joybox import hashutil
from joybox import lockerinfo
from joybox import runoptions

# A folder to copy or archive, the folder it goes to, and what to leave out of it
@dataclasses.dataclass(frozen = True)
class TreePaths:
    input_path: str | None
    output_path: str | None
    exclude_paths: list | None = None

    # The relative path of each file to copy
    def get_files(self):
        return paths.build_file_list(self.input_path, excludes = self.exclude_paths, options = paths.ListingOptions(use_relative_paths = True))

# One side of a backup: a path used as is, or a locker, or a folder standing in for one
@dataclasses.dataclass(frozen = True)
class BackupSide:
    path: str = ""
    locker_type: config.LockerType | None = None
    locker_base: str = ""

# How a backup stores its files, and the lockers whose passphrases encrypt or decrypt them
@dataclasses.dataclass(frozen = True)
class BackupMethod:
    backup_type: config.BackupType = config.BackupType.COPY
    cryption_type: config.CryptionType = config.CryptionType.NONE
    source_locker: config.LockerType | None = None
    dest_locker: config.LockerType | None = None
    delete_original: bool = False

    # The locker whose passphrase a copy uses: the destination's when encrypting, the
    # source's when decrypting, else none
    def get_passphrase_locker(self):
        if self.cryption_type == config.CryptionType.ENCRYPT:
            return self.dest_locker
        if self.cryption_type == config.CryptionType.DECRYPT:
            return self.source_locker
        return None

# The path itself when it exists, else the base path or locker root extended by the game folders given,
# supercategory first, up to the first empty one
def resolve_path(path = "", locker_type = None, base_path = "", game_folders = ()):

    # Use existing path if it exists (and no base_path override)
    if paths.does_path_exist(path) and not base_path:
        return path

    # Start building resolved path from base_path override or locker root
    if base_path and paths.does_path_exist(base_path):
        resolved_path = base_path
    else:
        resolved_path = environment.get_locker_root_dir(locker_type)

    # Augment with gaming categories
    folders = list(itertools.takewhile(bool, game_folders))
    if folders:
        resolved_path = paths.join_paths(resolved_path, config.LockerFolderType.GAMING, *folders)

    # Return result
    return resolved_path

# Copy one file across, stopping on its failure only when exit_on_failure is set and
# skip_on_error is not; a failure under skip_on_error is reported to the error log
def _copy_tree_file(src_path, dest_path, transfer_options, flags):
    success = filebulk.smart_copy(
        src = src_path,
        dest = dest_path,
        transfer_options = transfer_options,
        flags = flags.having(exit_on_failure = flags.exit_on_failure and not transfer_options.skip_on_error))
    if not success and transfer_options.skip_on_error:
        fileops.report_fileio_error(src_path, dest_path, transfer_options.error_log_path, flags)
    return success

# Copy each non-excluded file to the same relative spot under the output; the number that failed
# and were skipped, or None after logging the first failure when skip_on_error is off
def _copy_tree_files(tree, transfer_options, flags):
    failed_count = 0
    for src_file in tree.get_files():
        src_path = paths.join_paths(tree.input_path, src_file)
        if _copy_tree_file(src_path, paths.join_paths(tree.output_path, src_file), transfer_options, flags):
            continue
        if not transfer_options.skip_on_error:
            logger.log_error("Unable to copy file '%s'" % src_path)
            return None
        failed_count += 1
    return failed_count

# Copy every non-excluded file under one folder to the same relative spot under another, without encryption;
# with skip_on_error a failed file is logged and counted instead of stopping the copy
def copy_files_normally(tree, transfer_options = fileops.TransferOptions(), flags = runoptions.CallFlags()):

    # Copy files, counting the skipped ones
    failed_count = _copy_tree_files(tree, transfer_options, flags)
    if failed_count is None:
        return False

    # Check errors
    if failed_count > 0:
        logger.log_warning("copy_files_normally: %d file(s) skipped due to errors%s" % (
            failed_count,
            (" (logged to %s)" % transfer_options.error_log_path) if transfer_options.error_log_path else ""))

    # Should be successful
    return True

# Check an encrypted file decrypts to the same content as a plain one, by way of a copy in
# temp_parent when the usual temporary folder may be too small
def does_encrypted_file_match(encrypted_file, plain_file, passphrase, temp_parent = None, flags = runoptions.CallFlags()):
    with fileops.temporary_directory(directory = temp_parent, flags = flags.having(pretend_run = False)) as tmp_dir:
        if not tmp_dir:
            return False
        tmp_decrypted = paths.join_paths(tmp_dir, paths.get_filename_file(plain_file))
        cryption.decrypt_file(
            src = encrypted_file,
            passphrase = passphrase,
            output_file = tmp_decrypted,
            flags = runoptions.CallFlags(verbose = flags.verbose))
        return hashutil.are_files_identical(
            first = plain_file,
            second = tmp_decrypted,
            flags = runoptions.CallFlags(verbose = flags.verbose))

# Decrypt a file over an existing copy of it, leaving the copy alone when it is identical.
# Returns False when there is nowhere to decrypt it to first.
def update_decrypted_file(src_path, dest_path, passphrase, delete_original = False, flags = runoptions.CallFlags()):
    with fileops.temporary_directory(flags = flags.having(pretend_run = False)) as tmp_dir:
        if not tmp_dir:
            return False
        tmp_decrypted = paths.join_paths(tmp_dir, paths.get_filename_file(dest_path))
        cryption.decrypt_file(
            src = src_path,
            passphrase = passphrase,
            output_file = tmp_decrypted,
            flags = runoptions.CallFlags(verbose = flags.verbose))
        if hashutil.are_files_identical(first = tmp_decrypted, second = dest_path, flags = runoptions.CallFlags(verbose = flags.verbose)):
            logger.log_info("Skipping (identical): '%s'" % dest_path)
            return True
        logger.log_info("Updating: '%s'" % dest_path)
        fileops.make_directory(src = paths.get_filename_directory(dest_path), flags = flags.having(pretend_run = False))
        fileops.move_file_or_directory(src = tmp_decrypted, dest = dest_path, flags = flags.having(pretend_run = False))
    if delete_original:
        fileops.remove_file(src = src_path, flags = flags.having(pretend_run = False))
    return True

# Whether an encrypted destination is kept: it exists and skip_existing is set, or it
# decrypts to the source's content and skip_identical is set
def _is_encrypted_dest_current(dest_path, src_path, passphrase, transfer_options, flags):

    # Skip if already exists
    if transfer_options.skip_existing and paths.does_path_exist(dest_path):
        logger.log_info("Skipping (exists): '%s'" % dest_path)
        return True

    # Skip if destination decrypts to identical content
    if transfer_options.skip_identical and paths.does_path_exist(dest_path) and not flags.pretend_run:
        if does_encrypted_file_match(dest_path, src_path, passphrase, flags = flags):
            logger.log_info("Skipping (identical): '%s'" % dest_path)
            return True
    return False

# Make the destination's folder, then "encrypt" or "decrypt" src_path to dest_path; False after
# logging a failure
def _crypt_into_place(action, src_path, dest_path, passphrase, delete_original, flags):
    fileops.make_directory(
        src = paths.get_filename_directory(dest_path),
        flags = flags)
    if not flags.pretend_run:
        logger.log_info("%sing: '%s' -> '%s'" % (action.capitalize(), src_path, dest_path))
    crypt_function = cryption.encrypt_file if action == "encrypt" else cryption.decrypt_file
    success = crypt_function(
        src = src_path,
        passphrase = passphrase,
        output_file = dest_path,
        delete_original = delete_original,
        flags = flags)
    if not success:
        logger.log_error("Unable to %s file '%s'" % (action, src_path))
        return False
    return True

# Encrypt one file, given relative to the input, into the same spot under the output
# under an encrypted name; False after logging a failed encryption
def _encrypt_tree_file(src_file, tree, passphrase, delete_original, transfer_options, flags):
    src_path = paths.join_paths(tree.input_path, src_file)
    dest_path = paths.join_paths(
        tree.output_path,
        paths.get_filename_directory(src_file),
        cryption.generate_encrypted_filename(paths.get_filename_file(src_file)))
    if _is_encrypted_dest_current(dest_path, src_path, passphrase, transfer_options, flags):
        return True
    return _crypt_into_place("encrypt", src_path, dest_path, passphrase, delete_original, flags)

# Check the passphrase, then run crypt_tree_file over each non-excluded file under the input; False at the first failure
def _crypt_tree_files(crypt_tree_file, tree, passphrase, delete_original, transfer_options, flags):

    # Validate passphrase
    if not cryption.is_passphrase_valid(passphrase):
        logger.log_error("Invalid passphrase")
        return False

    # Look at non-excluded files in the input path
    return all(
        crypt_tree_file(src_file, tree, passphrase, delete_original, transfer_options, flags)
        for src_file in tree.get_files())

# Encrypt every non-excluded file under one folder into the same relative spot under another, under an encrypted name
def copy_and_encrypt_files(
    tree,
    passphrase,
    delete_original = False,
    transfer_options = fileops.TransferOptions(),
    flags = runoptions.CallFlags()):
    return _crypt_tree_files(_encrypt_tree_file, tree, passphrase, delete_original, transfer_options, flags)

# The real name embedded in an encrypted file, or a plain file's own name;
# None after logging when the embedded name cannot be read
def _get_decrypted_filename(src_path, passphrase, flags):
    if not cryption.is_file_encrypted(src_path):
        return paths.get_filename_file(src_path)
    real_name = cryption.get_embedded_filename(
        src = src_path,
        passphrase = passphrase,
        flags = flags)
    if not real_name:
        logger.log_error("Unable to get embedded filename from '%s'" % src_path)
        return None
    return real_name

# Whether a decrypted destination is done with: it exists and skip_existing is set, or
# skip_identical is set and it was updated in place from a temporary decryption
def _is_decrypted_dest_handled(src_path, dest_path, passphrase, delete_original, transfer_options, flags):

    # Skip if already exists
    if transfer_options.skip_existing and paths.does_path_exist(dest_path):
        logger.log_info("Skipping (exists): '%s'" % dest_path)
        return True

    # Decrypt over an existing destination only when its content differs
    if transfer_options.skip_identical and paths.does_path_exist(dest_path) and not flags.pretend_run:
        if update_decrypted_file(src_path, dest_path, passphrase, delete_original, flags):
            return True
    return False

# Decrypt one file, given relative to the input, into the same spot under the output
# under its embedded real name; False after logging a failure
def _decrypt_tree_file(src_file, tree, passphrase, delete_original, transfer_options, flags):
    src_path = paths.join_paths(tree.input_path, src_file)
    real_name = _get_decrypted_filename(src_path, passphrase, flags)
    if not real_name:
        return False
    dest_path = paths.join_paths(tree.output_path, paths.get_filename_directory(src_file), real_name)
    if _is_decrypted_dest_handled(src_path, dest_path, passphrase, delete_original, transfer_options, flags):
        return True
    return _crypt_into_place("decrypt", src_path, dest_path, passphrase, delete_original, flags)

# Decrypt every non-excluded file under one folder into the same relative spot under another, under its embedded real name
def copy_and_decrypt_files(
    tree,
    passphrase,
    delete_original = False,
    transfer_options = fileops.TransferOptions(),
    flags = runoptions.CallFlags()):
    return _crypt_tree_files(_decrypt_tree_file, tree, passphrase, delete_original, transfer_options, flags)

# Copy a folder tree plainly, encrypting or decrypting with the locker's passphrase as cryption_type says
def copy_files(
    tree,
    cryption_type = None,
    locker_type = None,
    delete_original = False,
    transfer_options = fileops.TransferOptions(),
    flags = runoptions.CallFlags()):

    # Plain copy
    if cryption_type in (None, config.CryptionType.NONE):
        return copy_files_normally(tree, transfer_options, flags)

    # Encrypt or decrypt with the locker's passphrase
    passphrase = lockerinfo.LockerInfo(locker_type).get_passphrase()
    if cryption_type == config.CryptionType.ENCRYPT:
        return copy_and_encrypt_files(tree, passphrase, delete_original, transfer_options, flags)
    if cryption_type == config.CryptionType.DECRYPT:
        return copy_and_decrypt_files(tree, passphrase, delete_original, transfer_options, flags)
    return False

# The files 7-Zip wrote for an archive: the archive itself, else its .001, .002, ... volumes,
# else the archive name alone so a move of it still reports the missing file
def get_archive_volume_files(archive_file):
    if paths.does_path_exist(archive_file):
        return [archive_file]
    volume_files = []
    while paths.does_path_exist("%s.%03d" % (archive_file, len(volume_files) + 1)):
        volume_files.append("%s.%03d" % (archive_file, len(volume_files) + 1))
    return volume_files or [archive_file]

# Move an archive, or each of its volumes, from the temporary directory into the output directory
def move_archive_volumes(tmp_archive_file, output_dir, transfer_options, flags):
    for volume_file in get_archive_volume_files(tmp_archive_file):
        if not filebulk.smart_move(
            src = volume_file,
            dest = paths.join_paths(output_dir, paths.get_filename_file(volume_file)),
            transfer_options = transfer_options,
            flags = flags):
            return False
    return True

# Archive a folder in a temporary directory and move the archive into its output folder,
# clearing that first when asked
def archive_folder_into(tree, archive_file_name, clean_output, transfer_options, flags):
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False
        tmp_archive_file = paths.join_paths(tmp_dir, archive_file_name)
        if not archive.create_archive_from_folder(
            archive_file = tmp_archive_file,
            source_dir = tree.input_path,
            excludes = tree.exclude_paths or (),
            compression = archive.CompressionOptions(volume_size = "4092m"),
            flags = flags):
            logger.log_error("Unable to archive backup files from %s to %s" % (tree.input_path, tree.output_path))
            return False
        if clean_output:
            fileops.remove_directory_contents(src = tree.output_path, flags = flags)
        if not move_archive_volumes(tmp_archive_file, tree.output_path, transfer_options, flags):
            logger.log_error("Unable to move archived backup files from %s to %s" % (tree.input_path, tree.output_path))
            return False
        return True

# Pack a folder into output_name in its output folder as a 7z, or the given type, in 4092 MB volumes; False unless the archive lands
def archive_folder(
    tree,
    output_name,
    archive_type = config.ArchiveFileType.SEVENZIP,
    clean_output = False,
    transfer_options = fileops.TransferOptions(),
    flags = runoptions.CallFlags()):

    # Archive, then check the result
    archive_file_name = output_name + archive_type.cval()
    success = archive_folder_into(tree, archive_file_name, clean_output, transfer_options, flags)
    output_archive_file = paths.join_paths(tree.output_path, archive_file_name)
    return success and (paths.does_path_exist(output_archive_file) or paths.does_path_exist(output_archive_file + ".001"))

# The names of the folders directly inside base_dir; empty when it is not a folder
def _get_sub_folder_names(base_dir):
    if not paths.is_path_directory(base_dir):
        return []
    return [obj for obj in paths.get_directory_contents(base_dir) if paths.is_path_directory(paths.join_paths(base_dir, obj))]

# Pack each subfolder of a top-level folder into its own archive in the output, emptying the
# output only before the first; False on the first failure
def _archive_base_folder(base_dir, output_dir, archive_type, clean_output, transfer_options, flags):
    for sub_obj in _get_sub_folder_names(base_dir):
        success = archive_folder_into(
            TreePaths(paths.join_paths(base_dir, sub_obj), output_dir), sub_obj + archive_type.cval(),
            clean_output, transfer_options, flags)
        if not success:
            return False
        clean_output = False
    return True

# Pack each second-level folder into its own archive, kept under its top-level folder's name in the output
def archive_sub_folders(
    tree,
    archive_type = config.ArchiveFileType.SEVENZIP,
    clean_output = False,
    transfer_options = fileops.TransferOptions(),
    flags = runoptions.CallFlags()):

    # Archive each subdirectory of each non-excluded main directory, emptying its output only before the first
    return all(
        _archive_base_folder(
            paths.join_paths(tree.input_path, base_obj), paths.join_paths(tree.output_path, base_obj),
            archive_type, clean_output, transfer_options, flags)
        for base_obj in paths.get_directory_contents(tree.input_path, excludes = tree.exclude_paths))

# The source root for a backup; quits when it is not a directory
def _resolve_backup_source(source, game_folders):
    source_file_root = resolve_path(source.path, source.locker_type, source.locker_base, game_folders)
    if not paths.is_path_directory(source_file_root):
        logger.log_error("Could not resolve source path", quit_program = True)
    return source_file_root

# The destination root for a backup, made when it lies under an existing locker base; quits
# when it is not a directory otherwise
def _resolve_backup_destination(dest, game_folders, flags):
    dest_file_root = resolve_path(dest.path, dest.locker_type, dest.locker_base, game_folders)
    if not paths.is_path_directory(dest_file_root):
        if dest.locker_base and paths.is_path_directory(dest.locker_base):
            fileops.make_directory(dest_file_root, flags = flags.having(exit_on_failure = False))
        else:
            logger.log_error("Could not resolve destination path", quit_program = True)
    return dest_file_root

# The (source, destination) roots for a backup, each side's path or the game folders under its
# locker base or locker; quits when either is unusable or they are the same
def resolve_backup_roots(source, dest, game_folders = (), flags = runoptions.CallFlags()):
    source_file_root = _resolve_backup_source(source, game_folders)
    dest_file_root = _resolve_backup_destination(dest, game_folders, flags)
    if paths.are_paths_equal(source_file_root, dest_file_root):
        logger.log_error("Source and destination paths cannot be the same", quit_program = True)
    return source_file_root, dest_file_root

# Preview a backup; whether the user went ahead
def _confirm_backup_preview(tree, method):
    details = [
        "Source: %s" % tree.input_path,
        "Destination: %s" % tree.output_path,
        "Type: %s" % method.backup_type
    ]
    if method.cryption_type != config.CryptionType.NONE:
        details.append("Cryption: %s" % method.cryption_type)
    if not prompts.prompt_for_preview("Backup files", details):
        logger.log_warning("Operation cancelled by user")
        return False
    return True

# Copy the source tree into the destination, encrypting or decrypting each file; without
# exit_on_failure, failed files are skipped and listed in copy_errors.txt in the destination
def _copy_backup_files(tree, method, transfer_options, flags):
    skip_on_error = not flags.exit_on_failure
    copy_files(
        tree = tree,
        cryption_type = method.cryption_type,
        locker_type = method.get_passphrase_locker(),
        delete_original = method.delete_original,
        transfer_options = transfer_options.having(
            skip_on_error = skip_on_error,
            error_log_path = paths.join_paths(tree.output_path, "copy_errors.txt") if skip_on_error else None),
        flags = flags)

# After a preview, copy a tree into its destination with progress, encrypting or decrypting it as the
# method says, or for an Archive backup pack its second-level folders into split 7z archives there
def backup_tree(
    tree,
    method = BackupMethod(),
    show_preview = True,
    transfer_options = fileops.TransferOptions(),
    flags = runoptions.CallFlags()):

    # Show preview
    if show_preview and not _confirm_backup_preview(tree, method):
        return

    # Copy or archive
    transfer_options = transfer_options.having(show_progress = True)
    if method.backup_type == config.BackupType.COPY:
        _copy_backup_files(tree, method, transfer_options, flags)
    else:
        archive_sub_folders(tree = tree, transfer_options = transfer_options, flags = flags)
