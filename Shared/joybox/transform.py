# Imports
import dataclasses
import os
import os.path

# Local imports
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import filebulk
from joybox import gamenaming
from joybox import install
from joybox import computer
from joybox import archive
from joybox import playlist
from joybox import paths
from joybox import chd
from joybox import playstation
from joybox import progress
from joybox import runoptions
from joybox import xbox

###########################################################

# Where a computer game is unpacked: the install image being made, its cached copy, and the
# folder the game's files end up in
@dataclasses.dataclass(frozen = True)
class UnpackPaths:
    install_file: str
    cached_install_file: str
    extract_dir: str

# Find the archive packed by hand next to a game's files, for stores like Steam
# that only send raw files: a 7z, the first part of a split 7z, or a self-extracting exe
def find_prepackaged_archive(source_file, game_name):
    source_dir = paths.get_filename_directory(source_file)
    for extension in (".7z", ".7z.001"):
        candidate = paths.join_paths(source_dir, game_name + extension)
        if os.path.exists(candidate):
            return candidate
    return paths.join_paths(source_dir, game_name + ".exe")

# Make output_dir, leaving any failure to the steps that write into it
def _make_output_dir(output_dir, flags):
    fileops.make_directory(
        src = output_dir,
        flags = flags)

# The disc image files of a source: itself when is_single_image, those its playlist lists, or none
def _list_disc_image_files(source_file, is_single_image, flags):
    disc_image_files = []
    if is_single_image:
        disc_image_files = [paths.get_filename_file(source_file)]
    if playlist.is_playlist_file(source_file):
        disc_image_files = playlist.read_playlist(
            input_file = source_file,
            flags = flags)
    return disc_image_files

# Touch the raw files index in output_dir; (True, index file) or (False, error)
def _touch_raw_index(output_dir, flags):
    success = fileops.touch_file(
        src = paths.join_paths(output_dir, config.RAW_FILES_INDEX),
        flags = flags)
    if not success:
        return (False, "Unable to create raw index")
    return (True, paths.join_paths(output_dir, config.RAW_FILES_INDEX))

# Unpack a computer game into output_dir from its pre-packaged archive, or by running its installers
# into an install image that is backed up then unpacked; returns (success, index file or error)
def transform_computer_programs(
    game_info,
    source_file,
    output_dir,
    keep_setup_files = False,
    flags = runoptions.CallFlags()):

    # Get game info
    game_name = game_info.get_name()
    game_category = game_info.get_category()
    game_subcategory = game_info.get_subcategory()

    # Get paths
    cached_install_dir = environment.get_cache_gaming_install_dir(game_category, game_subcategory, game_name)
    unpack_paths = UnpackPaths(
        install_file = paths.join_paths(output_dir, game_name + ".install"),
        cached_install_file = paths.join_paths(cached_install_dir, game_name + ".install"),
        extract_dir = paths.join_paths(output_dir, gamenaming.derive_regular_name_from_game_name(game_name)))

    # Make directories
    _make_output_dir(output_dir, flags)
    _make_output_dir(cached_install_dir, flags)

    # Unpack game files
    error = _unpack_computer_game(game_info, source_file, unpack_paths, keep_setup_files, flags)
    if error:
        return (False, error)

    # Touch index file
    return _touch_raw_index(unpack_paths.extract_dir, flags)

# Unpack a computer game from its pre-packaged archive when there is one, otherwise from its install image
# Returns the error, or None on success
def _unpack_computer_game(game_info, source_file, unpack_paths, keep_setup_files, flags):

    # Get pre-packaged archive
    prepackaged_archive = find_prepackaged_archive(source_file, game_info.get_name())

    # Pre-packaged archive
    progress.report_step("Extracting")
    if paths.is_path_file(prepackaged_archive):
        success = archive.extract_archive(
            archive_file = prepackaged_archive,
            extract_dir = unpack_paths.extract_dir,
            flags = flags)
        return None if success else "Unable to extract game"

    # Normal installer files
    return _unpack_installed_game(game_info, source_file, unpack_paths, keep_setup_files, flags)

# Unpack the cached install image into its extract folder, first installing and caching it when missing
# Returns the error, or None on success
def _unpack_installed_game(game_info, source_file, unpack_paths, keep_setup_files, flags):

    # Check for existing install image
    if not paths.does_path_exist(unpack_paths.cached_install_file):
        error = _create_cached_install_image(game_info, source_file, unpack_paths, keep_setup_files, flags)
        if error:
            return error

    # Unpack install image
    success = install.unpack_install_image(
        input_image = unpack_paths.cached_install_file,
        output_dir = unpack_paths.extract_dir,
        flags = flags)
    if not success:
        return "Unable to unpack install image"
    return None

# Run the game's installers into an install image and move it to the install cache; the error, or None
def _create_cached_install_image(game_info, source_file, unpack_paths, keep_setup_files, flags):

    # Create install image
    success = computer.setup_computer_game(
        game_info = game_info,
        source_file = source_file,
        output_image = unpack_paths.install_file,
        keep_setup_files = keep_setup_files,
        flags = flags)
    if not success:
        return "Unable to install computer game"

    # Backup install image
    success = filebulk.smart_transfer(
        src = unpack_paths.install_file,
        dest = unpack_paths.cached_install_file,
        delete_afterwards = True,
        transfer_options = fileops.TransferOptions(show_progress = True),
        flags = flags)
    if not success:
        return "Unable to backup computer game install"
    return None

###########################################################

# Extract a CHD, or each CHD a playlist lists, to ISO in output_dir, rewriting the playlist to match
# Returns (True, iso or m3u path), or (False, source_file) when there was nothing to extract
def transform_disc_image(
    source_file,
    output_dir,
    flags = runoptions.CallFlags()):

    # Make directories
    _make_output_dir(output_dir, flags)

    # Get disc images
    disc_image_files = _list_disc_image_files(source_file, chd.is_chd_file(source_file), flags)

    # Extract disc images
    for disc_image_file in disc_image_files:
        if chd.is_chd_file(disc_image_file):
            progress.report_step("Extracting %s" % paths.get_filename_file(disc_image_file))
            success = chd.extract_disc_chd(
                chd_file = paths.join_paths(paths.get_filename_directory(source_file), disc_image_file),
                binary_file = paths.join_paths(output_dir, paths.get_filename_basename(disc_image_file) + config.DiscImageFileType.ISO.cval()),
                toc_file = paths.join_paths(output_dir, paths.get_filename_basename(disc_image_file) + ".toc"),
                flags = flags)
            if not success:
                return (False, "Unable to extract disc images")

    # Write playlist
    if playlist.is_playlist_file(source_file):
        success = _write_iso_playlist(source_file, output_dir, disc_image_files, flags)
        if not success:
            return (False, "Unable to write playlist")

    # Return output
    if chd.is_chd_file(source_file):
        return (True, paths.join_paths(output_dir, paths.get_filename_basename(source_file) + config.DiscImageFileType.ISO.cval()))
    if playlist.is_playlist_file(source_file):
        return (True, paths.join_paths(output_dir, paths.get_filename_basename(source_file) + ".m3u"))

    # No transformation was done
    return (False, source_file)

# Write an m3u in output_dir, named after the source playlist, listing its CHDs as the extracted ISOs
def _write_iso_playlist(source_file, output_dir, disc_image_files, flags):
    playlist_contents = []
    for disc_image_file in disc_image_files:
        playlist_contents += [disc_image_file.replace(".chd", ".iso")]
    return playlist.write_playlist(
        output_file = paths.join_paths(output_dir, paths.get_filename_basename(source_file) + ".m3u"),
        playlist_contents = playlist_contents,
        flags = flags)

###########################################################

# Rewrite an Xbox ISO, or each ISO a playlist lists, in place with extract-xiso; returns (success, path or error)
def transform_xbox_disc_image(
    source_file,
    output_dir,
    flags = runoptions.CallFlags()):

    # Make directories
    _make_output_dir(output_dir, flags)

    # Get disc images
    disc_image_files = _list_disc_image_files(source_file, source_file.endswith(".iso"), flags)

    # Rewrite xbox disc images
    progress.report_step("Rewriting the disc images")
    for disc_image_file in disc_image_files:
        if disc_image_file.endswith(".iso"):
            success = xbox.rewrite_xbox_iso(
                iso_file = paths.join_paths(paths.get_filename_directory(source_file), disc_image_file),
                delete_original = True,
                flags = flags)
            if not success:
                return (False, "Unable to rewrite xbox disc images")

    # Return output
    return (True, paths.join_paths(output_dir, paths.get_filename_file(source_file)))

###########################################################

# Extract a PS3 ISO with its disc key into output_dir, then the pkg files on it; returns (success, index file or error)
def transform_ps3_disc_image(
    source_file,
    source_file_dkey,
    output_dir,
    flags = runoptions.CallFlags()):

    # Make directories
    _make_output_dir(output_dir, flags)

    # Get disc images
    disc_image_files = _list_disc_image_files(source_file, source_file.endswith(".iso"), flags)

    # Extract disc images
    iso_files = [disc_image_file for disc_image_file in disc_image_files if disc_image_file.endswith(".iso")]
    for iso_file in iso_files:
        success = playstation.extract_ps3_iso(
            iso_file = paths.join_paths(paths.get_filename_directory(source_file), iso_file),
            dkey_file = source_file_dkey,
            extract_dir = output_dir,
            flags = flags)
        if not success:
            return (False, "Unable to extract ps3 disc images")

    # Extract the game and extra pkgs the discs hold, once for all discs
    if iso_files and not _extract_ps3_disc_packages(output_dir, flags):
        return (False, "Unable to extract ps3 pkg files")

    # Touch index file
    return _touch_raw_index(output_dir, flags)

# Extract each game and extra pkg of extracted PS3 discs beside itself; False at the first that fails
def _extract_ps3_disc_packages(output_dir, flags):
    for pkg_file in paths.build_file_list_by_extensions(output_dir, extensions = [".PKG", ".pkg"]):
        should_extract = False
        if "PS3_GAME/PKGDIR" in pkg_file:
            should_extract = True
        if "PS3_EXTRA" in pkg_file:
            should_extract = True
        if not should_extract:
            continue
        pkg_dir = paths.get_filename_directory(pkg_file)
        pkg_name = paths.get_filename_basename(pkg_file)
        success = playstation.extract_psn_pkg(
            pkg_file = pkg_file,
            extract_dir = paths.join_paths(pkg_dir, pkg_name),
            flags = flags)
        if not success:
            return False
    return True

###########################################################

# Copy the .rap licenses beside a PS3 pkg and extract the pkgs into output_dir; returns (success, index file or error)
def transform_ps3_network_package(
    source_file,
    output_dir,
    flags = runoptions.CallFlags()):

    # Make directories
    _make_output_dir(output_dir, flags)

    # Copy rap files
    if not _copy_rap_files(source_file, output_dir, flags):
        return (False, "Unable to copy rap files")

    # Extract ps3 pkg files
    progress.report_step("Extracting the package")
    if not _extract_sibling_pkg_files(source_file, output_dir, flags):
        return (False, "Unable to extract ps3 pkg files")

    # Touch index file
    return _touch_raw_index(output_dir, flags)

# Copy each .rap beside the source into output_dir, named by its pkg's content id; False at the first failed copy
# A .rap whose pkg has no content id is skipped
def _copy_rap_files(source_file, output_dir, flags):
    for obj in paths.get_directory_contents(paths.get_filename_directory(source_file)):
        if not obj.endswith(".rap"):
            continue
        rap_file = paths.join_paths(paths.get_filename_directory(source_file), obj)
        pkg_file = paths.join_paths(paths.get_filename_directory(source_file), obj.replace(".rap", ".pkg"))
        content_id = playstation.get_psn_package_content_id(pkg_file)
        if content_id:
            success = fileops.copy_file_or_directory(
                src = rap_file,
                dest = paths.join_paths(output_dir, content_id + ".rap"),
                flags = flags)
            if not success:
                return False
    return True

# Extract each .pkg beside the source into output_dir; False at the first that fails
def _extract_sibling_pkg_files(source_file, output_dir, flags):
    for obj in paths.get_directory_contents(paths.get_filename_directory(source_file)):
        if obj.endswith(".pkg"):
            pkg_file = paths.join_paths(paths.get_filename_directory(source_file), obj)
            success = playstation.extract_psn_pkg(
                pkg_file = pkg_file,
                extract_dir = output_dir,
                flags = flags)
            if not success:
                return False
    return True

###########################################################

# Copy the .work.bin licenses beside a Vita pkg and extract the pkgs into output_dir; returns (success, index file or error)
def transform_psv_network_package(
    source_file,
    output_dir,
    flags = runoptions.CallFlags()):

    # Make directories
    _make_output_dir(output_dir, flags)

    # Copy work.bin files
    for obj in paths.get_directory_contents(paths.get_filename_directory(source_file)):
        if obj.endswith(".work.bin"):
            success = fileops.copy_file_or_directory(
                src = paths.join_paths(paths.get_filename_directory(source_file), obj),
                dest = paths.join_paths(output_dir, "work.bin"),
                flags = flags)
            if not success:
                return (False, "Unable to copy work.bin files")

    # Extract psv pkg files
    progress.report_step("Extracting the package")
    if not _extract_sibling_pkg_files(source_file, output_dir, flags):
        return (False, "Unable to extract psv pkg files")

    # Touch index file
    return _touch_raw_index(output_dir, flags)

###########################################################

# Turn a game's stored file into its playable form in a temp dir, by platform, then move it into output_dir
# Returns (success, output path or error)
def transform_game_file(
    game_info,
    source_dir,
    output_dir,
    keep_setup_files = False,
    flags = runoptions.CallFlags()):

    # Output dir doesn't exist
    if not paths.is_path_directory(output_dir):
        return (False, "Output directory doesn't exist")

    # Transform in a temporary directory
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return (False, "Unable to create temporary directory")
        return transform_game_file_in(
            game_info = game_info,
            source_dir = source_dir,
            output_dir = output_dir,
            tmp_dir_result = tmp_dir,
            keep_setup_files = keep_setup_files,
            flags = flags)

# Transform game file using a temporary directory
def transform_game_file_in(
    game_info,
    source_dir,
    output_dir,
    tmp_dir_result,
    keep_setup_files = False,
    flags = runoptions.CallFlags()):

    # Transform by platform
    transform_success, transform_result = _transform_by_platform(
        game_info, source_dir, tmp_dir_result, keep_setup_files, flags)
    if not transform_success:
        return (False, transform_result)

    # No transformation was able to be done
    if not os.path.exists(transform_result):
        return (False, "No transformation was able to be done")

    # Move transformed output out of temporary directory
    progress.report_step("Moving the finished files")
    success = filebulk.move_contents(
        src = paths.get_filename_directory(transform_result),
        dest = output_dir,
        flags = flags)
    if not success:
        return (False, "Unable to move transformed output")

    # Return final result
    return (True, paths.join_paths(output_dir, paths.get_filename_file(transform_result)))

# Run the transform for the game's platform into tmp_dir_result; (success, output path or error)
# A platform with no transform gives the no-transformation error
def _transform_by_platform(game_info, source_dir, tmp_dir_result, keep_setup_files, flags):
    game_category = game_info.get_category()
    game_subcategory = game_info.get_subcategory()
    if game_category == config.Category.COMPUTER:
        return transform_computer_programs(
            game_info = game_info,
            source_file = paths.join_paths(source_dir, game_info.get_transform_file()),
            output_dir = tmp_dir_result,
            keep_setup_files = keep_setup_files,
            flags = flags)
    if game_subcategory in [config.Subcategory.MICROSOFT_XBOX, config.Subcategory.MICROSOFT_XBOX_360]:
        return _transform_xbox_game(game_info, source_dir, tmp_dir_result, flags)
    if game_subcategory == config.Subcategory.SONY_PLAYSTATION_3:
        return _transform_ps3_game(game_info, source_dir, tmp_dir_result, flags)
    if game_subcategory == config.Subcategory.SONY_PLAYSTATION_NETWORK_PS3:
        return transform_ps3_network_package(
            source_file = paths.join_paths(source_dir, game_info.get_transform_file()),
            output_dir = tmp_dir_result,
            flags = flags)
    if game_subcategory == config.Subcategory.SONY_PLAYSTATION_NETWORK_PSV:
        return transform_psv_network_package(
            source_file = paths.join_paths(source_dir, game_info.get_transform_file()),
            output_dir = tmp_dir_result,
            flags = flags)
    return (False, "No transformation was able to be done")

# Extract an Xbox game's CHD to ISO, then rewrite the ISO with extract-xiso; (success, path or error)
def _transform_xbox_game(game_info, source_dir, tmp_dir_result, flags):
    iso_success, iso_result = transform_disc_image(
        source_file = paths.join_paths(source_dir, game_info.get_transform_file()),
        output_dir = tmp_dir_result,
        flags = flags)
    if not iso_success:
        return (False, iso_result)
    return transform_xbox_disc_image(
        source_file = iso_result,
        output_dir = tmp_dir_result,
        flags = flags)

# Extract a PS3 game's CHD to ISO under iso, then the ISO and its pkgs under output; (success, path or error)
def _transform_ps3_game(game_info, source_dir, tmp_dir_result, flags):
    iso_success, iso_result = transform_disc_image(
        source_file = paths.join_paths(source_dir, game_info.get_transform_file()),
        output_dir = paths.join_paths(tmp_dir_result, "iso"),
        flags = flags)
    if not iso_success:
        return (False, iso_result)
    return transform_ps3_disc_image(
        source_file = iso_result,
        source_file_dkey = paths.join_paths(source_dir, game_info.get_key_file()),
        output_dir = paths.join_paths(tmp_dir_result, "output"),
        flags = flags)
