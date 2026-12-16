# Imports
import re

# Local imports
from joybox import config
from joybox import strings
from joybox import logger
from joybox import paths
from joybox import serialization

# Check if a file is a playlist
def is_playlist_file(path):
    return path.endswith(".m3u")

# Read playlist file
def read_playlist(
    input_file,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    if verbose:
        logger.log_info("Reading playlist file %s" % input_file)
    if not pretend_run:
        lines = serialization.read_text_lines(input_file, exit_on_failure = exit_on_failure)
        return [line.strip() for line in lines] if lines is not None else []
    return []

# Write playlist file
def write_playlist(
    output_file,
    playlist_contents = (),
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    if verbose:
        logger.log_info("Writing playlist file %s" % output_file)
    if not pretend_run:
        contents = "".join(entry + "\n" for entry in playlist_contents)
        return serialization.write_text_file(output_file, contents, exit_on_failure = exit_on_failure)
    return True

# Matching files anywhere under source_dir, as paths or bare file names when only_keep_ends
def list_tree_playlist_entries(source_dir, extensions, only_keep_ends):
    playlist_contents = []
    for file in paths.build_file_list_by_extensions(source_dir, extensions = extensions):
        if only_keep_ends:
            playlist_contents.append(paths.get_filename_file(file))
        else:
            playlist_contents.append(file)
    return playlist_contents

# Matching files directly in source_dir, as paths or bare names when only_keep_ends
def list_directory_playlist_entries(source_dir, extensions, only_keep_ends):
    playlist_contents = []
    for obj in paths.get_directory_contents(source_dir):
        obj_path = paths.join_paths(source_dir, obj)
        if not paths.is_path_file(obj_path):
            continue
        if not paths.does_filename_match_extensions(obj_path, extensions):
            continue
        if only_keep_ends:
            playlist_contents.append(obj)
        else:
            playlist_contents.append(obj_path)
    return playlist_contents

# Generate playlist file
def generate_playlist(
    source_dir,
    output_file,
    extensions = None,
    recursive = False,
    allow_empty_lists = False,
    allow_single_lists = False,
    only_keep_ends = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Get extensions
    extensions = [] if extensions is None else extensions

    # Generate playlist contents
    if recursive:
        playlist_contents = list_tree_playlist_entries(source_dir, extensions, only_keep_ends)
    else:
        playlist_contents = list_directory_playlist_entries(source_dir, extensions, only_keep_ends)

    # Check length
    if not allow_empty_lists and len(playlist_contents) == 0:
        return True
    if not allow_single_lists and len(playlist_contents) == 1:
        return True

    # Write playlist
    return write_playlist(
        output_file = output_file,
        playlist_contents = strings.sort_strings_with_length(playlist_contents),
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Generate tree playlist file
def generate_tree_playlist(
    source_dir,
    output_file,
    extensions = None,
    allow_empty_lists = False,
    allow_single_lists = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    return generate_playlist(
        source_dir = source_dir,
        output_file = output_file,
        extensions = extensions,
        recursive = True,
        allow_empty_lists = allow_empty_lists,
        allow_single_lists = allow_single_lists,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Write a <dirname>.m3u of bare file names into each directory under source_dir that directly holds matching files
def generate_local_playlists(
    source_dir,
    extensions = None,
    allow_empty_lists = False,
    allow_single_lists = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Check each directory for the requested files
    for input_dir in paths.build_directory_list(source_dir):
        if paths.does_directory_contain_files_by_extensions(
            path = input_dir,
            extensions = extensions,
            recursive = False):

            # Generate local playlist
            success = generate_playlist(
                source_dir = input_dir,
                output_file = paths.join_paths(input_dir, paths.get_directory_name(input_dir) + ".m3u"),
                extensions = extensions,
                recursive = False,
                allow_empty_lists = allow_empty_lists,
                allow_single_lists = allow_single_lists,
                only_keep_ends = True,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)
            if not success:
                return False

    # Should be successful
    return True

# Disc markers in file names: numbered "(Disc 1)", "(Disk 2)", "(Disc 1 of 3)", lettered "(Disc A)", or labelled "(Game Disc)", "(Bonus Disc)"
disc_marker_pattern = re.compile(r"\((?:(?:disc|disk) (\d+|[a-z])(?: of \d+)?|([^()]+) (?:disc|disk))\)", re.IGNORECASE)

# Get disc sort key: numbered discs first, then lettered, then labelled with the game disc leading
def get_disc_sort_key(filename):
    disc_match = disc_marker_pattern.search(filename)
    if not disc_match:
        return None
    disc_id, disc_label = disc_match.groups()
    if disc_id and disc_id.isdigit():
        return (0, int(disc_id), "")
    if disc_id:
        return (1, 0, disc_id.lower())
    disc_label = disc_label.lower()
    return (2, 0 if disc_label == "game" else 1, disc_label)

# Get disc sort key for an image named after the game plus one label, as some multi-disc
# sets are, e.g. "Game (Data).chd"; the game disc leads, then the rest by label. None when
# the name is anything else
def get_game_disc_sort_key(filename, game_name):
    stem = paths.get_filename_basename(filename)
    prefix = game_name + " ("
    if not stem.startswith(prefix) or not stem.endswith(")"):
        return None
    disc_label = stem[len(prefix):-1]
    if not disc_label or "(" in disc_label or ")" in disc_label:
        return None
    disc_label = disc_label.lower()
    return (2, 0 if disc_label == "game" else 1, disc_label)

# Disc images grouped by sort key; None when any image has no key
def group_disc_images(disc_images, get_sort_key):
    discs = {}
    for disc_image in disc_images:
        disc_key = get_sort_key(disc_image)
        if not disc_key:
            return None
        discs.setdefault(disc_key, []).append(disc_image)
    return discs

# Get disc playlist contents, in disc order, or None when one disc has several images. Discs
# are told by their disc markers, or failing those, when every image is the game's name plus
# its own label
def get_disc_playlist_contents(source_dir, game_name = None):
    disc_images = [
        obj for obj in paths.get_directory_contents(source_dir)
        if paths.is_path_file(paths.join_paths(source_dir, obj))
        and paths.does_filename_match_extensions(obj, config.DiscImageFileType.cvalues())]
    discs = {}
    for disc_image in disc_images:
        disc_key = get_disc_sort_key(disc_image)
        if disc_key:
            discs.setdefault(disc_key, []).append(disc_image)
    if not discs and game_name:
        discs = group_disc_images(disc_images, lambda disc_image: get_game_disc_sort_key(disc_image, game_name)) or {}
    if any(len(disc_files) > 1 for disc_files in discs.values()):
        return None
    if len(discs) < 2:
        return []
    return [discs[disc_key][0] for disc_key in sorted(discs)]

# Generate disc playlist, unless the directory already has a playlist
def generate_disc_playlist(
    source_dir,
    playlist_name,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Keep an existing playlist
    if paths.does_directory_contain_files_by_extensions(path = source_dir, extensions = [".m3u"], recursive = False):
        return True

    # Get numbered discs
    disc_files = get_disc_playlist_contents(source_dir, playlist_name)
    if disc_files is None:
        logger.log_warning("Several disc images share a disc in %s, not creating a playlist" % source_dir)
        return True
    if not disc_files:
        return True

    # Write playlist
    output_file = paths.join_paths(source_dir, playlist_name + ".m3u")
    logger.log_info("Creating disc playlist %s" % output_file)
    return write_playlist(
        output_file = output_file,
        playlist_contents = disc_files,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
