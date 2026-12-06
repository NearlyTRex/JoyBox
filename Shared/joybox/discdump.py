# Imports
import fcntl
import os
import struct

# Local imports
from joybox import config
from joybox import command
from joybox import commandbase
from joybox import fileops
from joybox import hfs
from joybox import logger
from joybox import paths
from joybox import programs
from joybox import serialization

# Linux cdrom ioctls and values, from linux/cdrom.h
CDROMREADTOCHDR = 0x5305
CDROMREADTOCENTRY = 0x5306
CDROMREADRAW = 0x5314
CDROM_DRIVE_STATUS = 0x5326
CDSL_CURRENT = 0x7FFFFFFF
CDS_DISC_OK = 4
CDROM_LBA = 0x01
CDROM_DATA_TRACK = 0x04

# struct cdrom_tocentry: track, adr and control nibbles, address format, lba, data mode
TOC_ENTRY_FORMAT = "BBBxiB3x"

# Raw sectors: 2352 bytes, addressed from 00:02:00, with the data mode after the 12-byte sync and 3-byte address
RAW_SECTOR_SIZE = 2352
RAW_SECTOR_MODE_OFFSET = 15
CD_FRAMES_PER_SECOND = 75
CD_SECONDS_PER_MINUTE = 60
CD_LEAD_IN_FRAMES = 150

# Cooked data sectors
COOKED_SECTOR_SIZE = 2048

# ISO 9660 primary volume descriptor, at sector 16, and its volume identifier
ISO9660_DESCRIPTOR_OFFSET = 16 * COOKED_SECTOR_SIZE
ISO9660_SIGNATURE = b"CD001"
ISO9660_VOLUME_ID_START = 40
ISO9660_VOLUME_ID_END = 72

# Name used when the disc has no readable volume name
DEFAULT_DISC_NAME = "Disc"

# cdrdao reads raw sectors, writing audio little endian as BIN/CUE expects (driver flag 0x20000)
CDRDAO_RAW_DRIVER = "generic-mmc-raw:0x20000"

# Status of a rescued area in a ddrescue map file
DDRESCUE_FINISHED_STATUS = "+"

###########################################################
# Disc layout
###########################################################

# Track (number, lba, is_data) entries of an open drive's table of contents
def read_toc_tracks(fd):
    first_track, last_track = struct.unpack("BB", fcntl.ioctl(fd, CDROMREADTOCHDR, bytes(2)))
    tracks = []
    for number in range(first_track, last_track + 1):
        request = struct.pack(TOC_ENTRY_FORMAT, number, 0, CDROM_LBA, 0, 0)
        _, adr_ctrl, _, lba, _ = struct.unpack(TOC_ENTRY_FORMAT, fcntl.ioctl(fd, CDROMREADTOCENTRY, request))
        tracks.append((number, lba, bool((adr_ctrl >> 4) & CDROM_DATA_TRACK)))
    return tracks

# Data mode (1 or 2) of the sector at an lba of an open drive, from its raw header
def read_sector_mode(fd, lba):
    frames = lba + CD_LEAD_IN_FRAMES
    buffer = bytearray(RAW_SECTOR_SIZE)
    buffer[0:3] = bytes([
        frames // (CD_SECONDS_PER_MINUTE * CD_FRAMES_PER_SECOND),
        (frames // CD_FRAMES_PER_SECOND) % CD_SECONDS_PER_MINUTE,
        frames % CD_FRAMES_PER_SECOND])
    fcntl.ioctl(fd, CDROMREADRAW, buffer, True)
    return buffer[RAW_SECTOR_MODE_OFFSET]

# Pick ISO for a lone mode 1 data track, which a 2048-byte image holds whole, and BIN/CUE for anything else
def choose_dump_type(fd, tracks):
    if len(tracks) != 1 or not tracks[0][2]:
        return config.DiscDumpType.BINCUE
    try:
        sector_mode = read_sector_mode(fd, tracks[0][1])
    except OSError:
        return config.DiscDumpType.BINCUE
    return config.DiscDumpType.ISO if sector_mode == 1 else config.DiscDumpType.BINCUE

# Open a drive for its table of contents, or None with an error when there is no disc ready in it
def open_drive(device):
    try:
        fd = os.open(device, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as e:
        logger.log_error("Unable to open drive '%s': %s" % (device, e))
        return None
    try:
        status = fcntl.ioctl(fd, CDROM_DRIVE_STATUS, CDSL_CURRENT)
    except OSError as e:
        os.close(fd)
        logger.log_error("'%s' is not an optical drive: %s" % (device, e))
        return None
    if status != CDS_DISC_OK:
        os.close(fd)
        logger.log_error("There is no disc ready in '%s'" % device)
        return None
    return fd

# Dump type to use for the disc in a drive: the requested one, or the one its tracks call for; None when unreadable
def resolve_dump_type(device, dump_type):
    fd = open_drive(device)
    if fd is None:
        return None
    try:
        if dump_type != config.DiscDumpType.AUTO:
            return dump_type
        tracks = read_toc_tracks(fd)
        if not tracks:
            logger.log_error("The disc in '%s' has no tracks" % device)
            return None
        return choose_dump_type(fd, tracks)
    except OSError as e:
        logger.log_error("Unable to read the table of contents of '%s': %s" % (device, e))
        return None
    finally:
        os.close(fd)

###########################################################
# Disc name
###########################################################

# Volume identifier of an ISO 9660 disc, or None when it has no ISO 9660 volume
def get_iso9660_volume_name(device):
    descriptor = serialization.read_binary_file(device, offset = ISO9660_DESCRIPTOR_OFFSET, length = ISO9660_VOLUME_ID_END)
    if not descriptor or len(descriptor) < ISO9660_VOLUME_ID_END or descriptor[1:6] != ISO9660_SIGNATURE:
        return None
    return descriptor[ISO9660_VOLUME_ID_START:ISO9660_VOLUME_ID_END].decode("ascii", errors = "replace").strip() or None

# Volume name of a disc: its ISO 9660 name, else its HFS or HFS+ name; None when it has neither
def get_disc_volume_name(device):
    return get_iso9660_volume_name(device) or hfs.get_hfs_volume_name(device)

# File name for an image from a disc name, which may hold path separators; a default when nothing usable is left
def get_image_name(disc_name):
    if not disc_name:
        return DEFAULT_DISC_NAME
    return paths.replace_invalid_path_characters(disc_name.replace("/", "-").replace("\\", "-")) or DEFAULT_DISC_NAME

###########################################################
# ISO
###########################################################

# Bytes a ddrescue map file still lists as not rescued; None when the map is unreadable
def get_unrescued_size(map_file):
    lines = serialization.read_text_lines(map_file)
    if lines is None:
        return None
    entries = [line.split() for line in lines if line.strip() and not line.lstrip().startswith("#")]
    return sum(int(entry[1], 0) for entry in entries[1:] if len(entry) >= 3 and entry[2] != DDRESCUE_FINISHED_STATUS)

# Map file ddrescue keeps beside an image while it is incomplete, so a rerun resumes it
def get_rescue_map_file(iso_file):
    return iso_file + ".map"

# Check a rescue left nothing unread, removing its map once it is complete
def finish_rescue(iso_file, verbose, exit_on_failure):
    map_file = get_rescue_map_file(iso_file)
    unrescued_size = get_unrescued_size(map_file)
    if unrescued_size is None:
        logger.log_error("Unable to read the ddrescue map '%s'" % map_file, quit_program = exit_on_failure)
        return False
    if unrescued_size:
        logger.log_error("%d bytes of '%s' could not be read; run again to retry them" % (unrescued_size, iso_file), quit_program = exit_on_failure)
        return False
    return fileops.remove_file(src = map_file, verbose = verbose, exit_on_failure = exit_on_failure)

# Copy a disc's 2048-byte data sectors to an iso with ddrescue, retrying bad sectors and resuming an earlier run
def dump_disc_iso(device, iso_file, retry_passes = 3, verbose = False, pretend_run = False, exit_on_failure = False):
    ddrescue_tool = programs.find_tool_program("DDRescue")
    if not ddrescue_tool:
        return False
    code = command.run_returncode_command(
        cmd = [
            ddrescue_tool,
            "--sector-size=%d" % COOKED_SECTOR_SIZE,
            "--retry-passes=%d" % retry_passes,
            device,
            iso_file,
            get_rescue_map_file(iso_file)
        ],
        options = commandbase.create_command_options(
            output_paths = [iso_file],
            blocking_processes = [ddrescue_tool]),
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if code != 0:
        logger.log_error("ddrescue could not copy '%s'" % device, quit_program = exit_on_failure)
        return False
    if pretend_run:
        return True
    return finish_rescue(iso_file, verbose, exit_on_failure)

###########################################################
# BIN/CUE
###########################################################

# Run a disc-reading command in the output folder, so the sheets it writes name their files without a path
def run_in_output_dir(cmd, output_dir, output_paths, verbose, pretend_run, exit_on_failure):
    code = command.run_returncode_command(
        cmd = cmd,
        options = commandbase.create_command_options(
            cwd = output_dir,
            output_paths = output_paths,
            blocking_processes = [cmd[0]]),
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)
    if code != 0:
        logger.log_error("'%s' failed with exit code %d" % (paths.get_filename_file(cmd[0]), code), quit_program = exit_on_failure)
    return code == 0

# Read every track of a disc as raw sectors into a bin with cdrdao, then write its cue from cdrdao's toc
def dump_disc_bincue(device, bin_file, cue_file, verbose = False, pretend_run = False, exit_on_failure = False):
    cdrdao_tool = programs.find_tool_program("Cdrdao")
    toc2cue_tool = programs.find_tool_program("Toc2Cue")
    if not cdrdao_tool or not toc2cue_tool:
        return False
    output_dir = paths.get_filename_directory(bin_file)
    toc_file = paths.join_paths(output_dir, paths.get_filename_basename(bin_file) + config.DiscImageFileType.TOC.cval())
    bin_name, toc_name, cue_name = (paths.get_filename_file(path) for path in (bin_file, toc_file, cue_file))
    read_cmd = [cdrdao_tool, "read-cd", "--read-raw", "--device", device, "--driver", CDRDAO_RAW_DRIVER, "--datafile", bin_name, toc_name]
    if not run_in_output_dir(read_cmd, output_dir, [bin_file, toc_file], verbose, pretend_run, exit_on_failure):
        return False
    if not run_in_output_dir([toc2cue_tool, toc_name, cue_name], output_dir, [cue_file], verbose, pretend_run, exit_on_failure):
        return False
    return fileops.remove_file(src = toc_file, verbose = verbose, pretend_run = pretend_run, exit_on_failure = exit_on_failure)

###########################################################
# Dumping
###########################################################

# Image paths a dump type writes for a disc name in an output folder
def get_dump_files(output_dir, disc_name, dump_type):
    base_path = paths.join_paths(output_dir, disc_name)
    if dump_type == config.DiscDumpType.ISO:
        return [base_path + config.DiscImageFileType.ISO.cval()]
    return [base_path + ".bin", base_path + config.DiscImageFileType.CUE.cval()]

# An image already there blocks a dump, unless it is an iso a ddrescue map says is still incomplete
def is_dump_blocked(dump_files, dump_type):
    existing_files = [dump_file for dump_file in dump_files if paths.does_path_exist(dump_file)]
    if not existing_files:
        return False
    if dump_type == config.DiscDumpType.ISO and paths.does_path_exist(get_rescue_map_file(dump_files[0])):
        return False
    logger.log_error("'%s' already exists" % existing_files[0])
    return True

# Format and image paths for dumping the disc in a drive, named after its volume unless a name is given;
# None when the drive cannot be read or an image is already there
def plan_disc_dump(device, output_dir, disc_name = None, dump_type = config.DiscDumpType.AUTO):
    dump_type = resolve_dump_type(device, dump_type)
    if not dump_type:
        return None
    dump_files = get_dump_files(output_dir, get_image_name(disc_name or get_disc_volume_name(device)), dump_type)
    if is_dump_blocked(dump_files, dump_type):
        return None
    return (dump_type, dump_files)

# Dump the disc in a drive to the image paths a plan gave, making their folder first
def dump_disc(
    device,
    dump_type,
    dump_files,
    retry_passes = 3,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    output_dir = paths.get_filename_directory(dump_files[0])
    if not fileops.make_directory(src = output_dir, verbose = verbose, pretend_run = pretend_run, exit_on_failure = exit_on_failure):
        return False
    if dump_type == config.DiscDumpType.ISO:
        return dump_disc_iso(device, dump_files[0], retry_passes, verbose, pretend_run, exit_on_failure)
    return dump_disc_bincue(device, dump_files[0], dump_files[1], verbose, pretend_run, exit_on_failure)
