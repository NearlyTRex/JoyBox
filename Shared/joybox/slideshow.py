# Videos made from PDFs and images: the pages of a PDF scroll down, and images drift in directions
# that change from one to the next. Each picture is drawn larger than the video and a moving window
# of it is scaled down, which moves it by less than a pixel a frame.

# Imports
import dataclasses
import re

# Local imports
from joybox import comic
from joybox import command
from joybox import commandbase
from joybox import config
from joybox import fileops
from joybox import image
from joybox import logger
from joybox import paths
from joybox import programs
from joybox import runoptions

PDF_EXTENSION = ".pdf"

# The video's width, and the height assets are limited to
FRAME_SIZE = (1280, config.ASSET_VIDEO_MAX_HEIGHT)
FRAME_RATE = 30

# How much larger than the video pictures are drawn, and how much larger still images are, which
# leaves them room to move
OVERSAMPLE = 2
WINDOW_SIZE = (FRAME_SIZE[0] * OVERSAMPLE, FRAME_SIZE[1] * OVERSAMPLE)
IMAGE_ZOOM = 1.2

# Seconds a page holds still before and after it scrolls, and that pictures fade into each other
HOLD_SECONDS = 1
CROSSFADE_SECONDS = 0.5

# The ways images move, in turn: right or left, and down or up
IMAGE_MOVES = ((1, 0), (0, -1), (-1, 1), (0, 1), (-1, 0), (1, -1), (1, 1), (-1, -1))

# A side with this many times the room of the other is the one an image has to move along
LONG_SIDE_RATIO = 2

# How long pictures are shown: the least seconds for one, the pixels of video a second they move by,
# and the most seconds for the whole video
@dataclasses.dataclass(frozen = True)
class SlideshowOptions:
    picture_seconds: int = 6
    scroll_speed: int = 100
    max_seconds: int = config.ASSET_VIDEO_MAX_SECONDS

# An image, or a page of a PDF by its number, and its width and height
@dataclasses.dataclass(frozen = True)
class Picture:
    file: str
    size: tuple
    page: int = 0

    # The width and height it is drawn at: as wide as the window for a page, covering it for an image
    def get_drawn_size(self):
        width, height = self.size
        scale = WINDOW_SIZE[0] / width
        if not self.page:
            scale = max(scale, WINDOW_SIZE[1] / height) * IMAGE_ZOOM
        return round(width * scale), round(height * scale)

    # How far the window can move over it across and down; 0 down for a page shorter than the window
    def get_room(self):
        width, height = self.get_drawn_size()
        return width - WINDOW_SIZE[0], max(height - WINDOW_SIZE[1], 0)

    # Seconds it is shown for
    def get_seconds(self, options):
        seconds = max(self.get_room()) / OVERSAMPLE / options.scroll_speed
        if self.page:
            seconds += 2 * HOLD_SECONDS
        return min(max(seconds, options.picture_seconds), options.max_seconds)

###########################################################
# Pictures
###########################################################

# The pages of a PDF with their sizes, as they are shown when turned; none, logged, when it cannot be read
def list_pdf_pages(pdf_file):
    pdfinfo_tool = programs.find_tool_program("PdfInfo")
    if not pdfinfo_tool:
        return []
    output = command.run_output_command(cmd = [pdfinfo_tool, "-f", "1", "-l", "-1", pdf_file]) or ""
    turns = {int(page): int(turn) for page, turn in re.findall(r"^Page +(\d+) rot: +(\d+)", output, re.MULTILINE)}
    pages = []
    for page, width, height in re.findall(r"^Page +(\d+) size: +([\d.]+) x ([\d.]+)", output, re.MULTILINE):
        size = (float(width), float(height))
        is_sideways = turns.get(int(page), 0) % 180 == 90
        pages.append(Picture(pdf_file, size[::-1] if is_sideways else size, int(page)))
    if not pages:
        logger.log_error("Unable to read the pages of %s" % pdf_file)
    return pages

# The pictures of one file: the pages of a PDF, or the image itself; none, logged, when it cannot be read
def list_file_pictures(picture_file):
    if paths.get_filename_extension(picture_file).lower() == PDF_EXTENSION:
        return list_pdf_pages(picture_file)
    size = image.get_image_size(picture_file)
    if not size:
        logger.log_error("Unable to read the image %s" % picture_file)
        return []
    return [Picture(picture_file, size)]

# The pictures of a file, or of the PDFs and images in a folder in the order of their names; none
# when any of them cannot be read
def list_pictures(input_path):
    picture_files = [input_path]
    if paths.is_path_directory(input_path):
        picture_files = [
            paths.join_paths(input_path, name)
            for name in sorted(paths.get_directory_contents(input_path), key = comic.natural_sort_key)
            if not name.startswith(".")
            and paths.get_filename_extension(name).lower() in (PDF_EXTENSION,) + comic.PAGE_EXTENSIONS]
    pictures = []
    for picture_file in picture_files:
        file_pictures = list_file_pictures(picture_file)
        if not file_pictures:
            return []
        pictures += file_pictures
    return pictures

# Seconds the pictures take, which fade into each other
def get_total_seconds(pictures, options):
    return sum(picture.get_seconds(options) for picture in pictures) - CROSSFADE_SECONDS * (len(pictures) - 1)

# As many of the pictures as the video has time for, spread evenly from the first one on
def choose_pictures(pictures, options):
    chosen = pictures
    count = len(pictures)
    while count > 1 and get_total_seconds(chosen, options) > options.max_seconds:
        count -= 1
        chosen = [pictures[index * len(pictures) // count] for index in range(count)]
    return chosen

###########################################################
# Video
###########################################################

# The way a picture moves: down for a page, and for an image the one whose turn it is, turned to
# run along its long side when it has one
def get_moves(picture, index):
    if picture.page:
        return 0, 1
    across, down = IMAGE_MOVES[index % len(IMAGE_MOVES)]
    room_across, room_down = picture.get_room()
    if (not across and room_across > room_down * LONG_SIDE_RATIO) or (not down and room_down > room_across * LONG_SIDE_RATIO):
        return down, across
    return across, down

# The window's place along one side, as an FFMpeg expression: the middle when it does not move there
def _build_position(room, move, seconds, hold):
    if not move:
        return "(%s)/2" % room
    progress = "clip((t-%g)/%g,0,1)" % (hold, max(seconds - 2 * hold, CROSSFADE_SECONDS))
    return "(%s)*%s" % (room, progress if move > 0 else "(1-%s)" % progress)

# The FFMpeg filters turning a picture's one frame into its moving part of the video
def build_picture_filters(picture, index, options):
    seconds = picture.get_seconds(options)
    across, down = get_moves(picture, index)
    hold = HOLD_SECONDS if picture.page else 0
    width, height = WINDOW_SIZE
    return ",".join([
        "format=rgb24",
        "pad=%d:%d:-1:-1" % (max(picture.get_drawn_size()[0], width), max(picture.get_drawn_size()[1], height)),
        "loop=loop=-1:size=1",
        "trim=duration=%g" % seconds,
        "crop=%d:%d:x='%s':y='%s'" % (
            width, height,
            _build_position("iw-ow", across, seconds, hold),
            _build_position("ih-oh", down, seconds, hold)),
        "scale=%d:%d:flags=area" % FRAME_SIZE,
        "format=yuv420p",
        "settb=AVTB"])

# The FFMpeg filter graph showing the pictures one after another, each fading into the next, and
# fading out at the end as its [video] output
def build_filter_graph(pictures, options):
    graph = [
        "[%d:v]%s[picture%d]" % (index, build_picture_filters(picture, index, options), index)
        for index, picture in enumerate(pictures)]
    shown = "picture0"
    for index in range(1, len(pictures)):
        offset = get_total_seconds(pictures[:index], options) - CROSSFADE_SECONDS
        graph.append("[%s][picture%d]xfade=duration=%g:offset=%g[shown%d]" % (
            shown, index, CROSSFADE_SECONDS, offset, index))
        shown = "shown%d" % index
    fade_start = max(get_total_seconds(pictures, options) - config.ASSET_VIDEO_FADE_SECONDS, 0)
    graph.append("[%s]fade=t=out:st=%g:d=%d[video]" % (shown, fade_start, config.ASSET_VIDEO_FADE_SECONDS))
    return ";".join(graph)

# Draw a picture to a PNG at its drawn size; False on failure
def draw_picture(picture, output_file, flags = runoptions.CallFlags()):
    width, height = picture.get_drawn_size()
    if not picture.page:
        return image.scale_image(picture.file, output_file, (width, height), flags = flags)
    pdftoppm_tool = programs.find_tool_program("PdfToPpm")
    if not pdftoppm_tool:
        return False
    code = command.run_returncode_command(
        cmd = [
            pdftoppm_tool, "-png", "-singlefile",
            "-f", str(picture.page), "-l", str(picture.page),
            "-scale-to-x", str(width), "-scale-to-y", str(height),
            picture.file, paths.get_filename_split(output_file)[0]],
        flags = flags)
    return code == 0

# Draw the pictures into the folder and make the video from them; False on failure
def write_video(pictures, output_file, drawn_dir, options, flags = runoptions.CallFlags()):
    ffmpeg_tool = programs.find_tool_program("FFMpeg")
    if not ffmpeg_tool:
        return False
    inputs = []
    for index, picture in enumerate(pictures):
        drawn_file = paths.join_paths(drawn_dir, "%d.png" % index)
        if not draw_picture(picture, drawn_file, flags = flags):
            logger.log_error("Unable to draw %s" % picture.file)
            return False
        inputs += ["-framerate", str(FRAME_RATE), "-i", drawn_file]
    code = command.run_returncode_command(
        cmd = [ffmpeg_tool, "-y", "-v", "error"] + inputs + [
            "-filter_complex", build_filter_graph(pictures, options),
            "-map", "[video]", "-c:v", "libx264", "-crf", "20", "-pix_fmt", "yuv420p",
            output_file],
        options = commandbase.create_command_options(blocking_processes = [ffmpeg_tool]),
        flags = flags)
    return code == 0

# Make a video from a PDF, an image or a folder of them, by default beside it with its name; an
# existing one is only replaced when asked. False on failure
def create_slideshow(input_path, output_file = None, options = SlideshowOptions(), overwrite = False, flags = runoptions.CallFlags()):
    if min(options.picture_seconds, options.scroll_speed, options.max_seconds) < 1:
        logger.log_error("Seconds and speed have to be at least 1")
        return False
    if not output_file:
        is_file = paths.is_path_file(input_path)
        output_file = (paths.get_filename_split(input_path)[0] if is_file else paths.join_paths(input_path)) + ".mp4"
    if paths.does_path_exist(output_file) and not overwrite:
        logger.log_error("%s already exists" % output_file)
        return False
    pictures = list_pictures(input_path)
    if not pictures:
        logger.log_error("No PDF or image to show in %s" % input_path)
        return False
    chosen = choose_pictures(pictures, options)
    logger.log_info("Showing %d of %d pictures in %d seconds" % (
        len(chosen), len(pictures), get_total_seconds(chosen, options)))
    if flags.pretend_run:
        return True
    with fileops.temporary_directory(flags = flags) as drawn_dir:
        return bool(drawn_dir) and write_video(chosen, output_file, drawn_dir, options, flags = flags)
