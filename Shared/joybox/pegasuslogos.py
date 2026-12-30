# Platform logos for the Pegasus theme, which shows assets/logos/<collection name>.svg on
# each platform's card but ships its logos under short names such as snes.svg.

# Imports
import xml.etree.ElementTree as ET

# Local imports
from joybox import config
from joybox import logger
from joybox import paths
from joybox import programcatalog
from joybox import programs
from joybox import runoptions
from joybox import serialization

SVG_NAMESPACE = "http://www.w3.org/2000/svg"

# Prefixes to write namespaces with; Qt looks for xlink:href by that exact name
SVG_PREFIXES = {
    "": SVG_NAMESPACE,
    "xlink": "http://www.w3.org/1999/xlink",
}

# Attributes of an svg root that place its canvas rather than style its contents
CANVAS_ATTRIBUTES = {"viewBox", "width", "height", "x", "y", "version", "preserveAspectRatio"}

# The box a captioned logo is scaled into, and the gap between it and the caption
LOGO_BOX = (420.0, 64.0)
CAPTION_GAP = 6.0

# Caption text heights, alone and under a logo, and the width to allow each character of one unit high
CAPTION_SIZE = 72.0
SMALL_CAPTION_SIZE = 36.0
CHARACTER_WIDTH = 0.6

# The font Pegasus carries and draws its own card names in
CAPTION_FONT = "Roboto Condensed"

# The theme's folder of platform logos in the Pegasus install for a platform such as linux
def get_logos_dir(program_platform):
    return paths.join_paths(
        programs.get_tool_path_config_value("Pegasus", "themes_dir", program_platform),
        "PegasusThemeGrid",
        "assets",
        "logos")

# The logo and caption choices of each platform, by its name
def load_logo_choices():
    return serialization.read_toml_file(
        paths.join_paths(paths.get_filename_directory(programcatalog.get_family_dir(programcatalog.FAMILY_TOOLS)), "pegasus_logos.toml"),
        flags = runoptions.CallFlags(exit_on_failure = True))

# The logo file the theme looks for on a platform's card
def get_platform_logo_file(logos_dir, game_platform):
    return paths.join_paths(logos_dir, game_platform.val().lower() + ".svg")

###########################################################
# Drawing
###########################################################

# Left, top, width and height of an svg's canvas, from its viewBox or else its size
def get_canvas(root):
    view_box = root.get("viewBox")
    if view_box:
        left, top, width, height = (float(value) for value in view_box.replace(",", " ").split())
        return left, top, width, height
    return 0.0, 0.0, float(root.get("width", "").removesuffix("px")), float(root.get("height", "").removesuffix("px"))

# An empty svg of the given size
def _create_canvas(width, height):
    return ET.Element("{%s}svg" % SVG_NAMESPACE, {
        "viewBox": "0 0 %g %g" % (width, height),
        "width": "%g" % width,
        "height": "%g" % height})

# Width to allow for a caption of the given text height
def _get_caption_width(caption, size):
    return max(len(caption), 2) * size * CHARACTER_WIDTH

# Add a caption centered across the canvas with its baseline at the given height
def _add_caption(canvas, caption, size, center, baseline):
    text = ET.SubElement(canvas, "{%s}text" % SVG_NAMESPACE, {
        "x": "%g" % center,
        "y": "%g" % baseline,
        "fill": "#fff",
        "font-family": CAPTION_FONT,
        "font-weight": "bold",
        "font-size": "%g" % size,
        "text-anchor": "middle"})
    text.text = caption

# The svg as text, with its namespaces under the prefixes Qt expects
def _render(root):
    for prefix, namespace in SVG_PREFIXES.items():
        ET.register_namespace(prefix, namespace)
    return ET.tostring(root, encoding = "unicode") + "\n"

# An svg of a caption alone
def draw_caption(caption):
    width = _get_caption_width(caption, CAPTION_SIZE)
    canvas = _create_canvas(width, CAPTION_SIZE * 1.25)
    _add_caption(canvas, caption, CAPTION_SIZE, width / 2, CAPTION_SIZE)
    return _render(canvas)

# An svg of a logo, given as svg text, with a caption under it
def draw_captioned_logo(logo_svg, caption):
    logo = ET.fromstring(logo_svg)
    left, top, logo_width, logo_height = get_canvas(logo)
    scale = min(LOGO_BOX[0] / logo_width, LOGO_BOX[1] / logo_height)
    width = max(logo_width * scale, _get_caption_width(caption, SMALL_CAPTION_SIZE))
    baseline = logo_height * scale + CAPTION_GAP + SMALL_CAPTION_SIZE * 0.8
    canvas = _create_canvas(width, baseline + SMALL_CAPTION_SIZE * 0.25)

    # Scale the logo's contents into the middle
    attributes = {key: value for key, value in logo.attrib.items() if key not in CANVAS_ATTRIBUTES}
    attributes["transform"] = "translate(%g %g) scale(%g) translate(%g %g)" % (
        (width - logo_width * scale) / 2, 0, scale, -left, -top)
    group = ET.SubElement(canvas, "{%s}g" % SVG_NAMESPACE, attributes)
    group.extend(list(logo))
    _add_caption(canvas, caption, SMALL_CAPTION_SIZE, width / 2, baseline)
    return _render(canvas)

###########################################################
# Creating
###########################################################

# The svg text for a platform's card: the chosen theme logo, captioned when it has a caption, or
# text alone when none is chosen or the theme's cannot be used
def draw_platform_logo(logos_dir, game_platform, choice):
    caption = choice.get("caption")
    if "logo" not in choice:
        return draw_caption(caption or game_platform.val())
    logo_file = paths.join_paths(logos_dir, choice["logo"] + ".svg")
    logo_svg = serialization.read_text_file(logo_file) if paths.is_path_file(logo_file) else None
    if not logo_svg:
        return draw_caption(game_platform.val())
    if not caption:
        return logo_svg
    try:
        return draw_captioned_logo(logo_svg, caption)
    except (ET.ParseError, ValueError, ZeroDivisionError):
        logger.log_warning("Unable to add a caption to %s" % logo_file)
        return draw_caption(game_platform.val())

# Give every platform without a logo in the folder one, leaving the logos already there alone;
# False when any could not be made
def create_missing_logos(logos_dir, flags = runoptions.CallFlags()):
    choices = load_logo_choices()
    created = 0
    failed = 0
    for game_platform in config.Platform.members():
        platform_logo_file = get_platform_logo_file(logos_dir, game_platform)
        if paths.is_path_file(platform_logo_file):
            continue
        contents = draw_platform_logo(logos_dir, game_platform, choices.get(game_platform.val(), {}))
        if contents and serialization.write_text_file(platform_logo_file, contents, flags = flags):
            created += 1
            continue
        failed += 1
        logger.log_error("Unable to create the %s logo" % game_platform.val(), quit_program = flags.exit_on_failure)
    logger.log_info("Created %d platform logo(s) in %s" % (created, logos_dir))
    return failed == 0

# Create the missing logos of each Pegasus install that has the theme; False when any could not be made
def setup_logos(flags = runoptions.CallFlags()):
    all_created = True
    for program_platform in programs.get_tool_config()["Pegasus"]["themes_dir"]:
        logos_dir = get_logos_dir(program_platform)
        if paths.is_path_directory(logos_dir) and not create_missing_logos(logos_dir, flags = flags):
            all_created = False
    return all_created
