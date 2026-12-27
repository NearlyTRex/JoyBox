# Ollama's model catalog: the models ollama.com offers, their quantizations, and
# which of them suit the server's hardware.

# Imports
import re

# Local imports
from joybox import logger
from joybox import webrequests
from joybox.ollama import server

###########################################################
# Model catalog
###########################################################

# Purpose categories (aligned with Ollama's capabilities)
PURPOSE_CHAT = "chat"
PURPOSE_TOOLS = "tools"
PURPOSE_REASONING = "reasoning"
PURPOSE_VISION = "vision"
PURPOSE_EMBEDDING = "embedding"
PURPOSE_CLOUD = "cloud"
ALL_PURPOSES = [
    PURPOSE_CHAT,
    PURPOSE_TOOLS,
    PURPOSE_REASONING,
    PURPOSE_VISION,
    PURPOSE_EMBEDDING,
    PURPOSE_CLOUD,
]
PURPOSE_DESCRIPTIONS = {
    PURPOSE_CHAT: "General chat and conversation",
    PURPOSE_TOOLS: "Tool use, coding, and agentic tasks",
    PURPOSE_REASONING: "Complex reasoning and analysis",
    PURPOSE_VISION: "Image understanding and description",
    PURPOSE_EMBEDDING: "Text embeddings for search/RAG",
    PURPOSE_CLOUD: "Cloud-hosted models",
}

# Map Ollama capabilities to our purpose categories
CAPABILITY_TO_PURPOSE = {
    "tools": PURPOSE_TOOLS,
    "thinking": PURPOSE_REASONING,
    "vision": PURPOSE_VISION,
    "embedding": PURPOSE_EMBEDDING,
    "cloud": PURPOSE_CLOUD,
}

# Ollama search categories to query for each purpose
PURPOSE_TO_SEARCH = {
    PURPOSE_CHAT: "",
    PURPOSE_TOOLS: "tools",
    PURPOSE_REASONING: "thinking",
    PURPOSE_VISION: "vision",
    PURPOSE_EMBEDDING: "embedding",
    PURPOSE_CLOUD: "cloud",
}

# Approximate VRAM (MB) per billion parameters at Q4_K_M quantization
VRAM_MB_PER_BILLION_PARAMS = 620

# Estimate VRAM requirement from parameter size string (e.g. "7b", "0.5b", "120b")
def estimate_vram_mb(param_str):
    param_str = param_str.lower().strip()
    match = re.match(r'^([\d.]+)([bm]?)$', param_str)
    if not match:
        return 0
    value = float(match.group(1))
    unit = match.group(2)
    if unit == "m" or (unit == "" and value > 500):
        return int(value / 1000 * VRAM_MB_PER_BILLION_PARAMS)
    return int(value * VRAM_MB_PER_BILLION_PARAMS)

# Parse a compact parameter-count string (e.g. "14B", "400M") into billions,
# for ranking models by size. Returns 0.0 if unparseable (e.g. "?").
def parse_param_count(param_str):
    match = re.match(r'^([\d.]+)([bm]?)$', str(param_str).lower().strip())
    if not match:
        return 0.0
    value = float(match.group(1))
    if match.group(2) == "m":
        return value / 1000
    return value

# Parse a context-window string (e.g. "128K", "8192") into a token count
def parse_context_tokens(context_str):
    match = re.match(r'^([\d.]+)([km]?)$', str(context_str).lower().strip())
    if not match:
        return 0
    value = float(match.group(1))
    unit = match.group(2)
    if unit == "k":
        return int(value * 1024)
    if unit == "m":
        return int(value * 1024 * 1024)
    return int(value)

# Purpose the first recognised capability tag implies; chat when none is recognised
def get_capability_purpose(caps):
    for cap in caps:
        cap = cap.strip().lower()
        if cap in CAPABILITY_TO_PURPOSE:
            return CAPABILITY_TO_PURPOSE[cap]
    return PURPOSE_CHAT

# Catalog entries for a searched model, one per size variant, or one cloud-only entry when it has none
def build_search_model_entries(base_name, sizes, purpose, description, pulls):
    if not sizes:
        # No downloadable size variants = cloud-only model. Flag it so the fit
        # logic renders it as cloud instead of "too large for hardware".
        return [{
            "name": base_name,
            "display": base_name,
            "purpose": purpose,
            "params": "?",
            "vram_mb": 0,
            "cloud_only": True,
            "description": description,
            "pulls": pulls,
        }]
    models = []
    for size in sizes:
        size = size.strip().lower()
        vram = estimate_vram_mb(size)
        models.append({
            "name": "%s:%s" % (base_name, size),
            "display": "%s %s" % (base_name, size.upper()),
            "purpose": purpose,
            "params": size.upper(),
            "vram_mb": vram,
            "description": description,
            "pulls": pulls,
        })
    return models

# Parse model entries from Ollama search HTML, each given filter_purpose when the
# search was filtered by it, since filters like "cloud" are not capability tags,
# and otherwise the purpose its capability tags imply
def parse_search_html(html, filter_purpose = None):
    models = []
    blocks = re.split(r'<a href="/library/', html)
    for block in blocks[1:]:
        name_match = re.search(r'^([^"]+)', block)
        if not name_match:
            continue
        base_name = name_match.group(1)
        desc_match = re.search(r'<p class="max-w-lg[^>]*>(.*?)</p>', block, re.DOTALL)
        description = desc_match.group(1).strip() if desc_match else ""

        # Decode HTML entities
        description = description.replace("&#39;", "'").replace("&amp;", "&").replace("&quot;", '"')
        caps = re.findall(r'x-test-capability[^>]*>([^<]+)</span>', block)
        sizes = re.findall(r'x-test-size[^>]*>([^<]+)</span>', block)
        pulls_match = re.search(r'x-test-pull-count[^>]*>([^<]+)</span>', block)
        pulls = pulls_match.group(1).strip() if pulls_match else ""

        # Determine purpose: honor a server-side ?c= filter, else infer from caps
        purpose = filter_purpose or get_capability_purpose(caps)

        # Create an entry for each available size
        models += build_search_model_entries(base_name, sizes, purpose, description, pulls)
    return models

# Fetch models from Ollama search for a given purpose
def fetch_remote_models(purpose = None):
    search_cat = PURPOSE_TO_SEARCH.get(purpose, "") if purpose else ""
    url = "https://ollama.com/search"
    if search_cat:
        url += "?c=%s" % search_cat
    html = webrequests.get_remote_html(url, headers = {"HX-Request": "true"})
    if html:
        return parse_search_html(html, filter_purpose = purpose if search_cat else None)
    return []

# Cache for remote catalog
remote_catalog_cache = {}

# Get model catalog - fetches from ollama.com, falls back to hardcoded
def get_model_catalog(purpose = None):
    cache_key = purpose or "__all__"
    if cache_key in remote_catalog_cache:
        return remote_catalog_cache[cache_key]

    # Try remote first
    models = fetch_remote_models(purpose)
    if models:
        remote_catalog_cache[cache_key] = models
        return models

    # Fall back to hardcoded
    logger.log_warning("Could not fetch models from ollama.com, using built-in catalog")
    if purpose:
        return [m for m in FALLBACK_CATALOG if m["purpose"] == purpose]
    return FALLBACK_CATALOG

# Fallback hardcoded catalog (used when ollama.com is unreachable)
FALLBACK_CATALOG = [
    {"name": "llama3.1:8b",        "display": "Llama 3.1 8B",             "purpose": PURPOSE_CHAT,      "params": "8B",   "vram_mb": 5000,  "description": "Meta's versatile general-purpose model"},
    {"name": "gemma3:12b",         "display": "Gemma 3 12B",              "purpose": PURPOSE_CHAT,      "params": "12B",  "vram_mb": 8000,  "description": "Google's mid-size model"},
    {"name": "qwen3:8b",           "display": "Qwen 3 8B",                "purpose": PURPOSE_CHAT,      "params": "8B",   "vram_mb": 5000,  "description": "Alibaba's versatile model"},
    {"name": "qwen2.5-coder:7b",   "display": "Qwen 2.5 Coder 7B",       "purpose": PURPOSE_TOOLS,    "params": "7B",   "vram_mb": 4500,  "description": "Strong code generation and completion"},
    {"name": "qwen2.5-coder:14b",  "display": "Qwen 2.5 Coder 14B",      "purpose": PURPOSE_TOOLS,    "params": "14B",  "vram_mb": 9000,  "description": "Larger coding model with better reasoning"},
    {"name": "qwen2.5-coder:32b",  "display": "Qwen 2.5 Coder 32B",      "purpose": PURPOSE_TOOLS,    "params": "32B",  "vram_mb": 20000, "description": "Top-tier open coding model"},
    {"name": "deepseek-r1:14b",    "display": "DeepSeek R1 14B",          "purpose": PURPOSE_REASONING, "params": "14B",  "vram_mb": 9000,  "description": "Strong reasoning at mid-size"},
    {"name": "deepseek-r1:32b",    "display": "DeepSeek R1 32B",          "purpose": PURPOSE_REASONING, "params": "32B",  "vram_mb": 20000, "description": "Excellent reasoning, needs beefy GPU"},
    {"name": "llava:7b",           "display": "LLaVA 7B",                 "purpose": PURPOSE_VISION,    "params": "7B",   "vram_mb": 5000,  "description": "Image understanding and Q&A"},
    {"name": "nomic-embed-text",   "display": "Nomic Embed Text",         "purpose": PURPOSE_EMBEDDING, "params": "137M", "vram_mb": 300,   "description": "Fast text embeddings for search/RAG"},
]

###########################################################
# Model tags / quantization
###########################################################

# Bytes in each unit of a size string; ollama.com prints decimal units
SIZE_UNIT_BYTES = {"KB": 10 ** 3, "MB": 10 ** 6, "GB": 10 ** 9, "TB": 10 ** 12}

# Parse size string like "5.2GB", "890MB" to MB, the binary megabytes
# nvidia-smi reports VRAM in
def parse_size_to_mb(size_str):
    size_str = size_str.strip().upper()
    match = re.match(r'^([\d.]+)\s*(GB|MB|KB|TB)$', size_str)
    if not match:
        return 0
    return max(1, int(float(match.group(1)) * SIZE_UNIT_BYTES[match.group(2)] / (1024 * 1024)))

# Fetch available tags (quantizations) for a model
def get_model_tags(base_name):

    # Strip any existing tag to get the model family name
    model_family = base_name.split(":")[0]
    url = "https://ollama.com/library/%s/tags" % model_family
    html = webrequests.get_remote_html(url, headers = {"HX-Request": "true"})
    if not html:
        return []

    # Parse tag entries: tag name, size, context window
    pattern = r'href="/library/%s:([^"]+)"[^>]*class="md:hidden.*?(\d+(?:\.\d+)?(?:GB|MB|KB|TB))\s*.*?(\d+K?) context window' % re.escape(model_family)
    matches = re.findall(pattern, html, re.DOTALL)
    tags = []
    seen = set()
    for tag, size_str, context in matches:
        if tag in seen:
            continue
        seen.add(tag)
        size_mb = parse_size_to_mb(size_str)
        tags.append({
            "tag": tag,
            "full_name": "%s:%s" % (model_family, tag),
            "size_str": size_str,
            "size_mb": size_mb,
            "context": context,
        })
    return tags

# Get tags filtered to a specific parameter size (e.g. "8b")
def get_quantization_options(base_name):

    # Extract the size part (e.g. "8b" from "qwen3:8b")
    parts = base_name.split(":")
    if len(parts) < 2:
        return []
    size_tag = parts[1].lower()
    all_tags = get_model_tags(base_name)

    # Filter to tags that start with the size (e.g. "8b", "8b-q4_K_M", "8b-q8_0", "8b-fp16")
    options = []
    for tag in all_tags:
        tag_name = tag["tag"].lower()
        if tag_name == size_tag or tag_name.startswith(size_tag + "-"):

            # Determine quantization label
            if "-" in tag["tag"]:
                quant = tag["tag"].split("-", 1)[1]
            else:
                quant = "default"
            tag["quantization"] = quant
            options.append(tag)
    return options

# Format quantization option for display
def format_quantization_display(option, vram_mb = 0, ram_mb = 0):
    size_mb = option["size_mb"]
    if vram_mb > 0 and size_mb <= vram_mb:
        prefix = "+"
    elif ram_mb > 0 and size_mb <= ram_mb:
        prefix = "~"
    else:
        prefix = "-"
    return "[%s] %s (%s, %s context)" % (
        prefix,
        option["full_name"],
        option["size_str"],
        option["context"]
    )

###########################################################
# Recommendation logic
###########################################################

# Fit categories
FIT_GPU = "gpu"           # Fits entirely in VRAM
FIT_OFFLOAD = "offload"   # Exceeds VRAM but fits in system RAM (CPU offload)
FIT_NONE = "none"         # Exceeds both VRAM and RAM
FIT_CLOUD = "cloud"       # Cloud-hosted (no local download; hardware fit N/A)

# Display/sort order (best fit first)
FIT_ORDER = [FIT_GPU, FIT_OFFLOAD, FIT_CLOUD, FIT_NONE]

# Fit category of a catalog model for the given VRAM and RAM in MB
def classify_model_fit(model, vram_mb, ram_mb):
    if model.get("cloud_only"):
        return FIT_CLOUD
    if model["vram_mb"] <= 0:
        return FIT_NONE
    if vram_mb > 0 and model["vram_mb"] <= vram_mb:
        return FIT_GPU
    if ram_mb > 0 and model["vram_mb"] <= ram_mb:
        return FIT_OFFLOAD
    return FIT_NONE

# The VRAM and RAM in MB, each asked of the server when it is not given
def _resolve_memory_sizes(vram_mb, ram_mb):
    if vram_mb is not None and ram_mb is not None:
        return vram_mb, ram_mb
    hw = server.get_server_hardware()
    return (
        hw["gpu_vram_total_mb"] if vram_mb is None else vram_mb,
        hw["system_ram_mb"] if ram_mb is None else ram_mb)

# Get models classified by how they fit the VRAM and RAM, leaving out FIT_NONE and
# FIT_CLOUD ones unless include_unfit or include_cloud, which PURPOSE_CLOUD implies
def get_recommended_models(purpose = None, vram_mb = None, ram_mb = None, include_unfit = False, include_cloud = False):
    if purpose == PURPOSE_CLOUD:
        include_cloud = True
    vram_mb, ram_mb = _resolve_memory_sizes(vram_mb, ram_mb)
    catalog = get_model_catalog(purpose)
    models = []
    for model in catalog:
        if purpose and model["purpose"] != purpose:
            continue
        model_entry = model.copy()
        model_entry["fit"] = classify_model_fit(model, vram_mb, ram_mb)
        model_entry["fits_vram"] = model_entry["fit"] == FIT_GPU
        if not include_unfit and model_entry["fit"] == FIT_NONE:
            continue
        if not include_cloud and model_entry["fit"] == FIT_CLOUD:
            continue
        models.append(model_entry)
    fit_rank = {fit: i for i, fit in enumerate(FIT_ORDER)}
    models.sort(key = lambda m: fit_rank.get(m["fit"], len(FIT_ORDER)))
    return models

# Auto-pick the best locally-runnable model for a purpose: highest fit tier
# (GPU before offload), then largest parameter count within that tier. Returns
# None if nothing fits the available hardware (caller can then widen the search).
def get_best_model(purpose = PURPOSE_TOOLS, vram_mb = None, ram_mb = None):
    local = get_recommended_models(purpose = purpose, vram_mb = vram_mb, ram_mb = ram_mb)
    if not local:
        return None
    for fit_tier in (FIT_GPU, FIT_OFFLOAD):
        tier = [m for m in local if m["fit"] == fit_tier]
        if tier:
            return max(tier, key = lambda m: parse_param_count(m["params"]))
    return None

# Format model for display in selection list
def format_model_display(model):
    fit_marker = "+" if model.get("fits_vram", True) else "-"
    vram_gb = model["vram_mb"] / 1024
    return "[%s] %s (%s, ~%.1f GB VRAM) - %s" % (
        fit_marker,
        model["display"],
        model["params"],
        vram_gb,
        model["description"]
    )

# One-line label with name, size in GB, parameter size and quantization
def format_installed_model_display(model):
    return "%s (%.1f GB, %s %s)" % (
        model["name"],
        model["size_gb"],
        model["parameter_size"],
        model["quantization"]
    )
