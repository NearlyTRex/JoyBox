# Third-party imports
import pytest

# Local imports
from joybox.ollama import server
from joybox.ollama import catalog
from joybox.ollama import agents


###########################################################
# Coding preset
#
# The best coding model the server can hold, with an agent-sized context
# built in, proven to fit by loading it. The catalog, the server and the
# prompts are all faked.
###########################################################

def tag(family, size_tag, size_mb, context = "256K"):
    return {"tag": size_tag, "full_name": "%s:%s" % (family, size_tag),
        "size_str": "%dGB" % (size_mb // 1024), "size_mb": size_mb, "context": context}


MODELS = [
    {"name": "big:120b", "kv_kb_per_token": 72},
    {"name": "dense:24b", "kv_kb_per_token": 160},
    {"name": "moe:30b", "kv_kb_per_token": 96},
    {"name": "short:32b", "kv_kb_per_token": 64},
    {"name": "missing:7b", "kv_kb_per_token": 64},
]

TAGS = {
    "big": [tag("big", "20b", 14336), tag("big", "120b", 66560, "128K")],
    "dense": [tag("dense", "latest", 15360, "384K"), tag("dense", "24b", 15360, "384K")],
    "moe": [tag("moe", "30b", 19456), tag("moe", "30b-q8_0", 32768)],
    "short": [tag("short", "32b", 20480, "32K")],
}


@pytest.fixture
def library(monkeypatch):
    state = {"families": []}
    monkeypatch.setattr(agents, "CODING_MODELS", MODELS)

    def get_model_tags(family):
        state["families"].append(family)
        return TAGS.get(family, [])
    monkeypatch.setattr(catalog, "get_model_tags", get_model_tags)
    return state


###########################################################
# Candidates
###########################################################

def test_the_variant_name_carries_the_context():
    assert agents.get_context_variant_name("qwen3-coder:30b", 65536) == "qwen3-coder:30b-ctx64k"


@pytest.mark.parametrize("name, tokens", [
    ("qwen3-coder:30b-ctx64k", 65536),
    ("devstral:24b-ctx128k", 131072),
    ("qwen3-coder:30b", None),
    ("model:ctx64k-q4", None),
])
def test_the_window_is_read_back_from_a_variant_name(name, tokens):
    assert agents.get_variant_context_tokens(name) == tokens


# Loaded sizes measured on the server: listed download, window, cards, MB taken
MEASURED_LOADS = [
    ("qwen3-coder:30b", "19GB", 65536, 1, 30108),
    ("qwen3-coder:30b", "19GB", 32768, 2, 25460),
    ("qwen3-coder:30b", "19GB", 65536, 2, 31220),
    ("devstral-small-2:24b", "15GB", 32768, 2, 25156),
    ("devstral-small-2:24b", "15GB", 65536, 2, 34876),
    ("qwen3-coder-next:latest", "52GB", 32768, 2, 50552),
    ("qwen3-coder-next:latest", "52GB", 65536, 2, 51576),
]


@pytest.mark.parametrize("name, size_str, context_tokens, gpu_count, measured_mb", MEASURED_LOADS)
def test_the_estimate_covers_what_the_server_measured(name, size_str, context_tokens, gpu_count, measured_mb):
    kv_kb_per_token = next(m["kv_kb_per_token"] for m in agents.CODING_MODELS if m["name"] == name)

    estimate = agents.estimate_loaded_mb(
        catalog.parse_size_to_mb(size_str), kv_kb_per_token, context_tokens, gpu_count)

    # Never under, so a model judged to fit does; never far over, so one that fits is not passed by
    assert measured_mb <= estimate <= measured_mb + 2560


def test_each_card_adds_its_own_overhead():
    assert agents.estimate_loaded_mb(15360, 160, 65536, gpu_count = 2) - \
        agents.estimate_loaded_mb(15360, 160, 65536) == agents.LOAD_OVERHEAD_MB


def test_one_card_gets_the_most_capable_models_that_fit(library):
    names = [c["full_name"] for c in agents.get_coding_candidates(32768)]

    assert names == ["dense:24b", "moe:30b"]


def test_more_cards_put_a_larger_model_first(library):
    names = [c["full_name"] for c in agents.get_coding_candidates(3 * 32768)]

    assert names == ["big:120b", "dense:24b", "moe:30b"]


def test_splitting_over_cards_can_leave_a_model_out(library):
    # Both take 26624 MB on one card, but not with a second card's overhead
    assert [c["full_name"] for c in agents.get_coding_candidates(27136)] == ["dense:24b", "moe:30b"]
    assert [c["full_name"] for c in agents.get_coding_candidates(27136, gpu_count = 2)] == []


def test_the_context_decides_whether_a_model_fits(library):
    # 15 GB of weights fits 20 GB, but not once 64K of context is added
    assert [c["full_name"] for c in agents.get_coding_candidates(20480)] == []
    assert [c["full_name"] for c in agents.get_coding_candidates(20480, context_tokens = 16384)] == \
        ["dense:24b"]


def test_a_smaller_window_admits_shorter_contexts(library):
    names = [c["full_name"] for c in agents.get_coding_candidates(32768, context_tokens = 32768)]

    assert names == ["dense:24b", "moe:30b", "short:32b"]


def test_a_candidate_carries_its_estimate(library):
    candidate = agents.get_coding_candidates(32768)[0]

    assert candidate["loaded_mb"] == agents.estimate_loaded_mb(15360, 160, 65536)
    assert candidate["rank"] == 1


def test_each_family_page_is_read_once(library, monkeypatch):
    monkeypatch.setattr(agents, "CODING_MODELS", MODELS + [{"name": "big:20b", "kv_kb_per_token": 48}])

    agents.get_coding_candidates(32768)

    assert sorted(library["families"]) == ["big", "dense", "missing", "moe", "short"]


def test_nothing_fits_a_small_card(library):
    assert agents.get_coding_candidates(4096) == []


@pytest.mark.parametrize("entry", agents.CODING_MODELS, ids = lambda entry: entry["name"])
def test_the_shipped_list_names_full_tags(entry):
    assert ":" in entry["name"]
    assert entry["kv_kb_per_token"] > 0


###########################################################
# Server requests
###########################################################

@pytest.fixture
def api(monkeypatch):
    state = {"posts": [], "replies": {}, "ps": {"models": []}}
    monkeypatch.setattr(server, "get_api_base", lambda: "http://box:11434")

    def post_remote_json(url, data = None, timeout = 10):
        state["posts"].append((url, data, timeout))
        return state["replies"].get(url.rsplit("/", 1)[-1])

    monkeypatch.setattr(server.webrequests, "post_remote_json", post_remote_json)
    monkeypatch.setattr(server.webrequests, "get_remote_json", lambda url: state["ps"])
    return state


def test_a_variant_is_created_with_the_context_built_in(api):
    api["replies"]["create"] = {"status": "success"}

    assert agents.create_context_variant("qwen3-coder:30b", 65536) == "qwen3-coder:30b-ctx64k"
    url, data, timeout = api["posts"][-1]
    assert url == "http://box:11434/api/create"
    assert timeout == 120
    assert data == {"model": "qwen3-coder:30b-ctx64k", "from": "qwen3-coder:30b",
        "parameters": {"num_ctx": 65536}, "stream": False}


def shown(architecture, context_length):
    return {"model_info": {"general.architecture": architecture,
        "%s.context_length" % architecture: context_length,
        "%s.rope.scaling.original_context_length" % architecture: 8192}}


def test_a_window_past_what_the_model_was_trained_for_is_refused(api):
    # Ollama would cap it silently while still reporting the larger window.
    api["replies"]["show"] = shown("qwen3", 40960)
    api["replies"]["create"] = {"status": "success"}

    assert agents.create_context_variant("hermes-4:14b", 65536) is None
    assert [url for url, _, _ in api["posts"]] == ["http://box:11434/api/show"]


def test_a_window_within_the_trained_one_is_built(api):
    api["replies"]["show"] = shown("qwen3moe", 262144)
    api["replies"]["create"] = {"status": "success"}

    assert agents.create_context_variant("qwen3-coder:30b", 65536) == "qwen3-coder:30b-ctx64k"


def test_an_unknown_trained_window_does_not_block_the_variant(api):
    api["replies"]["show"] = {"model_info": {}}
    api["replies"]["create"] = {"status": "success"}

    assert agents.create_context_variant("qwen3-coder:30b", 65536) == "qwen3-coder:30b-ctx64k"


@pytest.mark.parametrize("reply", [None, {"status": "failed"}])
def test_a_variant_that_is_not_created_is_none(api, reply):
    api["replies"]["create"] = reply

    assert agents.create_context_variant("qwen3-coder:30b", 65536) is None


def loaded(name, size, size_vram):
    return {"models": [{"name": name, "model": name, "size": size, "size_vram": size_vram}]}


def test_a_model_wholly_in_vram_is_on_the_gpu(api):
    api["replies"]["generate"] = {"done": True}
    api["ps"] = loaded("m:ctx64k", 100, 100)

    assert agents.is_loaded_on_gpu("m:ctx64k") is True
    url, data, timeout = api["posts"][0]
    assert url == "http://box:11434/api/generate"
    assert data["model"] == "m:ctx64k" and data["prompt"] == ""
    assert timeout >= 600


def test_how_long_it_stays_loaded_is_left_to_the_server(api):
    # A keep_alive sent here would override the server's own setting
    api["replies"]["generate"] = {"done": True}

    agents.is_loaded_on_gpu("m:ctx64k")

    assert "keep_alive" not in api["posts"][0][1]


@pytest.mark.parametrize("ps", [
    loaded("m:ctx64k", 100, 80),
    loaded("other", 100, 100),
    loaded("m:ctx64k", 0, 0),
    {},
])
def test_a_model_partly_in_ram_or_missing_is_not(api, ps):
    api["replies"]["generate"] = {"done": True}
    api["ps"] = ps

    assert agents.is_loaded_on_gpu("m:ctx64k") is False


def test_a_model_that_does_not_load_is_not_on_the_gpu(api):
    assert agents.is_loaded_on_gpu("m:ctx64k") is False


###########################################################
# Preparing a model
###########################################################

@pytest.fixture
def prep(monkeypatch):
    state = {"installed": [], "pulled": [], "created": [], "loaded": [], "fits": set(),
        "answers": [], "asked": []}
    monkeypatch.setattr(server, "list_installed_models",
        lambda: [{"name": name} for name in state["installed"]])
    monkeypatch.setattr(server, "pull_model",
        lambda name: state["pulled"].append(name) or state["installed"].append(name) or True)

    def create_context_variant(name, context_tokens):
        variant = agents.get_context_variant_name(name, context_tokens)
        state["created"].append(variant)
        state["installed"].append(variant)
        return variant
    monkeypatch.setattr(agents, "create_context_variant", create_context_variant)
    monkeypatch.setattr(agents, "is_loaded_on_gpu",
        lambda name: state["loaded"].append(name) or name in state["fits"])

    def prompt_for_confirmation(message, default_yes = False):
        state["asked"].append(message)
        return state["answers"].pop(0) if state["answers"] else default_yes
    monkeypatch.setattr(agents.prompts, "prompt_for_confirmation", prompt_for_confirmation)
    return state


def test_a_new_model_is_pulled_given_its_context_and_checked(prep):
    prep["fits"] = {"m:30b-ctx64k"}

    assert agents.prepare_coding_variant("m:30b", 65536) == "m:30b-ctx64k"
    assert prep["pulled"] == ["m:30b"]
    assert prep["created"] == ["m:30b-ctx64k"]
    assert prep["loaded"] == ["m:30b-ctx64k"]


def test_a_prepared_model_is_only_checked(prep):
    prep["installed"] = ["m:30b", "m:30b-ctx64k"]
    prep["fits"] = {"m:30b-ctx64k"}

    assert agents.prepare_coding_variant("m:30b", 65536) == "m:30b-ctx64k"
    assert prep["pulled"] == [] and prep["created"] == []
    assert prep["asked"] == []


def test_an_installed_model_only_needs_its_context(prep):
    prep["installed"] = ["m:30b"]
    prep["fits"] = {"m:30b-ctx64k"}

    assert agents.prepare_coding_variant("m:30b", 65536) == "m:30b-ctx64k"
    assert prep["pulled"] == []
    assert prep["created"] == ["m:30b-ctx64k"]


def test_declining_the_pull_prepares_nothing(prep):
    prep["answers"] = [False]

    assert agents.prepare_coding_variant("m:30b", 65536) is None
    assert prep["pulled"] == []


def test_a_model_that_spills_out_of_vram_is_not_used(prep):
    assert agents.prepare_coding_variant("m:30b", 65536) is None
    assert prep["loaded"] == ["m:30b-ctx64k"]


def test_a_failed_pull_prepares_nothing(prep, monkeypatch):
    monkeypatch.setattr(server, "pull_model", lambda name: False)

    assert agents.prepare_coding_variant("m:30b", 65536) is None
    assert prep["created"] == []


def test_a_failed_create_prepares_nothing(prep, monkeypatch):
    monkeypatch.setattr(agents, "create_context_variant", lambda name, context_tokens: None)

    assert agents.prepare_coding_variant("m:30b", 65536) is None
    assert prep["loaded"] == []


###########################################################
# Choosing the model
###########################################################

@pytest.fixture
def picker(prep, library, monkeypatch):
    monkeypatch.setattr(server, "ensure_running", lambda: True)
    monkeypatch.setattr(server, "get_server_hardware", lambda: {"gpu_vram_total_mb": 32768, "gpu_count": 1})
    return prep


def test_the_best_candidate_that_fits_is_prepared(picker):
    picker["fits"] = {"dense:24b-ctx64k"}

    assert agents.prepare_coding_model(ask = False) == "dense:24b-ctx64k"
    assert picker["pulled"] == ["dense:24b"]


def test_the_next_candidate_is_tried_when_one_does_not_fit(picker):
    picker["fits"] = {"moe:30b-ctx64k"}

    assert agents.prepare_coding_model(ask = False) == "moe:30b-ctx64k"
    assert picker["loaded"] == ["dense:24b-ctx64k", "moe:30b-ctx64k"]


def test_a_better_candidate_is_offered_before_a_prepared_one(picker):
    # More VRAM moves the pick up the list rather than staying on what is there
    picker["installed"] = ["moe:30b", "moe:30b-ctx64k"]
    picker["fits"] = {"moe:30b-ctx64k", "dense:24b-ctx64k"}

    assert agents.prepare_coding_model() == "dense:24b-ctx64k"
    assert picker["asked"] == ["Pull dense:24b now?"]


def test_declining_the_better_one_falls_back_to_the_prepared_one(picker):
    picker["installed"] = ["moe:30b", "moe:30b-ctx64k"]
    picker["fits"] = {"moe:30b-ctx64k", "dense:24b-ctx64k"}
    picker["answers"] = [False]

    assert agents.prepare_coding_model() == "moe:30b-ctx64k"
    assert picker["pulled"] == []


def test_the_server_card_count_reaches_the_estimate(picker, monkeypatch):
    monkeypatch.setattr(server, "get_server_hardware", lambda: {"gpu_vram_total_mb": 27136, "gpu_count": 2})
    picker["fits"] = {"dense:24b-ctx64k"}

    assert agents.prepare_coding_model(ask = False) is None
    assert picker["loaded"] == []


def test_nothing_is_prepared_when_no_candidate_fits(picker, monkeypatch):
    monkeypatch.setattr(server, "get_server_hardware", lambda: {"gpu_vram_total_mb": 4096, "gpu_count": 1})

    assert agents.prepare_coding_model(ask = False) is None
    assert picker["loaded"] == []


def test_nothing_is_prepared_when_every_candidate_fails(picker):
    assert agents.prepare_coding_model(ask = False) is None
    assert len(picker["loaded"]) == 2


def test_nothing_is_prepared_without_a_server(picker, monkeypatch):
    monkeypatch.setattr(server, "ensure_running", lambda: False)

    assert agents.prepare_coding_model(ask = False) is None
