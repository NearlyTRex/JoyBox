# Imports
import sys
import types

# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from joybox import webrequests

real_requests = pytest.importorskip("requests")


class FakeResponse:

    def __init__(self, status_code = 200, payload = None, text = "", content = b""):
        self.status_code = status_code
        self.payload = payload
        self.text = text
        self.content = content

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


def only_call(state):
    assert len(state["calls"]) == 1, "expected one request, recorded %d" % len(state["calls"])
    return state["calls"][0]


###########################################################
# Requests
###########################################################

@pytest.fixture
def requests_module(monkeypatch):
    # A stand-in for requests, so the behaviour of each wrapper can be driven
    # without reaching the network.
    state = {"response": FakeResponse(), "error": None, "calls": []}

    def record(method):
        def run(url, headers = None, timeout = None, json = None, params = None, allow_redirects = True):
            state["calls"].append({
                "method": method,
                "url": url,
                "params": params,
                "headers": headers,
                "timeout": timeout,
                "json": json,
                "allow_redirects": allow_redirects,
            })
            error = state["error"]
            if error is not None:
                raise error
            return state["response"]
        return run

    module = types.ModuleType("requests")
    module.get = record("get")
    module.post = record("post")
    module.RequestException = real_requests.RequestException
    monkeypatch.setitem(sys.modules, "requests", module)
    return state


###########################################################
# Remote requests
#
# Every request goes out through requests, and every one of these returns
# nothing rather than raising when the far end misbehaves - callers treat a
# None as "not available" and carry on.
###########################################################

###########################################################
# Reachability
###########################################################

def test_a_serving_url_is_reachable(requests_module):
    assert webrequests.is_url_reachable("https://example.test") is True


@pytest.mark.parametrize("status_code", [301, 404, 500])
def test_a_url_that_does_not_answer_with_success_is_unreachable(requests_module, status_code):
    requests_module["response"] = FakeResponse(status_code = status_code)

    assert webrequests.is_url_reachable("https://example.test") is False


def test_a_refused_connection_is_unreachable(requests_module):
    requests_module["error"] = real_requests.ConnectionError("connection refused")

    assert webrequests.is_url_reachable("https://example.test") is False


def test_reachability_sends_its_query_parameters_apart_from_the_url(requests_module):
    webrequests.is_url_reachable("https://example.test", params = {"key": "k"})

    assert only_call(requests_module)["url"] == "https://example.test"
    assert only_call(requests_module)["params"] == {"key": "k"}


###########################################################
# JSON
###########################################################

def test_a_json_request_keeps_its_query_parameters_out_of_what_is_logged(requests_module, monkeypatch):
    # A key in the url would be printed by the verbose and failure messages.
    logged = []
    monkeypatch.setattr(webrequests.logger, "log_info", lambda message, *a, **k: logged.append(message))

    webrequests.get_remote_json("https://example.test/api", params = {"key": "api-key-value"}, flags = runoptions.CallFlags(verbose = True))

    assert only_call(requests_module)["params"] == {"key": "api-key-value"}
    assert logged and not any("api-key-value" in line for line in logged)


def test_json_is_returned_from_a_successful_response(requests_module):
    requests_module["response"] = FakeResponse(payload = {"models": []})

    assert webrequests.get_remote_json("https://example.test/api") == {"models": []}


def test_a_pretend_run_still_reads_json(requests_module):
    requests_module["response"] = FakeResponse(payload = {"models": []})

    assert webrequests.get_remote_json("https://example.test/api", flags = runoptions.CallFlags(pretend_run = True)) == {"models": []}


def test_a_json_request_asks_for_json(requests_module):
    webrequests.get_remote_json("https://example.test/api")

    assert only_call(requests_module)["headers"] == {"Accept": "application/json"}


def test_a_json_request_can_carry_its_own_headers(requests_module):
    webrequests.get_remote_json("https://example.test/api", headers = {"HX-Request": "true"})

    assert only_call(requests_module)["headers"] == {"HX-Request": "true"}


@pytest.mark.parametrize("status_code", [404, 500])
def test_an_unsuccessful_json_response_yields_nothing(requests_module, status_code):
    requests_module["response"] = FakeResponse(status_code = status_code, payload = {"error": "nope"})

    assert webrequests.get_remote_json("https://example.test/api") is None


def test_an_unreachable_json_endpoint_yields_nothing(requests_module):
    requests_module["error"] = real_requests.ConnectionError("no route to host")

    assert webrequests.get_remote_json("https://example.test/api") is None


def test_a_response_that_is_not_json_yields_nothing(requests_module):
    requests_module["response"] = FakeResponse(payload = real_requests.JSONDecodeError("not json", "", 0))

    assert webrequests.get_remote_json("https://example.test/api") is None


def test_a_failed_json_request_can_quit_the_program(requests_module):
    requests_module["error"] = real_requests.ConnectionError("no route to host")

    with pytest.raises(SystemExit):
        webrequests.get_remote_json("https://example.test/api", flags = runoptions.CallFlags(exit_on_failure = True))


def test_json_is_posted_as_the_request_body(requests_module):
    requests_module["response"] = FakeResponse(payload = {"ok": True})

    result = webrequests.post_remote_json("https://example.test/api", data = {"prompt": "hello"})

    assert result == {"ok": True}
    assert only_call(requests_module)["json"] == {"prompt": "hello"}


def test_a_post_waits_ten_seconds_unless_told_otherwise(requests_module):
    webrequests.post_remote_json("https://example.test/api", data = {})
    webrequests.post_remote_json("https://example.test/api", data = {}, timeout = 900)

    assert [call["timeout"] for call in requests_module["calls"]] == [10, 900]


def test_a_post_uses_the_post_method(requests_module):
    webrequests.post_remote_json("https://example.test/api", data = {})

    assert only_call(requests_module)["method"] == "post"


def test_an_unsuccessful_post_yields_nothing(requests_module):
    requests_module["response"] = FakeResponse(status_code = 401, payload = {"error": "denied"})

    assert webrequests.post_remote_json("https://example.test/api", data = {}) is None


def test_a_failed_post_can_quit_the_program(requests_module):
    requests_module["error"] = real_requests.ConnectionError("no route to host")

    with pytest.raises(SystemExit):
        webrequests.post_remote_json("https://example.test/api", flags = runoptions.CallFlags(exit_on_failure = True))


###########################################################
# HTML
###########################################################

def test_html_is_returned_as_text(requests_module):
    requests_module["response"] = FakeResponse(text = "<html></html>")

    assert webrequests.get_remote_html("https://example.test") == "<html></html>"


def test_a_json_request_does_not_wait_forever(requests_module):
    webrequests.get_remote_json("https://example.test/api")

    assert only_call(requests_module)["timeout"] == 10


@pytest.mark.parametrize("request_func", [
    webrequests.get_remote_json, webrequests.get_remote_html, webrequests.get_remote_xml, webrequests.post_remote_json, webrequests.is_url_reachable,
], ids = ["json", "html", "xml", "post", "reachable"])
def test_a_request_takes_its_own_timeout(requests_module, request_func):
    request_func("https://example.test", timeout = 45)

    assert only_call(requests_module)["timeout"] == 45


def test_an_html_request_does_not_wait_forever(requests_module):
    # A scrape that hangs holds up the whole run with no way to interrupt it.
    webrequests.get_remote_html("https://example.test")

    assert only_call(requests_module)["timeout"] == 10


def test_an_html_request_sends_no_headers_of_its_own(requests_module):
    webrequests.get_remote_html("https://example.test")

    assert only_call(requests_module)["headers"] == {}


def test_an_unsuccessful_html_response_yields_nothing(requests_module):
    requests_module["response"] = FakeResponse(status_code = 404, text = "not found")

    assert webrequests.get_remote_html("https://example.test") is None


def test_an_unreachable_page_yields_nothing(requests_module):
    requests_module["error"] = real_requests.ConnectionError("no route to host")

    assert webrequests.get_remote_html("https://example.test") is None


###########################################################
# XML
###########################################################

def test_xml_is_parsed_into_a_mapping(requests_module):
    requests_module["response"] = FakeResponse(text = "<root><name>value</name></root>")

    assert webrequests.get_remote_xml("https://example.test/feed") == {"root": {"name": "value"}}


def test_an_xml_request_asks_for_xml(requests_module):
    requests_module["response"] = FakeResponse(text = "<root/>")

    webrequests.get_remote_xml("https://example.test/feed")

    assert only_call(requests_module)["headers"] == {"Accept": "text/xml"}


def test_malformed_xml_yields_nothing(requests_module):
    requests_module["response"] = FakeResponse(text = "<root><unclosed>")

    assert webrequests.get_remote_xml("https://example.test/feed") is None


def test_an_unsuccessful_xml_response_yields_nothing(requests_module):
    requests_module["response"] = FakeResponse(status_code = 500, text = "<root/>")

    assert webrequests.get_remote_xml("https://example.test/feed") is None


def test_a_reachability_check_does_not_wait_forever(requests_module):
    webrequests.is_url_reachable("https://example.test")

    assert only_call(requests_module)["timeout"] == 10


def test_an_html_request_can_carry_its_own_headers(requests_module):
    webrequests.get_remote_html("https://example.test", headers = {"User-Agent": "JoyBox"})

    assert only_call(requests_module)["headers"] == {"User-Agent": "JoyBox"}


def test_a_failed_html_request_can_quit_the_program(requests_module):
    requests_module["error"] = real_requests.ConnectionError("no route to host")

    with pytest.raises(SystemExit):
        webrequests.get_remote_html("https://example.test", flags = runoptions.CallFlags(exit_on_failure = True))


def test_an_xml_request_can_carry_its_own_headers(requests_module):
    requests_module["response"] = FakeResponse(text = "<root/>")

    webrequests.get_remote_xml("https://example.test/feed", headers = {"Accept": "application/rss+xml"})

    assert only_call(requests_module)["headers"] == {"Accept": "application/rss+xml"}


def test_an_xml_request_does_not_wait_forever(requests_module):
    requests_module["response"] = FakeResponse(text = "<root/>")

    webrequests.get_remote_xml("https://example.test/feed")

    assert only_call(requests_module)["timeout"] == 10


def test_a_failed_xml_request_can_quit_the_program(requests_module):
    requests_module["error"] = real_requests.ConnectionError("no route to host")

    with pytest.raises(SystemExit):
        webrequests.get_remote_xml("https://example.test/feed", flags = runoptions.CallFlags(exit_on_failure = True))


###########################################################
# Posting
###########################################################

def test_a_post_asks_for_json_by_default(requests_module):
    webrequests.post_remote_json("https://example.test/api", data = {})

    assert only_call(requests_module)["headers"] == {"Accept": "application/json"}


def test_a_post_can_carry_its_own_headers(requests_module):
    webrequests.post_remote_json("https://example.test/api", headers = {"Authorization": "Bearer x"})

    assert only_call(requests_module)["headers"] == {"Authorization": "Bearer x"}


def test_a_post_does_not_wait_forever(requests_module):
    webrequests.post_remote_json("https://example.test/api", data = {})

    assert only_call(requests_module)["timeout"] == 10


def test_a_pretend_post_sends_nothing(requests_module):
    # A POST changes state at the far end, which a pretend run must not do.
    assert webrequests.post_remote_json("https://example.test/api", data = {}, flags = runoptions.CallFlags(pretend_run = True)) is None
    assert requests_module["calls"] == []


###########################################################
# Verbose logging
###########################################################

@pytest.mark.parametrize("call", [
    lambda: webrequests.get_remote_json("https://example.test/api", flags = runoptions.CallFlags(verbose = True)),
    lambda: webrequests.get_remote_html("https://example.test", flags = runoptions.CallFlags(verbose = True)),
    lambda: webrequests.post_remote_json("https://example.test/api", flags = runoptions.CallFlags(verbose = True)),
    lambda: webrequests.get_remote_xml("https://example.test/feed", flags = runoptions.CallFlags(verbose = True)),
])
def test_a_verbose_request_logs_the_url_and_status(requests_module, monkeypatch, call):
    logged = []
    monkeypatch.setattr(webrequests.logger, "log_info", logged.append)
    requests_module["response"] = FakeResponse(text = "<root/>", payload = {})

    call()

    assert any("example.test" in line for line in logged)
    assert any("200" in line for line in logged)


def test_an_unreachable_post_endpoint_yields_nothing(requests_module):
    requests_module["error"] = real_requests.ConnectionError("no route to host")

    assert webrequests.post_remote_json("https://example.test/api", data = {}) is None


###########################################################
# Cookies
###########################################################

def make_cookie(name, domain = ".example.test", expires = 1700000000):
    return types.SimpleNamespace(
        name = name, value = "v", domain = domain, path = "/", secure = True, expires = expires)


def test_response_cookies_are_written_as_a_cookie_file(requests_module):
    requests_module["response"].cookies = [make_cookie("one"), make_cookie("two", "example.test", None)]

    assert webrequests.get_response_cookies("https://example.test", headers = {"A": "b"}).splitlines() == [
        "# Netscape HTTP Cookie File",
        ".example.test\tTRUE\t/\tTRUE\t1700000000\tone\tv",
        "example.test\tFALSE\t/\tTRUE\t0\ttwo\tv"]
    assert only_call(requests_module)["headers"] == {"A": "b"}
    assert only_call(requests_module)["allow_redirects"] is False


def test_an_answer_without_usable_cookies_gives_none(requests_module):
    requests_module["response"].cookies = []
    assert webrequests.get_response_cookies("https://example.test") == ""

    requests_module["response"] = FakeResponse(status_code = 302)
    assert webrequests.get_response_cookies("https://example.test") == ""

    requests_module["error"] = real_requests.ConnectionError()
    assert webrequests.get_response_cookies("https://example.test") == ""


###########################################################
# Bytes
###########################################################

def test_remote_content_is_the_body_as_bytes(requests_module):
    requests_module["response"] = FakeResponse(content = b"raw")
    assert webrequests.get_remote_content("https://example.test") == b"raw"

    requests_module["response"] = FakeResponse(status_code = 404, content = b"raw")
    assert webrequests.get_remote_content("https://example.test") is None

    requests_module["error"] = real_requests.ConnectionError()
    assert webrequests.get_remote_content("https://example.test") is None
