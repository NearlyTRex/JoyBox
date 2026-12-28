# Imports
import importlib
from xml.parsers.expat import ExpatError

# Local imports
from joybox import logger
from joybox import runoptions

# Get requests, imported on first use
def _get_requests():
    return importlib.import_module("requests")

# Get xmltodict, imported on first use
def _get_xmltodict():
    return importlib.import_module("xmltodict")

# Seconds a plain HTTP request may take before it is abandoned
REQUEST_TIMEOUT_SECONDS = 10

###########################################################
# Plain web requests
###########################################################

# Check if url is reachable
# Query parameters go in params rather than the url, so a key among them never
# reaches a log line that names the url
def is_url_reachable(url, params = None, timeout = REQUEST_TIMEOUT_SECONDS):
    requests = _get_requests()
    try:
        get = requests.get(url, params=params, timeout=timeout)
        return get.status_code == 200
    except requests.RequestException:
        return False

# GET a URL and decode its JSON body; None on any non-200 answer or request error
def get_remote_json(
    url,
    headers = None,
    params = None,
    timeout = REQUEST_TIMEOUT_SECONDS,
    flags = runoptions.CallFlags()):
    requests = _get_requests()
    try:
        if flags.verbose:
            logger.log_info("Processing GET request to '%s'" % url)
        if not headers:
            headers = {"Accept": "application/json"}
        get = requests.get(url, headers=headers, params=params, timeout=timeout)
        if flags.verbose:
            logger.log_info("Got response: %s" % str(get.status_code))
        if get.status_code == 200:
            return get.json()
        return None
    except requests.RequestException as e:
        if flags.exit_on_failure:
            logger.log_error("Unable to process GET request to '%s'" % url)
            logger.log_error(e, quit_program = True)
        return None

# GET a URL and return its body text; None on any non-200 answer or request error
def get_remote_html(
    url,
    headers = None,
    timeout = REQUEST_TIMEOUT_SECONDS,
    flags = runoptions.CallFlags()):
    requests = _get_requests()
    try:
        if flags.verbose:
            logger.log_info("Processing GET request to '%s'" % url)
        if not headers:
            headers = {}
        get = requests.get(url, headers=headers, timeout=timeout)
        if flags.verbose:
            logger.log_info("Got response: %s" % str(get.status_code))
        if get.status_code == 200:
            return get.text
        return None
    except requests.RequestException as e:
        if flags.exit_on_failure:
            logger.log_error("Unable to process GET request to '%s'" % url)
            logger.log_error(e, quit_program = True)
        return None

# GET a URL and return its body as bytes; None on any non-200 answer or request error
def get_remote_content(url, timeout = REQUEST_TIMEOUT_SECONDS):
    requests = _get_requests()
    try:
        response = requests.get(url, timeout=timeout)
    except requests.RequestException:
        return None
    return response.content if response.status_code == 200 else None

# Cookies a GET is answered with, without following redirects, as the text of a Netscape cookie
# file; empty on any non-200 answer or request error
def get_response_cookies(
    url,
    headers = None,
    timeout = REQUEST_TIMEOUT_SECONDS):
    requests = _get_requests()
    try:
        response = requests.get(url, headers=headers, timeout=timeout, allow_redirects=False)
    except requests.RequestException:
        return ""
    if response.status_code != 200:
        return ""
    lines = [
        "\t".join((
            cookie.domain, "TRUE" if cookie.domain.startswith(".") else "FALSE", cookie.path,
            "TRUE" if cookie.secure else "FALSE", str(cookie.expires or 0), cookie.name, cookie.value or ""))
        for cookie in response.cookies]
    return "".join(line + "\n" for line in ["# Netscape HTTP Cookie File"] + lines) if lines else ""

# POST data as JSON and decode the JSON reply; None on a non-200 answer, request error or pretend run
def post_remote_json(
    url,
    headers = None,
    data = None,
    timeout = REQUEST_TIMEOUT_SECONDS,
    flags = runoptions.CallFlags()):
    if flags.pretend_run:
        logger.log_info("Would POST to '%s'" % url)
        return None
    requests = _get_requests()
    try:
        if flags.verbose:
            logger.log_info("Processing POST request to '%s'" % url)
        if not headers:
            headers = {"Accept": "application/json"}
        post = requests.post(url, headers=headers, json=data, timeout=timeout)
        if flags.verbose:
            logger.log_info("Got response: %s" % str(post.status_code))
        if post.status_code == 200:
            return post.json()
        return None
    except requests.RequestException as e:
        if flags.exit_on_failure:
            logger.log_error("Unable to process POST request to '%s'" % url)
            logger.log_error(e, quit_program = True)
        return None

# GET a URL and parse its XML body into a dict; None on a non-200 answer, request or parse error
def get_remote_xml(
    url,
    headers = None,
    timeout = REQUEST_TIMEOUT_SECONDS,
    flags = runoptions.CallFlags()):
    requests = _get_requests()
    xmltodict = _get_xmltodict()
    try:
        if flags.verbose:
            logger.log_info("Processing GET request to '%s'" % url)
        if not headers:
            headers = {"Accept": "text/xml"}
        get = requests.get(url, headers=headers, timeout=timeout)
        if flags.verbose:
            logger.log_info("Got response: %s" % str(get.status_code))
        if get.status_code == 200:
            return xmltodict.parse(get.text)
        return None
    except (requests.RequestException, ExpatError) as e:
        if flags.exit_on_failure:
            logger.log_error("Unable to process GET request to '%s'" % url)
            logger.log_error(e, quit_program = True)
        return None
