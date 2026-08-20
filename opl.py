#!/usr/bin/env python3
"""Bulk downloader for the V2Ray config list on openproxylist.com.

The site has no public API. Its page performs two XHR calls, and this tool
reproduces them from inside a real browser page (Playwright), which is what
makes the reCAPTCHA token, cookies and User-Agent line up with what the server
expects:

    1. POST /v2ray/list
       form: dataType, g-recaptcha-response, country[], response, sort, page
       returns an HTML fragment: one table row per node, each carrying a
       ``data-key`` attribute and a pagination block (``page-data``).

    2. POST /v2ray/bulk-download
       form: keys[]
       returns the configs as plain text; no captcha involved.

The reCAPTCHA is v3 and IS verified server-side (an empty token yields
"reCAPTCHA verification failed"), and every token is single-use, so a fresh one
is minted for each list page via the site's own grecaptcha instance.

Typical use
-----------
    # what country codes exist, and how many nodes each has
    opl_bulk7.py --list-countries

    # everything, all pages
    opl_bulk7.py -o configs.txt

    # a few countries, fast nodes only, verbose progress
    opl_bulk7.py --country NL DE FI --response 300 -v

    # unattended (cron): quiet unless something is wrong
    opl_bulk7.py -q -o /srv/nodes/configs.txt || echo "run failed: $?"

Requirements
------------
    pip install playwright
    playwright install chromium        # or point --chrome at a system browser

Notes
-----
* Headless mode usually fails: reCAPTCHA v3 scores it low and the server
  rejects the token. The browser window is shown by default.
* Sorting is fixed to the site default (most recently checked first). Because
  that order shifts while the walk is in progress, a full run typically returns
  slightly fewer configs than the sum of the per-country counters; duplicates
  are removed as they are found.
* The first row of every page is a blurred advertisement without a data-key,
  so it never reaches the output.

Exit codes
----------
    0   success
    1   unexpected error
    2   bad command line (argparse)
    3   reCAPTCHA rejected or never loaded
    4   completed but produced nothing
    130 interrupted (partial results are still written)
"""

from __future__ import annotations

import argparse
import base64
import binascii
import html
import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.parse import unquote, urlencode

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover
    sys.exit("playwright is required:  pip install playwright && playwright install chromium")

# --------------------------------------------------------------------------- #
# constants
# --------------------------------------------------------------------------- #

BASE = "https://openproxylist.com"
DATA_TYPE = "v2ray"
PATH_INDEX = f"/{DATA_TYPE}/"
PATH_LIST = f"/{DATA_TYPE}/list"
PATH_BULK = f"/{DATA_TYPE}/bulk-download"
PATH_MAIN_JS = "/assets/js/main.min.js"

#: sitekey as of the last time this script was verified against the live site
KNOWN_SITEKEY = "6LepNaEaAAAAAMcfZb4shvxaVWulaKUfjhOxOHRS"
CAPTCHA_ACTION = "validate_captcha"

#: the site's default ordering; kept fixed so runs are reproducible
SORT_MODE = "sortlast"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CAPTCHA = 3
EXIT_EMPTY = 4
EXIT_INTERRUPT = 130

RE_KEY = re.compile(r'data-key="([^"]+)"')
RE_PAGE = re.compile(r'page-data="(\d+)"')
RE_SITEKEY = re.compile(r"grecaptcha\.execute\(\s*['\"]([A-Za-z0-9_-]{20,})['\"]")
RE_OPTION = re.compile(r'<option value="([A-Za-z]{2})"[^>]*>(.*?)</option>', re.S)
RE_SELECT = re.compile(r'<select[^>]*name="country\[\]".*?</select>', re.S)
RE_TAG = re.compile(r"<[^>]+>")
RE_NON_ASCII = re.compile(r"[^\x20-\x7e]")
RE_FRAGMENT_CC = re.compile(r"\]\s+([A-Z]{2})\s")
RE_CAPTCHA_FAIL = re.compile(r"reCAPTCHA verification failed", re.I)

log = logging.getLogger("opl")

# --------------------------------------------------------------------------- #
# javascript executed inside the page
# --------------------------------------------------------------------------- #

JS_RECAPTCHA_READY = """
() => !!(window.grecaptcha && typeof window.grecaptcha.execute === 'function')
"""

JS_RECAPTCHA_PRESENT = """
() => [...document.scripts].some(s => (s.src || '').includes('recaptcha'))
"""

JS_TOKEN = """
([sitekey, action]) => new Promise(resolve => {
    if (typeof grecaptcha === 'undefined') {
        resolve({ok: false, error: 'grecaptcha is not defined'});
        return;
    }
    try {
        grecaptcha.ready(() => {
            grecaptcha.execute(sitekey, {action}).then(
                token => resolve({ok: true, token}),
                err => resolve({ok: false, error: String(err)}));
        });
    } catch (err) {
        resolve({ok: false, error: String(err)});
    }
})
"""

JS_POST = """
async ([path, body, timeoutMs]) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
        const r = await fetch(path, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'X-Requested-With': 'XMLHttpRequest',
            },
            body,
            credentials: 'include',
            signal: ctrl.signal,
        });
        return {status: r.status, text: await r.text()};
    } catch (err) {
        return {status: 0, text: String(err)};
    } finally {
        clearTimeout(timer);
    }
}
"""

JS_GET_TEXT = """
async ([path, timeoutMs]) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
        const r = await fetch(path, {credentials: 'include', signal: ctrl.signal});
        return {status: r.status, text: await r.text()};
    } catch (err) {
        return {status: 0, text: String(err)};
    } finally {
        clearTimeout(timer);
    }
}
"""


# --------------------------------------------------------------------------- #
# errors
# --------------------------------------------------------------------------- #


class ScraperError(Exception):
    """Any failure that should abort the run with a readable message."""


class CaptchaError(ScraperError):
    """The reCAPTCHA never loaded, or the server rejected the token."""


class RequestError(ScraperError):
    """A request to the site failed at the transport or HTTP level."""


# --------------------------------------------------------------------------- #
# logging
# --------------------------------------------------------------------------- #


class _Formatter(logging.Formatter):
    """Short, level-tagged lines; timestamps only when debugging."""

    TAGS = {
        logging.DEBUG: "DBG",
        logging.INFO: "  *",
        logging.WARNING: "WRN",
        logging.ERROR: "ERR",
        logging.CRITICAL: "CRT",
    }

    def __init__(self, with_time: bool) -> None:
        super().__init__()
        self.with_time = with_time

    def format(self, record: logging.LogRecord) -> str:
        tag = self.TAGS.get(record.levelno, "   ")
        msg = record.getMessage()
        if record.exc_info:
            msg += "\n" + self.formatException(record.exc_info)
        if self.with_time:
            stamp = time.strftime("%H:%M:%S", time.localtime(record.created))
            return f"{stamp} [{tag}] {msg}"
        return f"[{tag}] {msg}"


def setup_logging(verbose: int, quiet: bool) -> None:
    """Configure the module logger.

    verbose: 0 = INFO (default), 1 = DEBUG, 2+ = DEBUG with request bodies.
    quiet:   overrides verbose, WARNING and above only.
    """
    if quiet:
        level = logging.WARNING
    elif verbose >= 1:
        level = logging.DEBUG
    else:
        level = logging.INFO
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_Formatter(with_time=level == logging.DEBUG))
    log.handlers.clear()
    log.addHandler(handler)
    log.setLevel(level)
    log.propagate = False


# --------------------------------------------------------------------------- #
# low-level page helpers
# --------------------------------------------------------------------------- #


def js_post(page: Any, path: str, fields: Sequence[tuple[str, str]], timeout: float) -> str:
    """POST urlencoded fields from the page context and return the body."""
    body = urlencode(fields)
    log.debug("POST %s (%d fields, %d bytes)", path, len(fields), len(body))
    if log.isEnabledFor(logging.DEBUG):
        redacted = [(k, (v[:24] + "…" if k == "g-recaptcha-response" and len(v) > 24 else v))
                    for k, v in fields]
        log.debug("     fields: %s", redacted)
    try:
        res = page.evaluate(JS_POST, [path, body, int(timeout * 1000)])
    except PlaywrightError as exc:
        raise RequestError(f"{path}: page evaluate failed: {exc}") from exc
    status, text = res["status"], res["text"]
    if status == 0:
        raise RequestError(f"{path}: network error: {text[:200]}")
    if status != 200:
        raise RequestError(f"{path}: HTTP {status}: {text[:200]}")
    log.debug("     -> HTTP %d, %d bytes", status, len(text))
    if RE_CAPTCHA_FAIL.search(text):
        raise CaptchaError("server rejected the reCAPTCHA token")
    return text


def js_get(page: Any, path: str, timeout: float) -> str:
    """GET a same-origin resource from the page context."""
    log.debug("GET %s", path)
    try:
        res = page.evaluate(JS_GET_TEXT, [path, int(timeout * 1000)])
    except PlaywrightError as exc:
        raise RequestError(f"{path}: page evaluate failed: {exc}") from exc
    if res["status"] != 200:
        raise RequestError(f"{path}: HTTP {res['status']}")
    return res["text"]


def retry(fn: Callable[[], Any], attempts: int, delay: float, what: str) -> Any:
    """Call fn, retrying transport failures with linear backoff.

    CaptchaError is retried too: a rejected token is often just an unlucky
    score, and the next attempt mints a new one.
    """
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except (RequestError, CaptchaError) as exc:
            last = exc
            if attempt >= attempts:
                break
            pause = delay * attempt
            log.warning("%s failed (attempt %d/%d): %s — retrying in %.1fs",
                        what, attempt, attempts, exc, pause)
            time.sleep(pause)
    assert last is not None
    log.error("%s failed after %d attempts", what, attempts)
    raise last


# --------------------------------------------------------------------------- #
# site-specific steps
# --------------------------------------------------------------------------- #


def wait_for_recaptcha(page: Any, limit: float, poll: float = 1.0) -> None:
    """Block until grecaptcha is usable. limit=0 waits indefinitely."""
    started = time.time()
    hinted = False
    while True:
        if page.evaluate(JS_RECAPTCHA_READY):
            waited = time.time() - started
            log.info("grecaptcha ready after %.1fs", waited)
            log.debug("pausing 2s so reCAPTCHA v3 can collect behavioural signals")
            time.sleep(2)
            return
        waited = time.time() - started
        if limit and waited > limit:
            raise CaptchaError(f"grecaptcha did not become usable within {limit:g}s")
        if waited > 20 and not hinted:
            hinted = True
            present = page.evaluate(JS_RECAPTCHA_PRESENT)
            log.warning("still waiting for grecaptcha after %.0fs (script tag present: %s)",
                        waited, present)
            if not present:
                log.warning("no recaptcha script on the page — www.gstatic.com may be "
                            "unreachable from this host")
        time.sleep(poll)


def detect_sitekey(page: Any, timeout: float) -> str:
    """Read the reCAPTCHA sitekey out of the site's own JS bundle.

    Warns when it differs from the value this script was written against, and
    falls back to the known one if the bundle cannot be parsed.
    """
    try:
        js = js_get(page, PATH_MAIN_JS, timeout)
    except RequestError as exc:
        log.warning("could not fetch %s (%s); using the known sitekey", PATH_MAIN_JS, exc)
        return KNOWN_SITEKEY
    found = RE_SITEKEY.search(js)
    if not found:
        log.warning("no sitekey found in %s; using the known one — the site's JS may have "
                    "been restructured", PATH_MAIN_JS)
        return KNOWN_SITEKEY
    sitekey = found.group(1)
    if sitekey != KNOWN_SITEKEY:
        log.warning("SITEKEY CHANGED")
        log.warning("  expected: %s", KNOWN_SITEKEY)
        log.warning("  found:    %s", sitekey)
        log.warning("  proceeding with the new one; update KNOWN_SITEKEY in this script")
    else:
        log.debug("sitekey matches the known value (%s)", sitekey)
    return sitekey


def get_token(page: Any, sitekey: str) -> str:
    """Mint one reCAPTCHA v3 token. Each token is good for a single request."""
    started = time.time()
    try:
        res = page.evaluate(JS_TOKEN, [sitekey, CAPTCHA_ACTION])
    except PlaywrightError as exc:
        raise CaptchaError(f"grecaptcha.execute crashed: {exc}") from exc
    if not res.get("ok"):
        raise CaptchaError(f"grecaptcha.execute failed: {res.get('error')}")
    token = res["token"]
    log.debug("token minted in %.2fs (%d chars)", time.time() - started, len(token))
    return token


def read_countries(page: Any) -> list[tuple[str, str]]:
    """Return [(code, label)] from the country selector on the loaded page."""
    doc = page.content()
    block = RE_SELECT.search(doc)
    if not block:
        raise ScraperError("country selector not found — the page layout changed")
    rows = []
    for code, raw in RE_OPTION.findall(block.group(0)):
        label = RE_NON_ASCII.sub("", RE_TAG.sub("", raw)).strip()
        rows.append((code.upper(), label))
    if not rows:
        raise ScraperError("country selector is empty")
    return sorted(rows)


def list_fields(countries: Sequence[str], response: str, page_no: int, token: str
                ) -> list[tuple[str, str]]:
    """Build the form payload for one POST /v2ray/list call."""
    fields: list[tuple[str, str]] = [
        ("dataType", DATA_TYPE),
        ("g-recaptcha-response", token),
    ]
    fields += [("country[]", c) for c in countries]
    fields += [
        ("response", response),
        ("sort", SORT_MODE),
        ("page", str(page_no)),
    ]
    return fields


def fetch_list_page(page: Any, args: argparse.Namespace, sitekey: str, page_no: int) -> str:
    """Fetch one page of the table, with a fresh token, retrying on failure."""

    def once() -> str:
        token = get_token(page, sitekey)
        return js_post(page, PATH_LIST,
                       list_fields(args.country, args.response, page_no, token),
                       args.timeout)

    return retry(once, args.retries, args.retry_delay, f"list page {page_no}")


def collect_keys(page: Any, args: argparse.Namespace, sitekey: str) -> list[str]:
    """Walk the pagination and gather every row key.

    The last page number is re-read from every response rather than trusted
    from the first one, so a list that grows mid-run is still covered.
    """

    def last_page(doc: str) -> int:
        return max((int(n) for n in RE_PAGE.findall(doc)), default=1)

    keys: list[str] = []
    seen: set[str] = set()

    doc = fetch_list_page(page, args, sitekey, 1)
    pages = last_page(doc)
    log.info("pagination reports %d page(s)%s", pages,
             f", capped at {args.pages}" if args.pages else "")

    page_no = 0
    while True:
        page_no += 1
        if args.pages and page_no > args.pages:
            log.debug("stopping: page cap %d reached", args.pages)
            break
        if page_no > pages:
            break
        if page_no > 1:
            time.sleep(args.delay)
            doc = fetch_list_page(page, args, sitekey, page_no)
            grown = last_page(doc)
            if grown > pages:
                log.info("pagination grew from %d to %d pages", pages, grown)
                pages = grown
        if args.dump_dir:
            dump(args.dump_dir, f"list-{page_no:03d}.html", doc)
        found = [k for k in RE_KEY.findall(doc) if k not in seen]
        seen.update(found)
        keys.extend(found)
        log.info("page %d/%d: +%d keys (total %d)", page_no, pages, len(found), len(keys))
        if not found and page_no > 1:
            log.warning("page %d contained no keys — stopping early", page_no)
            break
    return keys


def download_configs(page: Any, args: argparse.Namespace, keys: Sequence[str]) -> list[str]:
    """Exchange row keys for config lines, in chunks. No captcha needed here."""
    configs: list[str] = []
    seen: set[str] = set()
    total_batches = (len(keys) + args.chunk - 1) // args.chunk

    for index in range(0, len(keys), args.chunk):
        batch = keys[index:index + args.chunk]
        number = index // args.chunk + 1

        def once(batch: Sequence[str] = batch) -> str:
            return js_post(page, PATH_BULK, [("keys[]", k) for k in batch], args.timeout)

        text = retry(once, args.retries, args.retry_delay, f"bulk-download batch {number}")
        if args.dump_dir:
            dump(args.dump_dir, f"bulk-{number:03d}.txt", text)

        added = 0
        for line in text.splitlines():
            line = html.unescape(line.strip())
            if not line or line in seen:
                continue
            seen.add(line)
            configs.append(line)
            added += 1
        skipped = len(batch) - added
        log.info("batch %d/%d: %d keys -> +%d configs%s",
                 number, total_batches, len(batch), added,
                 f" ({skipped} duplicate/empty)" if skipped > 0 else "")
        if index + args.chunk < len(keys):
            time.sleep(args.delay)
    return configs


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #


def dump(directory: Path, name: str, text: str) -> None:
    """Write a raw response for offline inspection (--dump-dir)."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(text, encoding="utf-8")
    log.debug("dumped %d bytes to %s", len(text), path)


def write_atomic(path: Path, lines: Sequence[str]) -> None:
    """Write via a temporary file and rename, so readers never see a partial file."""
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp{os.getpid()}")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    log.debug("wrote %d line(s) atomically via %s", len(lines), tmp.name)


def country_of(line: str) -> str | None:
    """Extract the two-letter country code the site stamps onto a config.

    Most schemes carry it in the URI fragment (``#[openproxylist.com] NL 123``).
    vmess:// has no fragment: the whole node is a base64-encoded JSON object and
    the same label lives in its ``ps`` field.
    """
    if line.lower().startswith("vmess://"):
        payload = line.split("://", 1)[1].strip()
        payload += "=" * (-len(payload) % 4)
        try:
            decoded = base64.b64decode(payload).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return None
        try:
            label = json.loads(decoded).get("ps", "")
        except json.JSONDecodeError:
            match = re.search(r'"ps"\s*:\s*"([^"]*)"', decoded)
            label = match.group(1) if match else ""
        match = RE_FRAGMENT_CC.search(f"{label} ")
        return match.group(1) if match else None

    if "#" not in line:
        return None
    match = RE_FRAGMENT_CC.search(unquote(line.rsplit("#", 1)[-1]) + " ")
    return match.group(1) if match else None


def summarize(configs: Sequence[str]) -> None:
    """Log a breakdown by protocol and country."""
    if not configs:
        return
    protocols: dict[str, int] = {}
    countries: dict[str, int] = {}
    unknown = 0
    for line in configs:
        scheme = line.split("://", 1)[0].lower() if "://" in line else "?"
        protocols[scheme] = protocols.get(scheme, 0) + 1
        code = country_of(line)
        if code:
            countries[code] = countries.get(code, 0) + 1
        else:
            unknown += 1
    by_proto = ", ".join(f"{k}={v}" for k, v in sorted(protocols.items(),
                                                       key=lambda kv: -kv[1]))
    log.info("protocols: %s", by_proto)
    if unknown:
        log.debug("%d config(s) carried no recognisable country label", unknown)
    if countries:
        top = sorted(countries.items(), key=lambda kv: (-kv[1], kv[0]))
        log.debug("countries: %s", ", ".join(f"{k}={v}" for k, v in top))


# --------------------------------------------------------------------------- #
# cli
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    """Assemble the argument parser."""
    parser = argparse.ArgumentParser(
        prog="opl_bulk7.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Bulk-download V2Ray configs from openproxylist.com.\n\n"
                    "Drives a real browser to satisfy the site's reCAPTCHA v3, walks the\n"
                    "whole paginated list, then exchanges the collected row keys for the\n"
                    "config lines and writes them to a file.",
        epilog="examples:\n"
               "  %(prog)s --list-countries\n"
               "  %(prog)s -o configs.txt\n"
               "  %(prog)s --country NL DE FI --response 300 -v\n"
               "  %(prog)s -q -o /srv/nodes/configs.txt\n"
               "  %(prog)s --pages 2 -vv --dump-dir ./dumps\n\n"
               "exit codes:\n"
               "  0 ok    1 error    2 bad usage    3 captcha    4 empty    130 interrupted\n")

    selection = parser.add_argument_group("selection")
    selection.add_argument("--country", nargs="*", default=[], metavar="CC",
                           help="ISO country codes to include, e.g. --country NL DE FI. "
                                "Default: every country.")
    selection.add_argument("--list-countries", action="store_true",
                           help="print the available country codes with node counts, "
                                "then exit")
    selection.add_argument("--response", default="", metavar="MS",
                           help="maximum response time in milliseconds, e.g. 300. "
                                "Default: no limit.")

    walk = parser.add_argument_group("crawl behaviour")
    walk.add_argument("--pages", type=int, default=0, metavar="N",
                      help="stop after N pages (default: 0, meaning every page)")
    walk.add_argument("--chunk", type=int, default=100, metavar="N",
                      help="row keys per bulk-download request (default: 100; lower it "
                           "if the server answers 413 or 500)")
    walk.add_argument("--delay", type=float, default=1.5, metavar="SEC",
                      help="pause between requests (default: 1.5)")
    walk.add_argument("--timeout", type=float, default=45.0, metavar="SEC",
                      help="per-request timeout (default: 45)")
    walk.add_argument("--retries", type=int, default=3, metavar="N",
                      help="attempts per request before giving up (default: 3)")
    walk.add_argument("--retry-delay", type=float, default=3.0, metavar="SEC",
                      help="base backoff between attempts, multiplied by attempt "
                           "number (default: 3)")

    browser = parser.add_argument_group("browser")
    browser.add_argument("--chrome", metavar="PATH",
                         help="system chromium/chrome binary, e.g. /usr/bin/chromium; "
                              "avoids playwright's own browser download")
    browser.add_argument("--headless", action="store_true",
                         help="run without a window. reCAPTCHA v3 usually scores headless "
                              "sessions too low, so expect rejections.")
    browser.add_argument("--wait", type=float, default=0, metavar="SEC",
                         help="give up if reCAPTCHA has not loaded within SEC seconds "
                              "(default: 0, wait indefinitely)")

    output = parser.add_argument_group("output")
    output.add_argument("-o", "--out", default="configs.txt", metavar="FILE",
                        help="where to write the configs (default: configs.txt)")
    output.add_argument("--keys-out", metavar="FILE",
                        help="also write the collected row keys, one per line")
    output.add_argument("--dump-dir", metavar="DIR",
                        help="save every raw response into DIR for debugging")

    noise = parser.add_argument_group("verbosity")
    noise.add_argument("-v", "--verbose", action="count", default=0,
                       help="debug output; repeat (-vv) for request payloads")
    noise.add_argument("-q", "--quiet", action="store_true",
                       help="warnings and errors only")

    return parser


def validate(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Normalise and sanity-check the parsed arguments."""
    args.country = [c.upper() for c in args.country]
    for code in args.country:
        if not re.fullmatch(r"[A-Z]{2}", code):
            parser.error(f"country code must be two letters: {code!r}")
    if args.response and not args.response.isdigit():
        parser.error(f"--response expects milliseconds as a number, got {args.response!r}")
    for name in ("pages", "chunk", "retries"):
        if getattr(args, name) < 0:
            parser.error(f"--{name} cannot be negative")
    if args.chunk < 1:
        parser.error("--chunk must be at least 1")
    if args.retries < 1:
        parser.error("--retries must be at least 1")
    for name in ("delay", "timeout", "retry_delay", "wait"):
        if getattr(args, name) < 0:
            parser.error(f"--{name.replace('_', '-')} cannot be negative")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    args.out = Path(args.out)
    args.keys_out = Path(args.keys_out) if args.keys_out else None
    args.dump_dir = Path(args.dump_dir) if args.dump_dir else None


def run(args: argparse.Namespace) -> int:
    """Execute one full run. Returns the process exit code."""
    started = time.time()
    configs: list[str] = []
    keys: list[str] = []
    interrupted = False

    with sync_playwright() as pw:
        log.debug("launching chromium (headless=%s, executable=%s)",
                  args.headless, args.chrome or "playwright bundled")
        try:
            browser = pw.chromium.launch(headless=args.headless,
                                         executable_path=args.chrome or None)
        except PlaywrightError as exc:
            raise ScraperError(f"cannot launch the browser: {exc}") from exc

        context = browser.new_context(locale="en-US")
        page = context.new_page()
        page.on("pageerror", lambda e: log.debug("page error: %s", e))

        try:
            log.info("opening %s%s", BASE, PATH_INDEX)
            page.goto(f"{BASE}{PATH_INDEX}", wait_until="load",
                      timeout=int(args.timeout * 1000))

            if args.list_countries:
                rows = read_countries(page)
                for code, label in rows:
                    print(f"{code:4} {label}")
                log.info("%d countries available", len(rows))
                return EXIT_OK

            if args.country:
                known = {code for code, _ in read_countries(page)}
                unknown = [c for c in args.country if c not in known]
                if unknown:
                    log.warning("not offered by the site, will be ignored by it: %s",
                                ", ".join(unknown))
                log.info("filtering by %d country code(s): %s",
                         len(args.country), ", ".join(args.country))
            else:
                log.info("no country filter — fetching every country")

            wait_for_recaptcha(page, args.wait)
            sitekey = detect_sitekey(page, args.timeout)

            try:
                keys = collect_keys(page, args, sitekey)
            except KeyboardInterrupt:
                interrupted = True
                log.warning("interrupted while collecting keys; "
                            "downloading what was gathered")

            log.info("%d row key(s) collected", len(keys))
            if args.keys_out and keys:
                write_atomic(args.keys_out, keys)
                log.info("keys -> %s", args.keys_out)
            if not keys:
                log.error("no keys collected — the filter may match nothing, or the "
                          "page layout changed")
                return EXIT_EMPTY

            try:
                configs = download_configs(page, args, keys)
            except KeyboardInterrupt:
                interrupted = True
                log.warning("interrupted while downloading; saving partial results")
        finally:
            log.debug("closing the browser")
            browser.close()

    if not configs:
        log.error("no configs downloaded")
        return EXIT_EMPTY

    write_atomic(args.out, configs)
    log.info("%d config(s) -> %s", len(configs), args.out)
    summarize(configs)
    log.info("done in %.1fs", time.time() - started)
    if len(configs) < len(keys):
        log.debug("%d key(s) produced no unique config (rotation or duplicates)",
                  len(keys) - len(configs))
    return EXIT_INTERRUPT if interrupted else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: parse arguments, set up logging, run, map errors to codes."""
    parser = build_parser()
    args = parser.parse_args(argv)
    validate(args, parser)
    setup_logging(args.verbose, args.quiet)
    log.debug("arguments: %s", vars(args))

    try:
        return run(args)
    except CaptchaError as exc:
        log.error("captcha: %s", exc)
        log.error("hint: run with a visible window (drop --headless) and make sure "
                  "www.gstatic.com is reachable")
        return EXIT_CAPTCHA
    except ScraperError as exc:
        log.error("%s", exc)
        return EXIT_ERROR
    except KeyboardInterrupt:
        log.warning("interrupted")
        return EXIT_INTERRUPT
    except Exception:  # noqa: BLE001 - last resort, keep the traceback for debugging
        log.exception("unexpected failure")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
