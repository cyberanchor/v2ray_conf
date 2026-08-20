#!/usr/bin/env python3
"""Download and decode per-country V2Ray/Xray subscriptions from v2nodes.com.

Each country is a base64-encoded subscription behind

    https://www.v2nodes.com/subscriptions/country/<cc>/?key=<API_KEY>

The tool fetches the requested countries (concurrently by default), decodes
them, drops duplicates and writes one file per country — plus, optionally, a
single merged file suitable for feeding straight into a client.

Typical use
-----------
    v2nodes_fetch.py                            # default country list -> ./v2nodes_configs
    v2nodes_fetch.py -c ee lt lv                # just these three
    v2nodes_fetch.py -c fi de -t                # print to stdout instead of files
    v2nodes_fetch.py --combined all.txt -v      # per-country files + merged output
    v2nodes_fetch.py -q || echo "failed: $?"    # cron-friendly

The API key defaults to the one this script shipped with; override it with
--key or the V2NODES_KEY environment variable, which keeps it out of your
shell history and process list.

Exit codes
----------
    0   every requested country downloaded
    1   unexpected error
    2   bad command line
    3   some countries failed, others succeeded
    4   nothing downloaded at all
    130 interrupted
"""

from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

BASE_URL = "https://www.v2nodes.com/subscriptions/country"
DEFAULT_KEY = "0869D8403736E88"
DEFAULT_COUNTRIES = (
    "am at be bg cz dk ee fi de hu ie it kz lv lt nl no pa pl pt ro rs es se ch tr"
).split()

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_PARTIAL = 3
EXIT_EMPTY = 4
EXIT_INTERRUPT = 130

RE_COUNTRY = re.compile(r"^[A-Za-z]{2}$")
RE_SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*)://", re.I)

log = logging.getLogger("v2nodes")


# --------------------------------------------------------------------------- #
# logging
# --------------------------------------------------------------------------- #


class _Formatter(logging.Formatter):
    """Level-tagged lines; timestamps only when debugging."""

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
    """INFO by default, DEBUG with -v, response previews with -vv, WARNING with -q."""
    level = logging.WARNING if quiet else (logging.DEBUG if verbose else logging.INFO)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_Formatter(with_time=level == logging.DEBUG))
    log.handlers.clear()
    log.addHandler(handler)
    log.setLevel(level)
    log.propagate = False


# --------------------------------------------------------------------------- #
# core
# --------------------------------------------------------------------------- #


@dataclass
class Result:
    """Outcome for a single country."""

    country: str
    configs: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


class FetchError(Exception):
    """A country could not be fetched or decoded."""


def fetch(url: str, timeout: float) -> bytes:
    """GET a URL and return the raw body, mapping failures to FetchError."""
    request = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise FetchError(f"HTTP {response.status}")
            return response.read()
    except urllib.error.HTTPError as exc:
        raise FetchError(f"HTTP {exc.code}") from None
    except urllib.error.URLError as exc:
        raise FetchError(f"network error: {exc.reason}") from None
    except TimeoutError:
        raise FetchError(f"timed out after {timeout:g}s") from None
    except OSError as exc:
        raise FetchError(f"connection failed: {exc}") from None


def decode_subscription(blob: bytes) -> list[str]:
    """Decode a base64 subscription into config lines.

    Tolerates missing padding, the URL-safe alphabet and embedded newlines —
    all of which appear in the wild. Subscriptions that are already plain text
    are passed through unchanged.
    """
    text = blob.decode("utf-8", "replace").strip()
    if not text:
        raise FetchError("empty response")

    if RE_SCHEME.match(text.splitlines()[0].strip()):
        log.debug("payload is already plain text, no base64 layer")
        return [ln.strip() for ln in text.splitlines() if ln.strip()]

    compact = re.sub(r"\s+", "", text)
    padded = compact + "=" * (-len(compact) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            continue
        lines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
        if lines and any(RE_SCHEME.match(ln) for ln in lines):
            return lines
    raise FetchError("payload is neither valid base64 nor plain config text")


def dedupe(lines: Sequence[str]) -> list[str]:
    """Drop repeated lines while preserving order."""
    seen: set[str] = set()
    unique = []
    for line in lines:
        if line not in seen:
            seen.add(line)
            unique.append(line)
    return unique


def process_country(country: str, args: argparse.Namespace) -> Result:
    """Fetch, decode and clean one country, retrying transport failures."""
    url = f"{BASE_URL}/{country}/?key={args.key}"
    log.debug("%s: GET %s", country.upper(), redact(url, args.key))

    last: str | None = None
    for attempt in range(1, args.retries + 1):
        try:
            started = time.time()
            blob = fetch(url, args.timeout)
            lines = decode_subscription(blob)
            unique = dedupe(lines)
            dropped = len(lines) - len(unique)
            log.info("%s: %d config(s)%s in %.1fs",
                     country.upper(), len(unique),
                     f" ({dropped} duplicate)" if dropped else "",
                     time.time() - started)
            if log.isEnabledFor(logging.DEBUG):
                log.debug("%s: %d bytes -> %s", country.upper(), len(blob),
                          protocol_summary(unique))
                if args.verbose >= 2 and unique:
                    log.debug("%s: first line: %s", country.upper(), unique[0][:120])
            return Result(country, unique)
        except FetchError as exc:
            last = str(exc)
            if attempt < args.retries:
                pause = args.retry_delay * attempt
                log.warning("%s: %s (attempt %d/%d) — retrying in %.1fs",
                            country.upper(), exc, attempt, args.retries, pause)
                time.sleep(pause)
    log.error("%s: giving up after %d attempt(s): %s", country.upper(), args.retries, last)
    return Result(country, error=last)


def redact(url: str, key: str) -> str:
    """Hide the API key so logs can be pasted into a bug report."""
    return url.replace(key, key[:4] + "…") if key else url


def protocol_summary(configs: Sequence[str]) -> str:
    """Return a compact 'vless=12, vmess=3' breakdown."""
    counts: dict[str, int] = {}
    for line in configs:
        match = RE_SCHEME.match(line)
        scheme = match.group(1).lower() if match else "?"
        counts[scheme] = counts.get(scheme, 0) + 1
    return ", ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #


def write_atomic(path: Path, lines: Sequence[str]) -> None:
    """Write via a temporary file and rename, so readers never see a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp{os.getpid()}")
    try:
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
    log.debug("wrote %d line(s) to %s", len(lines), path)


def emit(results: Sequence[Result], args: argparse.Namespace) -> None:
    """Write per-country files, or print to stdout in terminal mode."""
    for result in results:
        if not result.ok or not result.configs:
            continue
        if args.terminal:
            print(f"\n=== {result.country.upper()} ({len(result.configs)}) ===")
            print("\n".join(result.configs))
        else:
            path = args.output_dir / f"{result.country}.txt"
            write_atomic(path, result.configs)
            log.info("%s -> %s", result.country.upper(), path)


def emit_combined(results: Sequence[Result], args: argparse.Namespace) -> int:
    """Merge every country into one deduplicated file. Returns the line count."""
    merged: list[str] = []
    for result in results:
        merged.extend(result.configs)
    merged = dedupe(merged)
    if args.terminal:
        print(f"\n=== combined ({len(merged)}) ===")
        print("\n".join(merged))
    else:
        write_atomic(args.combined, merged)
        log.info("combined %d config(s) -> %s", len(merged), args.combined)
    return len(merged)


# --------------------------------------------------------------------------- #
# cli
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    """Assemble the argument parser."""
    parser = argparse.ArgumentParser(
        prog="v2nodes_fetch.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Download and decode per-country V2Ray subscriptions from v2nodes.com.",
        epilog="examples:\n"
               "  %(prog)s\n"
               "  %(prog)s -c ee lt lv\n"
               "  %(prog)s -c fi de -t\n"
               "  %(prog)s --combined all.txt -o /srv/nodes -v\n"
               "  %(prog)s -q --jobs 8\n\n"
               "exit codes:\n"
               "  0 all ok   1 error   2 bad usage   3 partial   4 nothing   130 interrupted\n")

    selection = parser.add_argument_group("selection")
    selection.add_argument("-c", "--countries", nargs="+", metavar="CC",
                           default=list(DEFAULT_COUNTRIES),
                           help="two-letter country codes; accepts 'ee lt lv' or 'ee,lt,lv'. "
                                f"Default: {len(DEFAULT_COUNTRIES)} built-in codes.")
    selection.add_argument("-k", "--key", metavar="KEY",
                           default=os.environ.get("V2NODES_KEY", DEFAULT_KEY),
                           help="API key (default: V2NODES_KEY from the environment, "
                                "else the built-in one)")

    network = parser.add_argument_group("network")
    network.add_argument("--jobs", type=int, default=4, metavar="N",
                         help="countries fetched in parallel (default: 4, 1 = sequential)")
    network.add_argument("--timeout", type=float, default=30.0, metavar="SEC",
                         help="per-request timeout (default: 30)")
    network.add_argument("--retries", type=int, default=3, metavar="N",
                         help="attempts per country (default: 3)")
    network.add_argument("--retry-delay", type=float, default=2.0, metavar="SEC",
                         help="base backoff, multiplied by attempt number (default: 2)")

    output = parser.add_argument_group("output")
    output.add_argument("-o", "--output-dir", type=Path, default=Path("./v2nodes_configs"),
                        metavar="DIR",
                        help="directory for per-country files (default: ./v2nodes_configs)")
    output.add_argument("--combined", type=Path, metavar="FILE",
                        help="also write every country merged and deduplicated into FILE")
    output.add_argument("-t", "--terminal", action="store_true",
                        help="print configs to stdout instead of writing files")

    noise = parser.add_argument_group("verbosity")
    noise.add_argument("-v", "--verbose", action="count", default=0,
                       help="debug output; repeat (-vv) for payload previews")
    noise.add_argument("-q", "--quiet", action="store_true",
                       help="warnings and errors only")

    return parser


def validate(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Normalise and sanity-check the parsed arguments."""
    flattened: list[str] = []
    for item in args.countries:
        flattened.extend(part for part in re.split(r"[,\s]+", item) if part)
    if not flattened:
        parser.error("no countries given")

    seen: set[str] = set()
    countries: list[str] = []
    for code in flattened:
        if not RE_COUNTRY.match(code):
            parser.error(f"country code must be two letters: {code!r}")
        code = code.lower()
        if code in seen:
            continue
        seen.add(code)
        countries.append(code)
    args.countries = countries

    if not args.key:
        parser.error("an API key is required (--key or V2NODES_KEY)")
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")
    if args.retries < 1:
        parser.error("--retries must be at least 1")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.retry_delay < 0:
        parser.error("--retry-delay cannot be negative")
    if args.terminal and args.combined:
        log.debug("terminal mode: --combined will be printed rather than written")


def run(args: argparse.Namespace) -> int:
    """Fetch every requested country and write the results."""
    started = time.time()
    log.info("fetching %d country/countries with %d worker(s)",
             len(args.countries), args.jobs)
    log.debug("countries: %s", " ".join(c.upper() for c in args.countries))

    results: list[Result] = []
    if args.jobs == 1:
        for country in args.countries:
            results.append(process_country(country, args))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = {pool.submit(process_country, c, args): c for c in args.countries}
            for future in concurrent.futures.as_completed(futures):
                results.append(future.result())
        order = {c: i for i, c in enumerate(args.countries)}
        results.sort(key=lambda r: order[r.country])

    ok = [r for r in results if r.ok and r.configs]
    empty = [r for r in results if r.ok and not r.configs]
    failed = [r for r in results if not r.ok]

    for result in empty:
        log.warning("%s: decoded successfully but contained no configs",
                    result.country.upper())

    emit(ok, args)
    total = sum(len(r.configs) for r in ok)
    if args.combined:
        emit_combined(ok, args)

    log.info("done in %.1fs — %d ok, %d empty, %d failed, %d config(s) before merging",
             time.time() - started, len(ok), len(empty), len(failed), total)
    if ok:
        log.debug("protocols overall: %s",
                  protocol_summary([c for r in ok for c in r.configs]))
    if failed:
        log.warning("failed: %s", ", ".join(r.country.upper() for r in failed))

    if not ok:
        return EXIT_EMPTY
    return EXIT_PARTIAL if failed else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: parse arguments, set up logging, run, map errors to codes."""
    parser = build_parser()
    args = parser.parse_args(argv)
    setup_logging(args.verbose, args.quiet)
    validate(args, parser)
    log.debug("arguments: %s", {**vars(args), "key": redact(args.key, args.key)})

    try:
        return run(args)
    except KeyboardInterrupt:
        log.warning("interrupted")
        return EXIT_INTERRUPT
    except OSError as exc:
        log.error("filesystem error: %s", exc)
        return EXIT_ERROR
    except Exception:  # noqa: BLE001 - last resort, keep the traceback for debugging
        log.exception("unexpected failure")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
