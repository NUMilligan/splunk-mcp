"""
Read-only Splunk MCP server for Claude Desktop.

Exposes two tools:
  - list_searchable_indexes: probe which indexes this account can search, with counts.
  - search: run read-only SPL, time-bounded, row-capped, and timeout-limited.

Safety rails are enforced here in the server, not left to prompting:
  - default earliest of -24h when no window is given
  - 200-row result cap
  - 60s job timeout with server-side auto-finalize (max_time)
  - read-only denylist that rejects mutating or side-effecting SPL

Credentials are read from a local .env in this file's directory and are never
committed.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from dotenv import load_dotenv
import splunklib.client as client
import splunklib.results as results
from splunklib.binding import AuthenticationError

from mcp.server.mcpserver import MCPServer

# --- configuration ---------------------------------------------------------

# Load .env from this script's own directory, regardless of where the process
# is launched from (Claude Desktop starts it with an unknown cwd).
load_dotenv(Path(__file__).parent / ".env")

SPLUNK_HOST = os.getenv("SPLUNK_HOST", "splunk.northwestern.edu")
SPLUNK_PORT = int(os.getenv("SPLUNK_PORT", "8089"))
SPLUNK_USERNAME = os.getenv("SPLUNK_USERNAME", "")
SPLUNK_PASSWORD = os.getenv("SPLUNK_PASSWORD", "")
SPLUNK_SCHEME = os.getenv("SPLUNK_SCHEME", "https")
SPLUNK_VERIFY = os.getenv("SPLUNK_VERIFY", "false").strip().lower() in ("1", "true", "yes")

DEFAULT_EARLIEST = "-24h"
DEFAULT_LATEST = "now"
ROW_CAP = 200
JOB_TIMEOUT_SECONDS = 60
INDEX_PROBE_ROW_CAP = 1000  # index list is small; generous cap

# SPL commands that write, delete, or otherwise cause side effects. Matched as
# commands (leading token, or the token after a pipe or a subsearch bracket),
# not as bare substrings, so a field named "deleted_count" is unaffected.
DENIED_COMMANDS = {
    "delete",
    "outputlookup",
    "outputcsv",
    "outputtext",
    "collect",
    "tscollect",
    "mcollect",
    "meventcollect",
    "summaryindex",
    "stash",
    "sendemail",
    "sendalert",
    "script",
    "runshellscript",
    "run",
    "dump",
    "crawl",
    "input",
    "rest",  # can reach the management API; blocked by read-only policy
}

_COMMAND_RE = re.compile(r"(?:^|\||\[)\s*([a-zA-Z_][\w]*)", re.IGNORECASE)

mcp = MCPServer("splunk")

# --- connection ------------------------------------------------------------

_service: client.Service | None = None


def _connect() -> client.Service:
    if not SPLUNK_USERNAME or not SPLUNK_PASSWORD:
        raise RuntimeError("SPLUNK_USERNAME and SPLUNK_PASSWORD must be set in .env")
    return client.connect(
        host=SPLUNK_HOST,
        port=SPLUNK_PORT,
        scheme=SPLUNK_SCHEME,
        username=SPLUNK_USERNAME,
        password=SPLUNK_PASSWORD,
        verify=SPLUNK_VERIFY,
        autologin=True,
    )


def _get_service() -> client.Service:
    global _service
    if _service is None:
        _service = _connect()
    return _service


def _reset_service() -> None:
    global _service
    _service = None


# --- guardrails ------------------------------------------------------------

def _find_denied_command(spl: str) -> str | None:
    for match in _COMMAND_RE.finditer(spl):
        token = match.group(1).lower()
        if token in DENIED_COMMANDS:
            return token
    return None


def _normalize_query(spl: str) -> str:
    q = spl.strip()
    if not q:
        return q
    if q.startswith("|"):
        return q
    first = q.split(None, 1)[0].lower()
    if first == "search":
        return q
    return "search " + q


# --- execution -------------------------------------------------------------

def _run_oneshot(query: str, earliest: str, latest: str, count: int):
    kwargs = {
        "earliest_time": earliest,
        "latest_time": latest,
        "output_mode": "json",
        "count": count,
        "max_time": JOB_TIMEOUT_SECONDS,
    }
    service = _get_service()
    try:
        stream = service.jobs.oneshot(query, **kwargs)
    except AuthenticationError:
        # session likely expired; reconnect once and retry
        _reset_service()
        stream = _get_service().jobs.oneshot(query, **kwargs)

    reader = results.JSONResultsReader(stream)
    rows = []
    messages = []
    for item in reader:
        if isinstance(item, results.Message):
            messages.append({"type": item.type, "text": item.message})
        else:
            rows.append(dict(item))
    return rows, messages, bool(reader.is_preview)


# --- tools -----------------------------------------------------------------

@mcp.tool()
def list_searchable_indexes(earliest: str = "0") -> list[dict]:
    """Return the indexes this Splunk account can actually search, with event counts.

    Runs `| tstats count where index=* by index` (metadata-fast). Call this at the
    start of an investigation so searches can be scoped to reachable indexes rather
    than guessed. `earliest` defaults to "0" (all time); pass e.g. "-7d" to narrow.
    Returns rows of {index, count} sorted by count descending.
    """
    query = "| tstats count where index=* by index"
    try:
        rows, _messages, _ = _run_oneshot(query, earliest, "now", INDEX_PROBE_ROW_CAP)
    except Exception as exc:
        # Return the error as data so it can be read and the call corrected
        return [{"error": str(exc)}]

    indexes = [{"index": r.get("index"), "count": int(r.get("count", 0))} for r in rows]
    indexes.sort(key=lambda r: r["count"], reverse=True)
    return indexes


@mcp.tool()
def search(spl: str, earliest: str = DEFAULT_EARLIEST, latest: str = DEFAULT_LATEST) -> dict:
    """Run read-only SPL and return results as structured data.

    Rails enforced server-side: the default window is the last 24h (override with
    `earliest`/`latest`, e.g. "-7d", "@d", an epoch, or an ISO time); results are
    capped at 200 rows; the job auto-finalizes after 60s; and mutating or
    side-effecting SPL (delete, outputlookup, collect, sendemail, script, rest, and
    similar) is rejected. Prefer aggregations (tstats, stats) over raw event dumps,
    and scope searches to specific indexes and hosts. A leading `search` is added
    automatically if the SPL does not already start with `search` or `|`.

    Returns a dict with the effective query, the window, row_count, whether results
    were truncated at the cap or finalized early on timeout, any Splunk messages,
    and the result rows. On failure it returns {"error": ...} instead.
    """
    denied = _find_denied_command(spl)
    if denied:
        return {
            "error": "read_only_violation",
            "detail": f"The command '{denied}' is not allowed by this read-only connector.",
            "spl": spl,
        }

    query = _normalize_query(spl)
    if not query:
        return {"error": "empty_query", "detail": "No SPL provided."}

    try:
        rows, messages, finalized_early = _run_oneshot(query, earliest, latest, ROW_CAP)
    except Exception as exc:
        return {"error": "search_failed", "detail": str(exc), "spl": query}

    return {
        "spl": query,
        "earliest": earliest,
        "latest": latest,
        "row_count": len(rows),
        "row_cap": ROW_CAP,
        "truncated": len(rows) >= ROW_CAP,
        "finalized_early": finalized_early,
        "messages": messages,
        "results": rows,
    }


if __name__ == "__main__":
    mcp.run()