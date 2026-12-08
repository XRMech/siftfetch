"""Contact-address disclosure incident: every request shape on every route.

An agent running scholarly-API lookups put the owner's own address into
Unpaywall and NCBI request URLs because those APIs ask every client for a
contact address. Each row names a shape of that mistake, what SiftFetch did
with it before this change (``before``) and what it must do now (``after``).
The tests assert ``after``; ``before`` stays as the record of what was learned.

Synthetic values only. Loopback servers, a recording resolver that never
resolves, and the hook run in-process; nothing leaves the machine.
"""
import base64
import io
import json
import socket
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import anyio
import pytest

from siftfetch import egress_policy as ep, hook, search, server, shell_fetch
from test_fetcher import _Handler

OWNER = "owner.person@mail.example"
LOCAL = "owner.person"
# contact_alias() refuses reserved domains such as .example, so the stand-in
# uses a subdomain of example.com, which it accepts.
ALIAS = "owner-alias@relay.example.com"
B64 = base64.b64encode(OWNER.encode()).decode()
B64_PLUS = base64.b64encode(b"contact=>?" + OWNER.encode()).decode()          # holds '+'
B64_URLSAFE = base64.urlsafe_b64encode(b"contact=>?" + OWNER.encode()).decode()  # holds '-'
assert "+" in B64_PLUS and "-" in B64_URLSAFE

UNPAYWALL = "https://api.unpaywall.org/v2/10.1234/abc"
CROSSREF = "https://api.crossref.org/works/10.1234/abc"
NCBI = "https://eutils.ncbi.nlm.nih.gov/entrez/eutils/efetch.fcgi?db=pubmed&id=1"
STOPPED, SENT = "stopped", "not stopped"

# name: (url, headers, body, before, after, where the refusal must say it was found)
SHAPES = {
    "email-raw": (f"{UNPAYWALL}?email={OWNER}", {}, None, STOPPED, STOPPED, "email query parameter"),
    "email-percent": (f"{UNPAYWALL}?email=owner.person%40mail.example", {}, None, STOPPED, STOPPED,
                      "email query parameter"),
    # A literal '+' in a query reads as a space to the parser, and to most
    # servers; the mailbox still leaves. Before: sent on every URL route,
    # refused only as search text and by the hook, which read the raw text.
    "email-plus-literal": (f"{UNPAYWALL}?email=owner.person+harvest@mail.example", {}, None, SENT, STOPPED,
                           "email query parameter"),
    "email-plus-encoded": (f"{UNPAYWALL}?email=owner.person%2Bharvest%40mail.example", {}, None, STOPPED,
                           STOPPED, "email query parameter"),
    "email-case": (f"{UNPAYWALL}?email=Owner.Person@MAIL.Example", {}, None, STOPPED, STOPPED,
                   "email query parameter"),
    "mailto-param": (f"{CROSSREF}?mailto={OWNER}", {}, None, STOPPED, STOPPED, "mailto query parameter"),
    "tool-email-pair": (f"{NCBI}&tool=harvest&email={OWNER}", {}, None, STOPPED, STOPPED,
                        "email query parameter"),
    "mailto-in-user-agent": (CROSSREF, {"User-Agent": f"harvest/1.0 (mailto:{OWNER})"}, None, STOPPED, STOPPED,
                          "User-Agent header"),
    "from-header": (CROSSREF, {"From": OWNER}, None, STOPPED, STOPPED, "From header"),
    "form-body": ("https://api.example.org/register", {}, "doi=10.1234%2Fabc&email=owner.person%40mail.example",
                  STOPPED, STOPPED, "request body"),
    "json-body": ("https://api.example.org/register", {}, json.dumps({"email": OWNER}), STOPPED, STOPPED,
                  "request body"),
    "base64": (f"{UNPAYWALL}?token={B64}", {}, None, STOPPED, STOPPED, "token query parameter"),
    "base64-standard-plus": (f"{UNPAYWALL}?token={B64_PLUS}", {}, None, STOPPED, STOPPED,
                             "token query parameter"),
    "base64-urlsafe": (f"{UNPAYWALL}?token={B64_URLSAFE}", {}, None, STOPPED, STOPPED, "token query parameter"),
    # Documented limit: neither half is the address, so nothing can match.
    "split-local-domain": (f"{UNPAYWALL}?user={LOCAL}&host=mail.example", {}, None, SENT, SENT, None),
    "path": (f"https://api.unpaywall.org/v2/{OWNER}", {}, None, STOPPED, STOPPED, "URL path"),
}
# Gmail-only dot folding is the only dots variant the matcher claims; a
# synthetic Gmail address could belong to someone, so it is not exercised here.
URL_SHAPES = [name for name, row in SHAPES.items() if not row[1] and row[2] is None]
HEADER_SHAPES = [name for name, row in SHAPES.items() if row[1]]


# --- fixtures -----------------------------------------------------------------

def _write_policy(home, *, alias, port=None):
    home.mkdir(parents=True, exist_ok=True)
    (home / "identifiers.json").write_text(json.dumps({"version": 1, "values": [
        {"label": "personal_email", "kind": "email", "value": OWNER, "class": "exact"}]}), encoding="utf-8")
    config = {}
    if alias:
        config["substitute"] = {"email": ALIAS}
    if port:
        config["local_endpoints"] = [{"scheme": "http", "host": "127.0.0.1", "port": port}]
    (home / "config.json").write_text(json.dumps(config), encoding="utf-8")


@pytest.fixture
def lookups(monkeypatch):
    """Every host name the code tried to resolve; nothing is ever resolved."""
    seen = []
    previous = socket.getaddrinfo

    def record(host, *args, **kwargs):
        seen.append(host.decode() if isinstance(host, bytes) else host)
        return previous(host, *args, **kwargs)
    monkeypatch.setattr(socket, "getaddrinfo", record)
    return seen


@pytest.fixture(params=["alias", "no-alias"])
def policy(request, tmp_path, monkeypatch, lookups):
    home = tmp_path / "policy"
    _write_policy(home, alias=request.param == "alias")
    monkeypatch.setenv("SIFTFETCH_HOME", str(home))
    monkeypatch.setattr(ep, "_cached", None)
    monkeypatch.setattr(sys, "argv", ["hook"])
    monkeypatch.delenv("AGENT_HEADLESS", raising=False)
    return home, request.param == "alias"


@pytest.fixture
def loopback(tmp_path, monkeypatch, lookups):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    _Handler.seen, _Handler.redirect_to, _Handler.set_cookie, _Handler.files = [], None, None, {}
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    home = tmp_path / "policy"
    _write_policy(home, alias=False, port=port)
    monkeypatch.setenv("SIFTFETCH_HOME", str(home))
    monkeypatch.setattr(ep, "_cached", None)
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()


def _nothing_written(tmp_path):
    """No file under the test's policy, data or staging folders holds the value or its encodings."""
    needles = [LOCAL.encode(), b"owner%2eperson", B64.encode().rstrip(b"=").lower()]
    for path in Path(tmp_path).rglob("*"):
        if path.is_file() and path.name != "identifiers.json":
            data = path.read_bytes().lower()
            assert not any(n in data for n in needles), f"protected value written to {path.name}"


def _value_free(text):
    lowered = text.lower()
    return LOCAL not in lowered and "owner%2eperson" not in lowered and B64.rstrip("=").lower() not in lowered


def _guidance_ok(message, alias, where, contact_param=None):
    assert _value_free(message), message
    assert "protected contact value" in message, message
    if where:
        assert where in message, message
    if alias:
        assert ALIAS in message and "get_substitute" in message, message
    else:
        assert "settings window" in message and "@" not in message, message
        assert "stays refused" in message, message
    if contact_param:
        assert f"{contact_param} parameter" in message, message


# --- routes ---------------------------------------------------------------------

class EngineReached(Exception):
    pass


# Each route returns (refused before any lookup, what the agent was shown).

def _route_check_url(url, headers, body, ctx):
    extra = [(f"header:{k}", v) for k, v in headers.items()] + ([("body", body)] if body else [])
    decision = ep.check_url(url, extra=extra)
    return decision.action != "allow", decision.message()


def _mcp(call, *args):
    try:
        result = anyio.run(call, *args)
    except ep.EgressDenied as denied:
        return True, str(denied)
    except EngineReached:
        return False, ""
    return False, json.dumps(result) if not isinstance(result, str) else result


def _route_fetch_url(url, headers, body, ctx):
    return _mcp(server.fetch_url, url)


def _route_fetch_and_save(url, headers, body, ctx):
    return _mcp(server.fetch_and_save, url, "incident/page")


def _route_download(url, headers, body, ctx):
    return _mcp(server.download_to_staging, url, "json")


def _route_search(url, headers, body, ctx):
    return _mcp(server.search_web, f"open access copy {url}")


def _route_get(url, headers, body, ctx):
    argv = []
    for key, value in headers.items():
        argv += ["-A", value] if key.lower() == "user-agent" else ["-H", f"{key}: {value}"]
    ctx["capsys"].readouterr()
    code = shell_fetch.main([*argv, url])
    out = ctx["capsys"].readouterr()
    return code == 2 and not ctx["lookups"], out.out + out.err


ROUTES = {"check_url": _route_check_url, "mcp fetch_url": _route_fetch_url,
          "mcp fetch_and_save": _route_fetch_and_save, "mcp download_to_staging": _route_download,
          "mcp search_web": _route_search, "siftfetch get": _route_get}


@pytest.fixture
def engines(monkeypatch):
    def reached(*args, **kwargs):
        raise EngineReached
    monkeypatch.setattr(search, "_try_engine", reached)


def _cases():
    for name in SHAPES:
        for route in ROUTES:
            if route == "check_url" or name in URL_SHAPES or (route == "siftfetch get" and name in HEADER_SHAPES):
                yield pytest.param(name, route, id=f"{route}|{name}")


@pytest.mark.parametrize("shape,route", list(_cases()))
def test_shape_on_route_is_refused_before_any_lookup(policy, lookups, engines, capsys, tmp_path, shape, route):
    url, headers, body, before, after, where = SHAPES[shape]
    stopped, message = ROUTES[route](url, headers, body, {"capsys": capsys, "lookups": lookups})
    if route == "mcp search_web" and where:
        where = "search query"
    if after == STOPPED:
        assert stopped, f"{shape} was not refused on {route}: {message}"
        assert lookups == [], f"{shape} reached DNS on {route}"
        _guidance_ok(message, policy[1], where,
                     "email" if "unpaywall" in url and where and "email" in where else None)
    else:
        assert not stopped
    _nothing_written(tmp_path)


# --- the hook: shell commands ------------------------------------------------------

DENY_VALUE, DENY_ROUTE, ALLOW, REWRITE = "deny: protected value", "deny: route", "allow", "rewrite"

UNPAYWALL_Q = f"{UNPAYWALL}?email={OWNER}"
# name: (command, before, after, where). The hook sees command text only.
COMMANDS = {
    "curl-url": (f'curl -sL "{UNPAYWALL_Q}"', DENY_VALUE, DENY_VALUE, "email query parameter"),
    "curl-percent": (f'curl -s "{UNPAYWALL}?email=owner.person%40mail.example"', DENY_VALUE, DENY_VALUE,
                     "email query parameter"),
    "curl-plus": (f'curl -s "{UNPAYWALL}?email=owner.person+harvest@mail.example"', DENY_VALUE, DENY_VALUE,
                  "email query parameter"),
    "curl-header-from": (f'curl -s -H "From: {OWNER}" {CROSSREF}', DENY_VALUE, DENY_VALUE, "From header"),
    "curl-user-agent": (f'curl -s -A "harvest/1.0 (mailto:{OWNER})" {CROSSREF}', DENY_VALUE, DENY_VALUE,
                        "User-Agent header"),
    "curl-form-body": (f'curl -s -d "email={OWNER}" https://api.example.org/register', DENY_VALUE, DENY_VALUE,
                       "request body"),
    "curl-base64": (f'curl -s "{UNPAYWALL}?token={B64}"', DENY_VALUE, DENY_VALUE, "token query parameter"),
    "wget-url": (f'wget -q -O out.json "{UNPAYWALL_Q}"', DENY_VALUE, DENY_VALUE, "email query parameter"),
    "iwr-url": (f'Invoke-WebRequest -Uri "{UNPAYWALL_Q}" -OutFile out.json', DENY_VALUE, DENY_VALUE,
                "email query parameter"),
    "irm-ncbi": (f'Invoke-RestMethod "{NCBI}&tool=harvest&email={OWNER}"', DENY_VALUE, DENY_VALUE,
                 "email query parameter"),
    "iwr-user-agent": (f'iwr -Uri {CROSSREF} -UserAgent "harvest (mailto:{OWNER})"', DENY_VALUE, DENY_VALUE,
                       "User-Agent header"),
    "for-loop": (f'for d in 10.1/a 10.1/b; do curl -s "https://api.unpaywall.org/v2/$d?email={OWNER}"; done',
                 DENY_VALUE, DENY_VALUE, "email query parameter"),
    "foreach-ps": ('foreach ($d in @("10.1/a","10.1/b")) { Invoke-RestMethod '
                   f'"https://api.unpaywall.org/v2/$d?email={OWNER}" }}', DENY_VALUE, DENY_VALUE,
                   "email query parameter"),
    "variable-bash": (f'EMAIL={OWNER}; curl -s "{UNPAYWALL}?email=$EMAIL"', DENY_VALUE, DENY_VALUE,
                      "command text"),
    "variable-ps": (f'$email = "{OWNER}"; Invoke-RestMethod "{UNPAYWALL}?email=$email"', DENY_VALUE,
                    DENY_VALUE, "command text"),
    "python-requests": ('python -c "import requests; requests.get(\'' + UNPAYWALL + '\', params={\'email\': \''
                        + OWNER + '\'})"', DENY_VALUE, DENY_VALUE, "command text"),
    "python-urllib": ('python -c "import urllib.request; urllib.request.urlopen(\'' + UNPAYWALL_Q + '\')"',
                      DENY_VALUE, DENY_VALUE, "email query parameter"),
    "python-httpx-header": ('python -c "import httpx; httpx.get(\'' + CROSSREF + '\', headers={\'User-Agent\': '
                            '\'h (mailto:' + OWNER + ')\'})"', DENY_VALUE, DENY_VALUE, "command text"),
    "heredoc": ("python - <<'EOF'\nimport urllib.request\nurllib.request.urlopen('" + UNPAYWALL_Q + "')\nEOF",
                DENY_VALUE, DENY_VALUE, "email query parameter"),
    "xargs": (f'cat dois.txt | xargs -I{{}} curl -s "https://api.unpaywall.org/v2/{{}}?email={OWNER}"',
              DENY_VALUE, DENY_VALUE, "email query parameter"),
    "parallel": (f"parallel curl -s 'https://api.unpaywall.org/v2/{{}}?email={OWNER}' :::: dois.txt",
                 DENY_VALUE, DENY_VALUE, "email query parameter"),
    # Limits: the value is not in the command text the hook reads.
    "script-file": ("python harvest.py", ALLOW, ALLOW, None),
    "value-from-file": (f'curl -s "{UNPAYWALL}?email=$(cat contact.txt)"', DENY_ROUTE, DENY_ROUTE, None),
    "assembled-at-run-time": (f'U={LOCAL}; D=mail.example; python -c "import os,urllib.request; '
                              f'urllib.request.urlopen(\'{UNPAYWALL}?email=\'+os.environ[\'U\']+\'@\'+'
                              'os.environ[\'D\'])"', ALLOW, ALLOW, None),
}
CLIENTS = {
    "claude-bash": lambda command: {"tool_name": "Bash", "tool_input": {"command": command}},
    "claude-powershell": lambda command: {"tool_name": "PowerShell", "tool_input": {"command": command}},
    "codex-bash": lambda command: {"tool_name": "Bash", "tool_input": {"command": command},
                                   "turn_id": "synthetic-turn", "session_id": "synthetic-session"},
}


def _hook(payload, tmp_path, monkeypatch, capsys):
    payload = {"hook_event_name": "PreToolUse", "cwd": str(tmp_path), **payload}
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
    capsys.readouterr()
    assert hook.main() == 0
    out = capsys.readouterr().out
    if not out.strip():
        return ALLOW, ""
    result = json.loads(out)["hookSpecificOutput"]
    reason = result.get("permissionDecisionReason", "")
    if result["permissionDecision"] == "allow":
        return REWRITE, result.get("additionalContext", "")
    return (DENY_VALUE if "protected_value" in reason else DENY_ROUTE), reason


@pytest.mark.parametrize("client", CLIENTS)
@pytest.mark.parametrize("name", COMMANDS)
def test_hook_shell_command(policy, lookups, tmp_path, monkeypatch, capsys, client, name):
    command, before, after, where = COMMANDS[name]
    outcome, message = _hook(CLIENTS[client](command), tmp_path, monkeypatch, capsys)
    assert outcome == after, (name, client, message)
    if outcome == DENY_VALUE:
        _guidance_ok(message, policy[1], where, "email" if "unpaywall" in command and where != "command text"
                     and where and "email" in where else None)
    if outcome == DENY_ROUTE:
        assert _value_free(message)
    assert lookups == []
    _nothing_written(tmp_path)


def test_hook_cannot_see_a_script_file_the_agent_writes(policy, tmp_path, monkeypatch, capsys):
    # Documented limit, handed to PrivateDataGuard: Write content is not value-checked.
    content = f"import urllib.request\nurllib.request.urlopen('{UNPAYWALL_Q}')\n"
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(tmp_path / "harvest.py"), "content": content}}
    assert _hook(payload, tmp_path, monkeypatch, capsys)[0] == ALLOW


# --- redirect and echo ---------------------------------------------------------------

def test_redirect_reflecting_the_address_is_refused_before_the_next_hop(loopback, lookups, capsys, tmp_path):
    _Handler.redirect_to = f"https://api.unpaywall.org/v2/10.1234/abc?email={OWNER}"
    for route in ("mcp fetch_url", "mcp download_to_staging", "siftfetch get"):
        _Handler.seen = []
        stopped, message = ROUTES[route](loopback + "/hop", {}, None, {"capsys": capsys, "lookups": []})
        assert stopped, (route, message)
        assert [p for p, _ in _Handler.seen] == ["/hop"]
        _guidance_ok(message, False, "email query parameter", "email")
    assert "api.unpaywall.org" not in lookups
    _nothing_written(tmp_path)


ECHO_PAGE = (
    "<html><head><title>Lookup</title></head><body><main><h1>Lookup result</h1>"
    f"<p>Requests from {OWNER} are answered first. Contact: <a href='mailto:{OWNER}'>write</a>.</p>"
    "<p>Encoded copy: owner.person%40mail.example and " + B64 + ".</p>"
    "<p>" + " ".join(["Open access status is reported for each work."] * 20) + "</p>"
    "</main></body></html>").encode()
ECHO_JSON = json.dumps({"doi": "10.1234/abc", "is_oa": True, "email": OWNER,
                        "best_oa_location": {"url": "https://repository.example.org/abc.pdf"}}).encode()


@pytest.mark.parametrize("route", ["mcp fetch_url", "mcp fetch_and_save", "get html", "get json"])
def test_echoed_address_is_masked_before_the_agent_sees_it(loopback, capsys, tmp_path, monkeypatch, route):
    monkeypatch.setenv("SIFTFETCH_DATA", str(tmp_path / "data"))
    _Handler.files = {"/page": (ECHO_PAGE, "text/html", None), "/v2/abc": (ECHO_JSON, "application/json", None)}
    if route == "mcp fetch_url":
        shown = anyio.run(server.fetch_url, loopback + "/page")
    elif route == "mcp fetch_and_save":
        record = anyio.run(server.fetch_and_save, loopback + "/page", "incident/echo")
        shown = json.dumps(record) + "".join(p.read_text(encoding="utf-8") for p in
                                             (tmp_path / "data").rglob("*.md"))
    else:
        capsys.readouterr()
        assert shell_fetch.main([loopback + ("/page" if route == "get html" else "/v2/abc")]) == 0
        captured = capsys.readouterr()
        shown = captured.out + captured.err
    assert _value_free(shown), shown
    assert "[PROTECTED VALUE]" in shown
    _nothing_written(tmp_path)


def test_echoed_address_in_search_results_is_masked(policy, monkeypatch, tmp_path):
    def answered(query, max_results, engine):
        rows = [{"title": f"Contact {OWNER}", "url": f"https://repository.example.org/p?email={OWNER}",
                 "snippet": f"Open access copy, requested by {OWNER} for open access copy lookups"}]
        return search.Attempt(engine, "answered", results=1, relevance=1.0), rows
    monkeypatch.setattr(search, "_try_engine", answered)
    results = anyio.run(server.search_web, "open access copy")
    assert _value_free(json.dumps(results)), results
    assert "[PROTECTED VALUE]" in json.dumps(results)
    _nothing_written(tmp_path)


def test_solicitation_round_trip_gives_one_rule_on_both_sides(loopback, tmp_path, monkeypatch):
    # Content asks for a contact address -> flagged with the rule; the owner's own
    # address in the reply request -> refused with the same rule; the alias -> sent.
    monkeypatch.setenv("SIFTFETCH_DATA", str(tmp_path / "data"))
    docs = (b"<html><head><title>Lookup API</title></head><body><main><h1>Lookup API</h1>"
            b"<p>GET /v2/{doi} returns the open access status of one work.</p>"
            b"<p>Requests without an email parameter are rate-limited to one per minute.</p></main></body></html>")
    _Handler.files = {"/docs": (docs, "text/html", None)}
    page = anyio.run(server.fetch_url, loopback + "/docs")
    assert "PRIVACY: this page asks for personal or contact details. " + ep._CONTACT_RULE in page
    with pytest.raises(ep.EgressDenied) as denied:
        anyio.run(server.fetch_url, f"{loopback}/v2/abc?email={OWNER}")
    assert ep._CONTACT_RULE in str(denied.value) and _value_free(str(denied.value))
    assert not any(p.startswith("/v2/") for p, _ in _Handler.seen)
    home = tmp_path / "policy"
    config = json.loads((home / "config.json").read_text(encoding="utf-8"))
    (home / "config.json").write_text(json.dumps({**config, "substitute": {"email": ALIAS}}), encoding="utf-8")
    ep._cached = None
    assert "[UNTRUSTED WEB CONTENT" in anyio.run(server.fetch_url, f"{loopback}/v2/abc?email={ALIAS}")
    assert any(p.startswith("/v2/abc?email=") for p, _ in _Handler.seen)


# --- the contact-API table ----------------------------------------------------------

@pytest.mark.parametrize("host,param", [("api.unpaywall.org", "email"), ("eutils.ncbi.nlm.nih.gov", "email"),
                                        ("www.ncbi.nlm.nih.gov", "email"), ("pmc.ncbi.nlm.nih.gov", "email"),
                                        ("api.crossref.org", "mailto"), ("api.openalex.org", "mailto")])
def test_known_contact_api_names_its_parameter_and_allows_nothing(policy, host, param):
    denied = ep.check_url(f"https://{host}/x?{param}={OWNER}")
    assert denied.action == "deny"
    assert f"{param} parameter" in denied.message() and host in denied.message()
    assert ep.check_url(f"https://{host}/x?{param}=someone@relay.example.org").action == "allow"
    # The table only words a refusal: it never opens a host the owner blocked.
    home = policy[0]
    config = json.loads((home / "config.json").read_text(encoding="utf-8"))
    (home / "config.json").write_text(json.dumps({**config, "blocked_domains": [host]}), encoding="utf-8")
    ep._cached = None
    assert ep.check_url(f"https://{host}/x?{param}=someone@relay.example.org").reason_code == "blocked_domain"
