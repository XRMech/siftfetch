"""The suite's own guards: no live search through the search library's client, and
Python children that never see the owner's profile."""
import ast
import json
from pathlib import Path
import subprocess
import sys

import primp
import pytest
from ddgs import http_client

from siftfetch import search

TESTS = Path(__file__).resolve().parent
# Test files that start Python children which import siftfetch.
CHILD_PROCESS_FILES = ('test_sightings.py', 'test_site_cases.py', 'test_server.py')


# --- live search ------------------------------------------------------------------------------


@pytest.mark.parametrize('name', ['Client', 'AsyncClient', 'get', 'post', 'request'])
def test_should_block_the_search_client_when_called_directly(no_live_search, name):
    with pytest.raises(AssertionError, match='No live search in tests'):
        getattr(primp, name)('https://duckduckgo.com/html/?q=x')
    assert no_live_search == ['primp.' + name]
    no_live_search.clear()  # proved; the guard's teardown check would otherwise fail this test


def test_should_block_a_real_engine_built_by_the_search_library(no_live_search):
    # The same route search.py takes: DDGS builds the engine, the engine builds primp.Client.
    with pytest.raises(AssertionError, match='No live search in tests'):
        search.DDGS(timeout=1)._get_engines('text', 'duckduckgo')
    assert no_live_search == ['primp.Client']
    with pytest.raises(AssertionError, match='No live search in tests'):
        http_client.HttpClient.request(object(), 'GET', 'https://duckduckgo.com/')
    assert no_live_search == ['primp.Client', 'ddgs HttpClient.request']
    no_live_search.clear()


def test_should_leave_fake_engines_working(monkeypatch, tmp_path, no_live_search):
    policy = tmp_path / 'isolated-policy'
    policy.mkdir()
    (policy / 'identifiers.json').write_text('{"version": 1, "values": []}', encoding='utf-8')
    monkeypatch.setattr(search, '_cooling', {})
    rows = [{'title': 'Exponential backoff with jitter', 'href': 'https://docs.example/backoff',
             'body': 'Exponential backoff jitter explained.'}]
    monkeypatch.setattr(search, '_provider_results', lambda query, limit, engine: rows)
    found = search.search_web('exponential backoff jitter', 3, engines=('brave',))
    assert len(found) == 1 and found[0]['engines'] == ['brave']
    assert no_live_search == []


# --- child processes --------------------------------------------------------------------------


def test_child_processes_should_see_only_a_synthetic_profile(child_env):
    code = ("import json, os, pathlib\n"
            "from siftfetch import settings_source\n"
            "print(json.dumps({'home': str(pathlib.Path.home()), 'user': os.path.expanduser('~'),\n"
            "                  'suite': str(settings_source._home()), 'policy': os.environ['SIFTFETCH_HOME']}))\n")
    out = subprocess.run([sys.executable, '-c', code], env=child_env(), capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    seen = json.loads(out.stdout)
    profile = child_env.profile
    assert Path(seen['home']) == profile and Path(seen['user']) == profile
    assert Path(seen['suite']).is_relative_to(profile)
    assert Path(seen['policy']).is_relative_to(profile.parent)


def _child_calls(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                node.func.attr in ('run', 'Popen', 'call', 'check_call', 'check_output') and \
                isinstance(node.func.value, ast.Name) and node.func.value.id == 'subprocess':
            yield node


@pytest.mark.parametrize('name', CHILD_PROCESS_FILES)
def test_every_python_child_should_get_the_synthetic_profile(name):
    tree = ast.parse((TESTS / name).read_text(encoding='utf-8'))
    calls = list(_child_calls(tree))
    assert calls, name
    for call in calls:
        env = next((k.value for k in call.keywords if k.arg == 'env'), None)
        assert env is not None, f'{name}:{call.lineno} starts a child without env='
        assert 'child_env' in ast.unparse(env), f'{name}:{call.lineno} env does not come from child_env'
