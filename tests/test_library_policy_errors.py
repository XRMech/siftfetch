"""A policy that cannot load fails closed with the standard denial, before any request."""

import pytest

from siftfetch import egress_policy, tools
from siftfetch.egress_policy import EgressDenied


def test_should_deny_with_policy_unavailable_when_config_is_malformed(tmp_path, monkeypatch):
    home = tmp_path / "synthetic-policy"
    home.mkdir()
    (home / "identifiers.json").write_text('{"values": []}', encoding="utf-8")
    (home / "config.json").write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("SIFTFETCH_HOME", str(home))
    monkeypatch.setattr(egress_policy, "_cached", None)
    requests = []
    monkeypatch.setattr(tools, "fetch", lambda *args, **kwargs: requests.append(args))
    with pytest.raises(EgressDenied) as denied:
        tools.fetch_url_sync("https://docs.example/page")
    assert denied.value.decision.reason_code == "policy_unavailable"
    assert str(denied.value).startswith("Blocked by privacy policy (policy_unavailable")
    assert requests == []
