"""Live test against production in demo mode (no key). Skip with BREACHSPIDER_SKIP_LIVE=1."""

import os

import pytest

from breachspider_mcp.api import API
from breachspider_mcp.server import build_server
from conftest import call

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("BREACHSPIDER_SKIP_LIVE") == "1", reason="live tests disabled"),
]

EDS = {"vendor": "Moxa", "product": "EDS-518A", "version": "V3.5", "asset_id": "eds-1"}


@pytest.fixture(scope="module")
def server():
    return build_server(API(api_key=""))


def test_live_moxa_eds518a(server):
    err, out = call(server, "correlate_devices", {"assets": [EDS]})
    assert not err, out
    assert out["mode"] == "demo mode: public example access only"
    r = out["results"][0]
    assert r["resolution"]["status"] == "resolved" and r["resolution"]["product"] == "EDS-518A"
    # 6 since Moxa's own advisory statements were added on 2026-12-18 (MPSA-258261, MPSA-258681, MPSA-257421)
    assert r["total"] == 6 and len(r["findings"]) == 6 and r["has_more"] is False
    for f in r["findings"]:
        assert f["fix"]["action"] and f["affected_range"]["source"]
    by = {f["cve_id"]: f for f in r["findings"]}
    for c in ("CVE-2024-9137", "CVE-2024-9404", "CVE-2024-7695"):
        assert "3.11.2" in by[c]["fix"]["action"] and by[c]["fix"]["document"] == "MPSA-241156"
    plan = r["fix_plan"]["to_clear_all_fixable"]
    assert "3.11.2" in plan["fix"] and plan["remaining_total"] == 1
    left = plan["remaining"][0]
    assert left["cve_id"] == "CVE-2020-11868" and left["options"][0]["kind"] == "later_release"
    assert "3.13" in left["options"][0]["action"] and left["options"][0]["document"] == "MPSA-258681"
    first = by["CVE-2024-9137"]
    assert any(g.get("source_document") == "MPSA-241156" and g.get("fixed_versions", {}).get("EDS-518A Series") == "3.11.2"
               for g in first["advisory_guidance"])
    server.live_hash = r["result_hash"]
    server.live_status = (r["status_hash"], r["status_facts"])


def test_live_check_changes(server):
    h = getattr(server, "live_hash", None)
    if not h:
        pytest.skip("needs the correlate result")
    err, out = call(server, "check_changes", {"assets": [dict(EDS, result_hash=h)]})
    assert not err, out
    assert out["changed"] == [] and out["results"][0]["current_hash"] == h
    sh, facts = server.live_status
    err, out = call(server, "check_changes", {"assets": [dict(EDS, result_hash=h, status_hash=sh, status_facts=facts)]})
    assert not err, out
    assert out["status_changed"] == [] and out["results"][0]["current_status_hash"] == sh


def test_live_fix_plan(server):
    err, out = call(server, "get_fix_plan", {"asset": EDS})
    assert not err, out
    g = [g for g in out["fix_groups"] if "3.11.2" in (g.get("fix") or "")]
    assert len(g) == 1 and g[0]["counts"]["total"] == 3
    assert sum(x["counts"]["total"] for x in out["fix_groups"]) == 6


def test_live_lookup_cve(server):
    err, out = call(server, "lookup_cve", {"cve_id": "CVE-2024-9137"})
    assert not err, out
    assert out["cve_id"] == "CVE-2024-9137" and out["mode"] == "demo mode: public example access only"
