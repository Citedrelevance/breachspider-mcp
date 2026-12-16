"""check_sbom / read_sbom against responses recorded from the live API (2026-12-16), with the sample in
tests/fixtures/sample_sbom_cdx.json (CycloneDX 1.5: Moxa firmware, OpenSSL by CPE, BusyBox, one file entry)."""

import json
from pathlib import Path

import pytest
import responses

from conftest import BASE, TEST_KEY, call, fixture, list_tools

from breachspider_mcp.api import API
from breachspider_mcp.server import HOSTED_SBOM_MAX_BYTES, build_server

CONVERT = f"{BASE}/api/v1/assets/sbom-to-assets"
SBOM = f"{BASE}/api/v1/assets/correlate-sbom"
SAMPLE = Path(__file__).parent / "fixtures" / "sample_sbom_cdx.json"


@pytest.fixture
def hosted(mocked):
    return build_server(API(api_key=TEST_KEY, base_url=BASE), hosted=True)


def _mock_ok(mocked):
    mocked.add(responses.POST, CONVERT, json=fixture("sbom_convert.json"))
    mocked.add(responses.POST, SBOM, json=fixture("sbom_correlate.json"))


def test_check_sbom_from_path(keyed_server, mocked):
    _mock_ok(mocked)
    err, out = call(keyed_server, "check_sbom", {"sbom_path": str(SAMPLE)})
    assert not err, out
    sent = json.loads(mocked.calls[-1].request.body)
    assert sent["sbom"] == json.loads(SAMPLE.read_text())
    assert sent["options"]["include_capec"] is False and sent["options"]["cve_page_size"] == 25
    assert out["sbom"]["format"] == "CycloneDX" and out["sbom"]["unique_assets"] == 3
    assert [s["reason"] for s in out["sbom"]["skipped"]] == ["TYPE_NOT_ASSESSED"]
    assert out["assets_checked"] == 3
    for r in out["results"]:
        assert r["sbom_components"] and "assessment" in r and "result_hash" in r
    names = {c["name"] for r in out["results"] for c in r["sbom_components"]}
    assert names == {"EDS-518A", "openssl", "busybox"}


def test_check_sbom_from_json_object_and_text(keyed_server, mocked):
    doc = json.loads(SAMPLE.read_text())
    for arg in (doc, SAMPLE.read_text()):
        _mock_ok(mocked)
        err, out = call(keyed_server, "check_sbom", {"sbom_json": arg, "known_exploited_only": True})
        assert not err, out
        assert json.loads(mocked.calls[-1].request.body)["options"]["known_exploited_only"] is True


def test_read_sbom_uses_no_checks(keyed_server, mocked):
    mocked.add(responses.POST, CONVERT, json=fixture("sbom_convert.json"))
    err, out = call(keyed_server, "read_sbom", {"sbom_path": str(SAMPLE)})
    assert not err, out
    assert len(mocked.calls) == 1 and mocked.calls[0].request.url == CONVERT
    assert len(out["assets"]) == 3 and all(a["sbom_components"] for a in out["assets"])


def test_not_an_sbom_is_refused_and_nothing_sent(keyed_server, mocked, tmp_path):
    f = tmp_path / "notes.json"
    f.write_text(json.dumps({"password": "x", "hello": 1}))
    err, msg = call(keyed_server, "check_sbom", {"sbom_path": str(f)})
    assert err and "not a CycloneDX or SPDX" in msg and "Nothing was sent" in msg
    t = tmp_path / "id_rsa"
    t.write_text("-----BEGIN OPENSSH PRIVATE KEY-----")
    err, msg = call(keyed_server, "read_sbom", {"sbom_path": str(t)})
    assert err and "not valid JSON" in msg
    assert len(mocked.calls) == 0


@pytest.mark.parametrize("text", ["<bom xmlns='http://cyclonedx.org/schema/bom/1.5'/>", "SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0"])
def test_xml_and_tag_value_refused(keyed_server, mocked, text):
    err, msg = call(keyed_server, "check_sbom", {"sbom_json": text})
    assert err and "Convert it to JSON first" in msg and len(mocked.calls) == 0


def test_exactly_one_input(keyed_server, mocked):
    err, msg = call(keyed_server, "check_sbom", {})
    assert err and "exactly one" in msg
    err, msg = call(keyed_server, "check_sbom", {"sbom_path": str(SAMPLE), "sbom_json": {}})
    assert err and "exactly one" in msg
    err, msg = call(keyed_server, "check_sbom", {"sbom_path": "/no/such/file.json"})
    assert err and "No file at" in msg


def test_too_many_components_points_to_read_sbom(keyed_server, mocked):
    big = fixture("sbom_convert.json")
    big["data"]["unique_assets"] = 250
    mocked.add(responses.POST, CONVERT, json=big)
    err, msg = call(keyed_server, "check_sbom", {"sbom_path": str(SAMPLE)})
    assert err and "250 unique components" in msg and "read_sbom" in msg and '"action": "reduce_batch"' in msg.replace("'", '"')
    assert len(mocked.calls) == 1                          # never sent to correlate-sbom


def test_demo_mode_refuses(demo_server, mocked):
    err, msg = call(demo_server, "check_sbom", {"sbom_json": json.loads(SAMPLE.read_text())})
    assert err and "need an API key" in msg


def test_hosted_has_no_path_and_caps(hosted, mocked):
    tools = {t.name: t for t in list_tools(hosted)}
    assert "sbom_path" not in tools["check_sbom"].input_schema["properties"]
    assert "sbom_path" not in tools["read_sbom"].input_schema["properties"]
    big = fixture("sbom_convert.json")
    big["data"]["unique_assets"] = 26
    mocked.add(responses.POST, CONVERT, json=big)
    err, msg = call(hosted, "check_sbom", {"sbom_json": json.loads(SAMPLE.read_text())})
    assert err and "at most 25" in msg and "Python SDK" in msg


def test_hosted_size_cap(hosted, mocked):
    doc = json.loads(SAMPLE.read_text())
    doc["padding"] = "x" * (HOSTED_SBOM_MAX_BYTES + 1)
    err, msg = call(hosted, "check_sbom", {"sbom_json": json.dumps(doc)})
    assert err and "larger than 200 KB" in msg and len(mocked.calls) == 0


def test_hosted_check_works(hosted, mocked):
    _mock_ok(mocked)
    err, out = call(hosted, "check_sbom", {"sbom_json": json.loads(SAMPLE.read_text())})
    assert not err, out
    assert out["assets_checked"] == 3
