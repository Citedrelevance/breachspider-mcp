"""0.3.5 (final audits 2026-12-03): the decision survives the MCP projection."""
from breachspider_mcp import shaping


def test_decision_fields_reach_the_agent():
    r = {"asset_id": "a", "resolution": {"status": "resolved", "coverage": "covered"}, "needs_review": False,
         "applicability_counts": {"confirmed_affected": 1, "possibly_affected": 112, "likely_not_affected": 0},
         "cves_page": {"page": 2, "total": 113, "has_more": True},
         "warnings": [{"code": "SOURCE_CONFLICT_RESOLVED", "message": "m", "conflicts": [{"cve_id": "CVE-1", "kept": "x"}]}],
         "fix_plan": {"to_clear_all_fixable": {"fix": "upgrade to 2", "complete": False, "not_cleared": ["CVE-1"]}},
         "cves": [{"cve_id": "CVE-1", "applicability": "POSSIBLY_AFFECTED", "applicability_reason": "why",
                   "remediation_class": "NO_FIX", "fix": {"available": False}}]}
    o = shaping.asset_result(r, False)
    f = o["findings"][0]
    assert (f["applicability"], f["applicability_reason"], f["fix"]["class"]) == ("POSSIBLY_AFFECTED", "why", "NO_FIX")
    assert o["applicability_counts"]["possibly_affected"] == 112 and o["source_conflicts"][0]["cve_id"] == "CVE-1"
    assert o["page"] == 2 and "page=3" in o["findings_note"]
    step = o["fix_plan"]["to_clear_all_fixable"]
    assert step["complete"] is False and step["not_cleared"] == ["CVE-1"]
