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


def test_fix_plan_scope_and_remaining_pass_through():
    """Fix plan check 2026-12-24: scope, label, projection and every remaining CVE with its options reach the agent;
    a list past the cap says it is clipped and gives the total."""
    from breachspider_mcp import shaping
    rem = [{"cve_id": f"CVE-2026-{i}", "known_exploited": False, "at_target": "CONFIRMED_AFFECTED",
            "why_open": "the affected range includes 7.6.9",
            "options": [{"kind": "later_release", "action": "upgrade to 8.0.0", "source": "release_in_records",
                         "at_that_release": {"open_cves": 11, "known_exploited": 0, "verified": True}}]} for i in range(130)]
    plan = {"to_clear_known_exploited": {"fix": "upgrade to 7.2.14", "scope": "known_exploited", "complete": True,
                                         "device_clear": False, "label": "All known-exploited matches addressed at 7.2.14; 12 CVEs in total still match",
                                         "projection": {"verified": True, "no_longer_matched": 93, "still_matched": 12, "newly_matched": 0},
                                         "remaining": rem[:12], "not_cleared": []},
            "to_clear_all_fixable": {"fix": "upgrade to 7.6.9", "scope": "all", "complete": False, "device_clear": False,
                                     "remaining": rem, "not_cleared": [x["cve_id"] for x in rem], "then": None,
                                     "then_note": "No later release named in the records leaves fewer CVEs open"}}
    o = shaping.fix_plan(plan)
    k, a = o["to_clear_known_exploited"], o["to_clear_all_fixable"]
    assert k["scope"] == "known_exploited" and k["complete"] is True and k["device_clear"] is False and "12 CVEs" in k["label"]
    assert k["projection"]["still_matched"] == 12 and k["remaining_total"] == 12 and "remaining_clipped" not in k
    assert a["remaining_total"] == 130 and a["remaining_clipped"] is True and len(a["remaining"]) == 100
    assert a["not_cleared_total"] == 130 and len(a["not_cleared"]) == 100
    assert a["remaining"][0]["options"][0]["at_that_release"]["open_cves"] == 11 and a["then_note"]
