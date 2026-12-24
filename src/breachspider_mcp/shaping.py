"""Trim API responses to what an agent needs, in house style.

House style for all text this module writes: no dashes, no exclamation marks, "known-exploited" rather than the
short catalog name, and never the word the style guide rules out (we say "fix"). Text quoted from vendor
advisories is passed through as the vendor wrote it, capped in length.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .warning_codes import warning_text

MAX_TEXT = 300
MAX_GUIDANCE = 3
MAX_ADVISORIES = 3
MAX_CANDIDATES = 3


def cap(text: Any, limit: int = MAX_TEXT) -> Optional[str]:
    if text is None:
        return None
    s = " ".join(str(text).split())
    if len(s) <= limit:
        return s
    return s[: limit - 3].rstrip() + "..."


def _drop_empty(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, [], {}, "")}


# ---------------------------------------------------------------- findings

def _range_text(r: Dict[str, Any]) -> Optional[str]:
    if not r:
        return None
    start, end = r.get("version_start"), r.get("version_end")
    if not r.get("is_range"):
        v = r.get("cpe_version")
        if v in (None, "*", "-", ""):
            return "all versions (no version bound published)"
        return f"exactly {v}"
    lo = f"{start} ({'inclusive' if r.get('version_start_inclusive') else 'exclusive'})" if start else None
    hi = f"{end} ({'inclusive' if r.get('version_end_inclusive') else 'exclusive'})" if end else None
    if lo and hi:
        return f"from {lo} up to {hi}"
    if hi:
        return f"up to {hi}"
    if lo:
        return f"from {lo} onward"
    return "all versions (no version bound published)"


def _range_source(src: Any) -> Dict[str, Any]:
    if isinstance(src, dict) and src.get("document"):
        return _drop_empty({"type": src.get("type"), "document": src.get("document"), "url": src.get("url")})
    # Rows with no per row provenance come from the NVD CPE configuration for the CVE.
    return {"type": "nvd", "document": "NVD CPE configuration"}


def affected_range(r: Dict[str, Any]) -> Dict[str, Any]:
    return _drop_empty({"versions": _range_text(r or {}), "source": _range_source((r or {}).get("source"))})


def _guidance(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out, seen = [], set()
    for g in items or []:
        key = (g.get("category"), g.get("url") or g.get("source_url"))
        if key in seen:
            continue
        seen.add(key)
        if len(out) == MAX_GUIDANCE:
            break
        out.append(_drop_empty({
            "category": g.get("category"),
            "details": cap(g.get("details")),
            "fixed_versions": g.get("fixed_versions"),
            "source_document": g.get("source_document"),
            "url": g.get("url") or g.get("source_url"),
        }))
    return out


def _vendor_advisories(refs: Dict[str, Any]) -> List[str]:
    return [a.get("url") for a in (refs or {}).get("vendor_advisories") or [] if a.get("url")][:MAX_ADVISORIES]


def _cisa(refs: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_drop_empty({"advisory_id": a.get("advisory_id"), "url": a.get("url")})
            for a in (refs or {}).get("cisa_ics_advisories") or []][:MAX_ADVISORIES]


def _epss(scoring: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    e = (scoring or {}).get("epss") or {}
    if e.get("score") is None:
        return None
    return _drop_empty({"score": e.get("score"), "percentile": e.get("percentile")})


def finding(c: Dict[str, Any]) -> Dict[str, Any]:
    scoring = c.get("scoring") or {}
    cvss = scoring.get("cvss") or {}
    expl = c.get("exploitation") or {}
    fix = c.get("fix") or {}
    refs = c.get("references") or {}
    return _drop_empty({
        "cve_id": c.get("cve_id"),
        "priority_rank": c.get("priority_rank"),
        "priority_reason": c.get("priority_reason"),
        "match_tier": c.get("match_tier"),
        "applicability": c.get("applicability"),
        "applicability_reason": cap(c.get("applicability_reason")),
        "severity": cvss.get("severity"),
        "cvss": cvss.get("score"),
        "known_exploited": bool(expl.get("kev_flagged")),
        "known_exploited_since": expl.get("kev_added_at"),
        "exploit_available": bool(expl.get("has_public_exploit") or expl.get("poc_available")) or None,
        "epss": _epss(scoring),
        "fix": _drop_empty({
            "available": bool(fix.get("available")),
            "action": fix.get("action"),
            "source": fix.get("source"),
            "document": fix.get("document"),
            "derived_from_range": True if fix.get("derived") else None,
            "class": c.get("remediation_class"),
        }),
        "affected_range": affected_range(c.get("affected_range") or {}),
        "advisory_guidance": _guidance(c.get("advisory_guidance") or []),
        "vendor_advisories": _vendor_advisories(refs),
        "cisa_ics_advisories": _cisa(refs),
        "unsupported_when_assigned": _uwa(c.get("unsupported_when_assigned")),
    })


def _uwa(flag: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The CVE record's 'unsupported when assigned' tag, attributed to whoever set it (often a third party)."""
    if not flag:
        return None
    return _drop_empty({"assigner": flag.get("assigner"), "text": cap(flag.get("text"), 300),
                        "source_url": flag.get("source_url")})


# ---------------------------------------------------------------- lifecycle and firmware currency

MAX_SECURITY_NOTES = 5


def lifecycle(blk: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The device's end-of-life / end-of-support answer, as the API words it, with its sources."""
    if not blk:
        return None
    eos = blk.get("end_of_support") or {}
    facts = blk.get("facts") or {}
    sale = facts.get("end_of_sale") or {}
    rep = facts.get("replacement") or {}
    lb = eos.get("listed_by") or {}
    return _drop_empty({
        "end_of_support": eos.get("answer"),
        "date": eos.get("date"),
        "reason": eos.get("reason"),
        "text": cap(eos.get("text"), 400),
        "support_status": blk.get("support_status"),
        "support_text": cap(blk.get("support_text"), 300),
        "source_url": eos.get("source_url") or (eos.get("pages_checked") or [None])[0],
        # 0.1.6: "Not publicly available" / "under review" answers name the vendor pages that were read
        "pages_checked": (eos.get("pages_checked") or [])[:5] or None,
        "checked_on": eos.get("checked_on"),
        "listed_by": _drop_empty({"name": lb.get("name"), "url": lb.get("url"), "cites_url": lb.get("cites_url"),
                                  "attribution": lb.get("attribution")}) or None,
        "end_of_sale": _drop_empty({"status": sale.get("status"), "date": sale.get("date"),
                                    "vendor_term": sale.get("native_term"), "source_url": sale.get("source_url")}) or None,
        "replacement": rep.get("products") or None,
        "editions": len(blk.get("editions") or []) or None,
        "matched_part_number": (blk.get("matched_catalog_item") or {}).get("model"),
        "as_of": blk.get("as_of"),
    })


def firmware(blk: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Firmware currency: is the device on the vendor's latest listed release, and what security notes it misses."""
    if not blk:
        return None
    notes = blk.get("security_notes") or []
    return _drop_empty({
        "status": blk.get("status"),
        "reason": blk.get("reason"),
        "text": cap(blk.get("text"), 300),
        "latest_version": blk.get("latest_version"),
        "latest_release_date": blk.get("latest_release_date"),
        "releases_behind": blk.get("releases_behind"),
        "release_notes_url": blk.get("release_notes_url"),
        "security_notes_total": len(notes) or None,
        "security_notes": [_drop_empty({"version": n.get("version"), "release_date": n.get("release_date"),
                                        "quote": cap(n.get("quote"), 200), "cve_ids": n.get("cve_ids") or None})
                           for n in notes[:MAX_SECURITY_NOTES]] or None,
    })


def lifecycle_summary(summary: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    lc, fw, fl = summary.get("lifecycle"), summary.get("firmware_currency"), summary.get("unsupported_when_assigned")
    if not (lc or fw or fl):
        return None
    return _drop_empty({
        "lifecycle_by_support_status": (lc or {}).get("by_support_status"),
        "unsupported_devices": (lc or {}).get("unsupported") or None,
        "firmware": _drop_empty({k: (fw or {}).get(k) for k in ("current", "behind", "behind_with_security_notes", "unknown")}) or None,
        "firmware_ranked": ((fw or {}).get("ranked") or [])[:10] or None,
        "cves_unsupported_when_assigned": (fl or {}).get("cves_flagged"),
        "notices": [n for n in ((lc or {}).get("notice"), (fw or {}).get("notice")) if n] or None,
    })


# ---------------------------------------------------------------- per asset

def resolution(res: Dict[str, Any]) -> Dict[str, Any]:
    return _drop_empty({
        "status": res.get("status"),
        "vendor": (res.get("vendor") or {}).get("name"),
        "product": (res.get("product") or {}).get("name"),
        "confidence": res.get("confidence"),
        "confidence_band": res.get("confidence_band"),
    })


def _candidates(cands: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for c in (cands or [])[:MAX_CANDIDATES]:
        vendor = c.get("vendor")
        product = c.get("product")
        out.append(_drop_empty({
            "vendor": vendor.get("name") if isinstance(vendor, dict) else vendor,
            "product": product.get("name") if isinstance(product, dict) else (product or c.get("name")),
            "confidence": c.get("confidence"),
        }))
    return out


def assessment(status: Optional[str], coverage: Optional[str], total: Optional[int], needs_review: bool,
               filtered: bool, likely_not_affected: int = 0) -> str:
    """One honest sentence about what the result does and does not show. Never calls a result clean."""
    if status == "unresolved":
        msg = ("Not assessed: the device could not be matched to a catalog product, so no CVEs were checked. "
               "This is not a clean result. Check the vendor and product spelling against the inventory.")
    elif status == "ambiguous":
        msg = ("Ambiguous match: several catalog products fit. The findings may be incomplete or belong to a "
               "different model. Confirm the product before relying on them.")
    elif status == "resolved" and coverage is None:
        # Audit M2 (2026-11-02): resolved below the confidence gate, so no correlation ran.
        msg = ("Not assessed: the product match was too uncertain, so no CVEs were checked. This is not a clean "
               "result. Send the exact model or order number as the vendor names it.")
    elif coverage == "no_cpe_data":
        msg = ("The product was found but BreachSpider has no affected version data for it, so an empty list "
               "does not mean the device is free of CVEs.")
    elif coverage == "partial":
        msg = ("Partial coverage: some affected version data for this product is missing, so the findings may "
               "be incomplete. Do not treat missing CVEs as absent.")
    elif total == 0 and filtered:
        msg = "No CVEs matched the filters. Other CVEs may still apply; rerun without filters to see them."
    elif total == 0:
        msg = ("No CVEs matched this version in BreachSpider's published data. That is not proof the device "
               "is free of vulnerabilities, only that none are known for this product and version.")
    else:
        lna = min(likely_not_affected or 0, total)
        if lna and not filtered:
            # Retest N3 (2026-11-02): likely-not-affected CVEs are listed, not open; the headline says so.
            apply_n = total
            apply_n -= lna
            msg = (f"{apply_n} CVE{'' if apply_n == 1 else 's'} apply; {lna} more listed as likely not "
                   f"affected (vendor-stated fix or affected range below this version; confirm in the advisory).")
        else:
            msg = f"{total} CVE{'' if total == 1 else 's'} matched."
    if needs_review:
        msg += " Flagged needs_review: confirm the match before acting on it."
    return msg


def fix_groups(groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [_drop_empty({
        "rank": g.get("group_rank"),
        "fix": g.get("fix"),
        "fix_type": g.get("fix_type"),
        "source": g.get("source"),
        "derived_from_range": True if g.get("derived") else None,
        "cve_ids": g.get("cve_ids"),
        "counts": g.get("counts"),
        "highest_score": g.get("highest_score"),
    }) for g in groups or []]


REMAINING_MAX = 100


def fix_plan(plan: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    plan = plan or {}

    def step(s):
        if not s:
            return None
        rem = s.get("remaining") or []
        nc = s.get("not_cleared") or []
        return _drop_empty({"fix": s.get("fix"), "source": s.get("source"),
                            "derived_from_range": True if s.get("derived") else None,
                            # fix plan check 2026-12-24: what the plan covers and what is left, said the same way as
                            # the API. complete is scoped: known_exploited means only those; device_clear means none.
                            "scope": s.get("scope"), "label": s.get("label"),
                            "clears": s.get("clears"), "note": cap(s.get("note")),
                            # what stays open at the named version: an agent must never call it fully fixed
                            "target": s.get("target"), "complete": s.get("complete"), "device_clear": s.get("device_clear"),
                            "projection": s.get("projection"),
                            "not_cleared": nc[:REMAINING_MAX],
                            "not_cleared_total": len(nc) if len(nc) > REMAINING_MAX else None,
                            # every CVE still open at the target, why, and its other ways out (later release,
                            # workaround, mitigation, patch, or none on file). Listed in full up to the cap; the total
                            # is always given, so a clipped list is never read as the whole.
                            "remaining": [_drop_empty({"cve_id": x.get("cve_id"), "known_exploited": x.get("known_exploited"),
                                                       "at_target": x.get("at_target"), "why_open": x.get("why_open"),
                                                       "options": [_drop_empty({k: (cap(v) if k == "action" else v) for k, v in o.items()})
                                                                   for o in x.get("options") or []]})
                                          for x in rem[:REMAINING_MAX]],
                            "remaining_total": len(rem) if rem else None,
                            "remaining_clipped": True if len(rem) > REMAINING_MAX else None,
                            "then": s.get("then"), "then_note": cap(s.get("then_note"))})

    out = {
        "to_clear_known_exploited": step(plan.get("to_clear_known_exploited")),
        "to_clear_all_fixable": step(plan.get("to_clear_all_fixable")),
    }
    ke = plan.get("known_exploited")
    if ke:
        # Audit H1 (2026-11-02): how much of the known-exploited set the plan really clears.
        out["known_exploited"] = _drop_empty({k: ke.get(k) for k in ("total", "confirmed_for_version",
                                              "cleared_by_plan", "without_fix")} | {"note": cap(ke.get("note"))})
    return out


def asset_result(r: Dict[str, Any], filtered: bool) -> Dict[str, Any]:
    res = r.get("resolution") or {}
    page = r.get("cves_page") or {}
    cves = r.get("cves") or []
    total = page.get("total", len(cves))
    status, coverage = res.get("status"), res.get("coverage")
    needs_review = bool(r.get("needs_review"))
    out = {
        "asset_id": r.get("asset_id"),
        "resolution": resolution(res),
        "coverage": coverage,
        "assessment": assessment(status, coverage, total, needs_review, filtered, len(next(
            (w.get("cve_ids") or [] for w in r.get("warnings") or []
             if isinstance(w, dict) and w.get("code") == "LIKELY_NOT_AFFECTED"), []))),
        "needs_review": needs_review,
        "warnings": [cap(warning_text(w), 200) for w in r.get("warnings") or []],
        "result_hash": r.get("result_hash"),
        "status_hash": r.get("status_hash"),
        "status_facts": r.get("status_facts"),
        "total": total,
        "applicability_counts": r.get("applicability_counts"),
        "source_conflicts": [x for w in r.get("warnings") or [] if isinstance(w, dict)
                             for x in (w.get("conflicts") or [])][:20],
        "page": page.get("page") or 1,
        "has_more": bool(page.get("has_more")),
        "fix_plan": fix_plan(r.get("fix_plan")),
        "findings": [finding(c) for c in cves],
    }
    lna = next((w.get("cve_ids") for w in r.get("warnings") or [] if isinstance(w, dict)
                and w.get("code") == "LIKELY_NOT_AFFECTED"), None)
    if lna:
        # Retest issue 3 (2026-11-02): these sort last and are often past max_findings; name them in the header.
        out["likely_not_affected"] = [cap(str(x), 40) for x in lna[:100]]
    not_assessed = status == "resolved" and coverage is None
    lc, fw = (None, None) if not_assessed else (lifecycle(r.get("lifecycle")), firmware(r.get("firmware_currency")))
    if lc:
        out["lifecycle"] = lc
    if fw:
        out["firmware"] = fw
    if filtered and page.get("total_unfiltered") is not None:
        out["total_unfiltered"] = page.get("total_unfiltered")
    if out["has_more"] and total:
        # Finding 5 (2026-11-02): say plainly that the list is cut short, so it is never read as the whole picture.
        out["findings_note"] = (f"Showing {len(out['findings'])} of {total} findings by priority (page {out['page']}). The fix "
                                f"plan covers all {total}; call again with page={out['page'] + 1} and the same max_findings for the rest.")
    if status == "ambiguous":
        out["candidates"] = _candidates(r.get("candidates") or [])
    if coverage is None:
        out.pop("coverage")
    for k in ("applicability_counts", "source_conflicts"):
        if not out[k]:
            out.pop(k)
    return out


# ---------------------------------------------------------------- CVE record

VARIES_BY_PRODUCT_NOTE = ("Fixed versions differ by product. Use correlate_devices with the device's vendor, product "
                          "and version for the exact fix that applies to it.")
SINGLE_PRODUCT_NOTE = ("Fixed in {version} for {product}. Fixes for other affected products, if any, are in the "
                       "vendor advisories; use correlate_devices to confirm for your product.")


def _fix_note(patch: Dict[str, Any]) -> Optional[str]:
    # The API's note names its REST endpoint; agents call the correlate_devices tool instead.
    if patch.get("status") == "varies_by_product":
        one = patch.get("fixed_in") or {}
        if one.get("product") and one.get("version"):
            return SINGLE_PRODUCT_NOTE.format(product=cap(one["product"], 120), version=cap(one["version"], 40))
        return VARIES_BY_PRODUCT_NOTE
    return cap(patch.get("note"))


def cve_record(d: Dict[str, Any]) -> Dict[str, Any]:
    scoring = d.get("scoring") or {}
    cvss = scoring.get("cvss") or {}
    expl = d.get("exploitation") or {}
    patch = d.get("patch") or {}
    refs = d.get("references") or {}
    affected = d.get("affected") or {}
    temporal = d.get("temporal") or {}
    cls = d.get("classification") or {}
    return _drop_empty({
        "cve_id": d.get("cve_id"),
        "description": cap(d.get("description") or d.get("title")),
        "severity": cvss.get("severity"),
        "cvss": _drop_empty({"score": cvss.get("score"), "vector": cvss.get("vector"),
                             "version": cvss.get("version")}),
        "known_exploited": bool(expl.get("kev_flagged")),
        "known_exploited_since": expl.get("kev_added_at"),
        "exploit_available": bool(expl.get("has_public_exploit") or expl.get("poc_available")),
        "epss": _epss(scoring),
        "vendors": (affected.get("vendors") or [])[:5],
        "products": (affected.get("products") or [])[:5],
        # Audit L5 (2026-11-02): say when the lists are cut, so five names never read as the whole set.
        "vendors_total": len(affected.get("vendors") or []) if len(affected.get("vendors") or []) > 5 else None,
        "products_total": len(affected.get("products") or []) if len(affected.get("products") or []) > 5 else None,
        "cwes": [f"CWE-{c.get('id')}" for c in cls.get("cwes") or [] if c.get("id") is not None],
        "fix": _drop_empty({"status": patch.get("status"), "available": patch.get("patch_available"),
                            "version": patch.get("patch_version"), "url": patch.get("patch_url"),
                            "notes": cap(patch.get("patch_notes")), "note": _fix_note(patch)}),
        "published": temporal.get("published_at"),
        "modified": temporal.get("modified_at"),
        "vendor_advisories": [_drop_empty({"url": a.get("url"), "title": cap(a.get("title"), 120),
                                           "source": a.get("source")})
                              for a in refs.get("vendor_advisories") or []][:MAX_ADVISORIES],
        "cisa_ics_advisories": _cisa(refs),
        "links": _drop_empty({"breachspider": refs.get("breachspider_url"), "nvd": refs.get("nvd_url"),
                              "cve_org": refs.get("cve_org_url")}),
        "note": "Device specific findings (affected range for a given version, fix plan) come from correlate_devices.",
    })


# ------------------------------------------------------------ check_windows_host (stateless API v2)

MAX_GROUP_IDS = 10


def windows_assessment(h: Dict[str, Any]) -> str:
    """One honest sentence per Windows host. Never calls a host clean unless it resolved to a Microsoft build and
    has no open or needs review CVEs, and even then says what that means."""
    counts = h.get("counts") or {}
    open_, review, cleared = counts.get("confirmed_open", 0), counts.get("needs_review", 0), counts.get("cleared", 0)
    if not h.get("patch_resolved"):
        why = ", ".join(h.get("labels") or []) or "not resolved to a Microsoft build"
        msg = (f"Not assessed at patch level ({why}). No per-CVE decision was made for this host, so this is not "
               f"a clean result. Send the full os_build including the revision number, the edition_id and, for "
               f"servers, the installation_type.")
    elif open_ or review:
        parts = []
        if open_:
            parts.append(f"{open_} CVE{'' if open_ == 1 else 's'} confirmed open")
        if review:
            parts.append(f"{review} need{'s' if review == 1 else ''} review (Microsoft's data does not decide them for "
                         f"this build; confirm before treating them as open or fixed)")
        msg = "; ".join(parts) + f". {cleared} already fixed on this host."
    else:
        msg = (f"No open or needs review CVEs for this build in Microsoft's data ({cleared} cleared). This covers "
               f"Microsoft's published Windows CVEs for this exact build, not third party software on the host.")
    if h.get("end_of_life"):
        msg += " This Windows version is end of life: fixes after end of support need Extended Security Updates."
    return msg


def windows_finding(c: Dict[str, Any]) -> Dict[str, Any]:
    fx = c.get("fix") or {}
    return _drop_empty({
        "cve_id": c.get("cve_id"),
        "status": c.get("status"),
        "known_exploited": c.get("known_exploited"),
        "severity": c.get("severity"),
        "fixed_build": c.get("fixed_build"),
        "kb": c.get("kb"),
        "fix": fx.get("action"),
        "microsoft_source": c.get("source"),
        "note": cap(c.get("note")),
        "why_this_rank": cap(c.get("priority_reason")),
    })


def windows_fix_groups(groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for g in groups or []:
        ids = g.get("cve_ids") or []
        out.append(_drop_empty({
            "fix": g.get("fix"), "fix_type": g.get("fix_type"), "source": g.get("source"),
            "cve_count": len(ids), "cve_ids": ids[:MAX_GROUP_IDS],
            "more_cve_ids": len(ids) - MAX_GROUP_IDS if len(ids) > MAX_GROUP_IDS else None,
            "counts": g.get("counts"),
        }))
    return out


def windows_host_result(h: Dict[str, Any]) -> Dict[str, Any]:
    page = h.get("cves_page") or {}
    cves = h.get("cves") or []
    return _drop_empty({
        "asset_id": h.get("asset_id"),
        "microsoft_product": h.get("microsoft_product"),
        "candidate_products": h.get("candidate_products"),
        "patch_resolved": bool(h.get("patch_resolved")),
        "end_of_life": bool(h.get("end_of_life")) or None,
        "labels": h.get("labels") or None,
        "assessment": windows_assessment(h),
        "counts": h.get("counts"),
        "latest_update": h.get("servicing"),
        "page": page.get("page") or 1,
        "has_more": bool(page.get("has_more")),
        "findings_shown": len(cves),
        "findings_total": page.get("total", len(cves)),
        "findings": [windows_finding(c) for c in cves],
        "fix_groups": windows_fix_groups(h.get("fix_groups") or []),
        "result_hash": h.get("result_hash"),
        "warnings": [cap(warning_text(w)) for w in h.get("warnings") or []] or None,
    })


def catalog_product(x: Dict[str, Any]) -> Dict[str, Any]:
    """One catalog search row; a folded "X Firmware" entry is shown as also_listed_as with its own CVE count."""
    out = {"product": cap(x.get("name"), 120), "cve_count": x.get("cve_count")}
    fw = x.get("firmware_entry") or None
    if fw:
        out["also_listed_as"] = {"product": cap(fw.get("name"), 120), "cve_count": fw.get("cve_count")}
    return out
