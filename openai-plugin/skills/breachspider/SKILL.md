---
name: breachspider
description: Check industrial (ICS/OT) and IT devices against the CVEs that affect their exact firmware version, with the vendor's fix and advisory. Use when the user asks whether a PLC, HMI, drive, switch, router, relay, controller or other device and firmware is vulnerable, which CVEs apply, what to upgrade to, whether a CVE is known exploited, or to re-check an inventory for changes. Not for network scanning or exploit development.
---


# BreachSpider device checks

BreachSpider matches a device (vendor, product, firmware version) to the CVEs that affect that exact version, with
the affected range, its source, the vendor's fix or mitigation, and the vendor advisory.

## Which tool

- One or a few devices: `correlate_devices`. Send vendor, product and version exactly as the inventory writes them
  (an order number such as 6ES7 214-1AG40-0XB0 also works). No CPE is needed. At most 25 devices per call.
- Repeat checks of devices you already have a `result_hash` for: `check_changes`. Send the `status_hash` and
  `status_facts` you kept too. Much cheaper.
- A fix plan for checked devices: `get_fix_plan`.
- One CVE: `lookup_cve`. Finding the catalog name of a product: `search_products`.
- Windows machines (edition, build, installed updates): `check_windows_host`.
- Hundreds or thousands of devices: `submit_device_batch`, then `get_device_batch` with the `job_id` until finished.

## Reporting results honestly

- Repeat the `assessment` field. A result that is `needs_review`, unresolved, family-only or partial is **not
  clean**. Never tell the user a device is secure because no CVE was listed.
- For each finding, cite the affected range's source and the vendor advisory, and give the vendor's fix. When the
  vendor states there is no fix, say so and give the mitigation; do not invent an upgrade.
- Separate confirmed findings (version compared) from "likely not affected" and from findings that need review.

## Privacy

Never send host names, IP or MAC addresses, serial numbers, email addresses, user names or site names. Use a neutral
`asset_id` such as `PLC-01`. The server refuses such fields and names the field.

## Errors

Every error ends with `retry_guidance`. Never retry when `retryable` is false; follow `action` instead. When
`retryable` is true, wait `retry_after_seconds` first.
