import re

import requests

from .sanitize import clean


NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def lookup_cve(cve_id: str) -> str:
    """Look up a CVE by its ID using the NVD API.

    Args:
        cve_id: The CVE identifier (e.g. CVE-2021-44228).

    Returns:
        A formatted string with the CVE description, CVSS score, severity,
        and publication date, or an error message if the CVE is not found.
    """
    cve_id = cve_id.upper().strip()
    if not CVE_RE.fullmatch(cve_id):
        return f"Invalid CVE ID: {cve_id!r} (expected CVE-YYYY-NNNN)."

    params = {"cveId": cve_id}
    try:
        response = requests.get(NVD_BASE_URL, params=params, timeout=15)
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as e:
        return f"Error fetching CVE data: {e}"

    vulnerabilities = data.get("vulnerabilities", [])
    if not vulnerabilities:
        return f"No data found for {cve_id}."

    cve = vulnerabilities[0].get("cve", {})
    cve_id_official = cve.get("id", cve_id)
    published = cve.get("published", "N/A")[:10]
    modified = cve.get("lastModified", "N/A")[:10]

    descriptions = cve.get("descriptions", [])
    description = clean(
        next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            "No English description available.",
        ),
        1500,
    )

    metrics = cve.get("metrics", {})
    score = "N/A"
    severity = "N/A"
    vector = "N/A"

    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            cvss_data = metrics[key][0].get("cvssData", {})
            score = cvss_data.get("baseScore", "N/A")
            severity = metrics[key][0].get("baseSeverity", cvss_data.get("baseSeverity", "N/A"))
            vector = cvss_data.get("vectorString", "N/A")
            break

    references = cve.get("references", [])
    ref_urls = [clean(r.get("url"), 300) for r in references[:3]]
    refs_str = "\n  ".join(ref_urls) if ref_urls else "None"

    return (
        f"CVE ID:      {cve_id_official}\n"
        f"Published:   {published}\n"
        f"Modified:    {modified}\n"
        f"CVSS Score:  {score}\n"
        f"Severity:    {severity}\n"
        f"Vector:      {vector}\n"
        f"\nDescription:\n  {description}\n"
        f"\nReferences:\n  {refs_str}"
    )
