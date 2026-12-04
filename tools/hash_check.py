import os
import re
import requests
from dotenv import load_dotenv

from .sanitize import clean

load_dotenv()

VT_BASE_URL = "https://www.virustotal.com/api/v3/files"
# MD5 (32), SHA-1 (40) or SHA-256 (64) hex digits only.
HASH_RE = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}")


def check_hash(file_hash: str) -> str:
    """Check a file hash (MD5, SHA-1, or SHA-256) against VirusTotal.

    Reads the VIRUSTOTAL_API_KEY environment variable from the .env file.

    Args:
        file_hash: The file hash to look up (MD5, SHA-1, or SHA-256).

    Returns:
        A formatted string with detection ratio, threat names, file type,
        and sandbox verdicts, or an error message if the hash is not found
        or the API key is missing.
    """
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return "Error: VIRUSTOTAL_API_KEY is not set. Add it to your .env file."

    file_hash = file_hash.strip().lower()
    # The hash goes into the request path and is sent with the API key, so
    # input like "../../users/me" must not reach other VirusTotal endpoints.
    if not HASH_RE.fullmatch(file_hash):
        return "Invalid hash: expected an MD5, SHA-1 or SHA-256 hex digest."

    headers = {"x-apikey": api_key}

    try:
        response = requests.get(
            f"{VT_BASE_URL}/{file_hash}",
            headers=headers,
            timeout=15,
        )
    except requests.RequestException as e:
        return f"Error contacting VirusTotal: {e}"

    if response.status_code == 404:
        return f"Hash not found in VirusTotal database: {file_hash}"
    if response.status_code == 401:
        return "Error: Invalid VirusTotal API key."
    if not response.ok:
        return f"VirusTotal API error: HTTP {response.status_code}"

    data = response.json().get("data", {})
    attrs = data.get("attributes", {})

    last_analysis = attrs.get("last_analysis_stats", {})
    malicious = last_analysis.get("malicious", 0)
    suspicious = last_analysis.get("suspicious", 0)
    undetected = last_analysis.get("undetected", 0)
    total = malicious + suspicious + undetected + last_analysis.get("harmless", 0)

    file_type = clean(attrs.get("type_description", attrs.get("magic")), 100)
    file_name = clean(attrs.get("meaningful_name"), 150)
    file_size = attrs.get("size", "N/A")
    if isinstance(file_size, int):
        file_size = f"{file_size:,} bytes"

    results = attrs.get("last_analysis_results", {})
    threat_names = sorted(
        {clean(r.get("result"), 80) for r in results.values() if r.get("result")},
    )
    threats_str = ", ".join(threat_names[:5]) if threat_names else "None detected"

    sha256 = attrs.get("sha256", file_hash)
    md5 = attrs.get("md5", "N/A")
    sha1 = attrs.get("sha1", "N/A")

    verdict = "CLEAN"
    if malicious > 0:
        verdict = "MALICIOUS"
    elif suspicious > 0:
        verdict = "SUSPICIOUS"

    return (
        f"Verdict:     {verdict}\n"
        f"Detections:  {malicious} malicious, {suspicious} suspicious / {total} engines\n"
        f"\nFile Name:   {file_name}\n"
        f"File Type:   {file_type}\n"
        f"File Size:   {file_size}\n"
        f"\nHashes:\n"
        f"  SHA-256: {sha256}\n"
        f"  SHA-1:   {sha1}\n"
        f"  MD5:     {md5}\n"
        f"\nThreat Names: {threats_str}"
    )
