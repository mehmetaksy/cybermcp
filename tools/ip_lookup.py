import ipaddress

import requests

from .sanitize import clean


IP_API_BASE = "http://ip-api.com/json"


def lookup_ip(ip: str) -> str:
    """Perform a geolocation and network lookup for an IP address using ip-api.com.

    Args:
        ip: The IPv4 or IPv6 address to look up.

    Returns:
        A formatted string with country, region, city, ISP, ASN, timezone,
        and whether the IP is a proxy/VPN, or an error message on failure.
    """
    ip = ip.strip()
    # Validate before building the URL: the value goes into the request path,
    # so input like "8.8.8.8?fields=..." or "../batch" must not reach the API.
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return f"Invalid IP address: {ip!r}"

    fields = (
        "status,message,country,countryCode,region,regionName,"
        "city,zip,lat,lon,timezone,isp,org,as,proxy,hosting,query"
    )
    try:
        response = requests.get(
            f"{IP_API_BASE}/{ip}",
            params={"fields": fields},
            timeout=10,
        )
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as e:
        return f"Error fetching IP data: {e}"

    if data.get("status") != "success":
        return f"Lookup failed for {ip}: {data.get('message', 'Unknown error')}"

    proxy_flags = []
    if data.get("proxy"):
        proxy_flags.append("Proxy")
    if data.get("hosting"):
        proxy_flags.append("Hosting/VPN")
    proxy_str = ", ".join(proxy_flags) if proxy_flags else "No"

    return (
        f"IP Address:  {data.get('query', ip)}\n"
        f"Country:     {data.get('country', 'N/A')} ({data.get('countryCode', 'N/A')})\n"
        f"Region:      {data.get('regionName', 'N/A')} ({data.get('region', 'N/A')})\n"
        f"City:        {clean(data.get('city'), 80)} {clean(data.get('zip'), 20)}\n"
        f"Coordinates: {data.get('lat', 'N/A')}, {data.get('lon', 'N/A')}\n"
        f"Timezone:    {data.get('timezone', 'N/A')}\n"
        f"ISP:         {clean(data.get('isp'), 120)}\n"
        f"Org:         {clean(data.get('org'), 120)}\n"
        f"ASN:         {clean(data.get('as'), 120)}\n"
        f"Proxy/VPN:   {proxy_str}"
    )
