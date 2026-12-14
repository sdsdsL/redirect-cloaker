import ipaddress
from typing import Optional, Tuple
from fastapi import Request

# Упрощённые диапазоны дата-центров. Для продакшена лучше MaxMind/IP2Proxy.
DATACENTER_RANGES = [
    "34.0.0.0/8",     # Google Cloud
    "35.0.0.0/8",
    "52.0.0.0/8",     # AWS
    "54.0.0.0/8",
    "18.0.0.0/8",
    "13.0.0.0/8",     # Azure
    "20.0.0.0/8",
    "104.16.0.0/12",  # Cloudflare
]


def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    real = request.headers.get("x-real-ip")
    if real:
        return real.strip()
    return request.client.host if request.client else "unknown"


def is_datacenter_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        for cidr in DATACENTER_RANGES:
            if addr in ipaddress.ip_network(cidr):
                return True
    except (ValueError, TypeError):
        pass
    return False


def is_suspicious(
    request: Request, settings: dict
) -> Tuple[bool, Optional[str]]:
    ua = request.headers.get("user-agent", "").lower()
    for line in settings.get("blacklist_ua", "").splitlines():
        keyword = line.strip().lower()
        if keyword and keyword in ua:
            return True, f"ua:{keyword}"

    ip = get_client_ip(request)
    if is_datacenter_ip(ip):
        return True, "ip:datacenter"

    return False, None