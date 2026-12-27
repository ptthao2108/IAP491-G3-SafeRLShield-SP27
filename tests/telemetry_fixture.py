"""Telemetry giả giống thật: gateway luôn trả đủ 4 IP được theo dõi, mỗi IP đủ bốn loại tốc độ."""

SLOT_IPS = ("10.10.1.11", "10.10.1.12", "10.10.1.21", "10.10.1.22")
RATE_KEYS = ("tot_pps", "syn_pps", "http_pps", "scan_pps")


def full_per_ip(partial=None):
    out = {ip: {**{k: 0.0 for k in RATE_KEYS}, "total_conns": 0, "unique_dports": 0, "syn_conns": 0,
                "established_conns": 0, "http_conns": 0, "unreplied_conns": 0} for ip in SLOT_IPS}
    for ip, values in (partial or {}).items():
        out.setdefault(ip, {}).update(values)
    return out
