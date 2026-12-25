"""scripts/threshold_report.py: mitigation theo SPEC §12 từ episode đã ghi. Không cần Docker."""

from scripts import threshold_report as tr


def ep(group, policy, rate, post_pps, requests, rep=1):
    row = {"attack_active": 1, "final_action": "no_op", "attacker1_post_tot_pps": post_pps, "attacker2_post_tot_pps": 0.0}
    return {"group": group, "policy": policy, "scenario": "http_flood", "level": "200", "attackers": ("attacker1",),
            "rate_limit_pps": rate, "rows": [row], "sum": {"web_requests_attackers": requests}, "rep": rep}


def eps(defended_requests, noop_requests=(1000, 1000, 1000)):
    out = [ep("A", "no_defense", None, 2000.0, n, i + 1) for i, n in enumerate(noop_requests)]
    out += [ep("D", "rate_limit_probe", 50, 400.0, n, i + 1) for i, n in enumerate(defended_requests)]
    return out


def test_mitigation_by_rate_uses_requests_as_the_main_quantity_and_packets_as_the_extra():
    result = tr.mitigation_by_rate(eps((200, 200, 200)))
    assert result[50] == {"requests": 0.8, "packets": 0.8}


def test_packets_and_requests_can_disagree():
    result = tr.mitigation_by_rate(eps((500, 500, 500)))
    assert result[50]["requests"] == 0.5 and result[50]["packets"] == 0.8


def test_missing_request_count_gives_no_request_number_not_a_zero():
    result = tr.mitigation_by_rate(eps((200, None, 200)))
    assert result[50]["requests"] is None and result[50]["packets"] == 0.8


def test_without_no_op_episodes_there_is_no_mitigation_number():
    result = tr.mitigation_by_rate([e for e in eps((200, 200, 200)) if e["group"] == "D"])
    assert result[50] == {"requests": None, "packets": None}


def test_mitigation_by_setting_separates_the_two_ttls_at_the_same_rate():
    e = [ep("A", "no_defense", None, 2000.0, 1000, 1)]
    a = ep("D", "rate_limit_probe", 150, 600.0, 400, 1)
    a["ttl"] = 30
    b = ep("D", "rate_limit_probe", 150, 300.0, 200, 1)
    b["ttl"] = 60
    result = tr.mitigation_by_setting(e + [a, b])
    assert result[(150, 30)]["requests"] == 0.6 and result[(150, 60)]["requests"] == 0.8


def test_ttl_label_does_not_guess_a_number_for_episodes_without_their_own_ttl():
    from scripts.threshold_report import ttl_label
    assert ttl_label(None) == "mặc định" and ttl_label(60) == " 60s" and ttl_label(30) == " 30s"
