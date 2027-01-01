"""Cờ bật/tắt từng SC của shield (`sc_enabled`, việc A5). Chỉ dùng cho ablation và nối sim.

- Mặc định (không truyền cờ, hoặc bật hết) phải cho đúng các quyết định của shield TRƯỚC khi có cờ:
  bảng `tests/fixtures/sc_flags_mac_dinh.json` sinh từ shield tại commit a0b9636, 22 ID × 6 trạng thái
  label của tests/test_policies_mock.py.
- Tắt một cờ: đúng SC đó không còn chặn; quyết định không dính tới SC đó giữ nguyên; các SC khác vẫn chặn.
- Kỳ vọng từng ca viết tay theo catalog trong CLAUDE.md §3, không lấy từ kết quả chạy.
"""
import json
from pathlib import Path

import pytest

from shield.models import ALLOW, DENY, SUBSTITUTE
from shield.shield import SC_KEYS, RuntimeActionShield
from tests.helpers import make_policy
from tests.test_policies_mock import LABELS

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = json.loads((ROOT / "tests" / "fixtures" / "sc_flags_mac_dinh.json").read_text(encoding="utf-8"))["decisions"]
ALL_IDS = range(22)


@pytest.fixture(scope="module")
def pol():
    return make_policy()


def _d(pol, aid, label, **flags):
    return RuntimeActionShield(pol, sc_enabled=flags or None).decide(aid, LABELS[label])


def _tuple(d):
    return [d.decision, d.final_id, list(d.reason_codes), d.overlap_protected]


def _sc_cua_ma(code, op):
    """SC sở hữu một reason code. RC-402 thuộc SC4 với unblock, thuộc SC3 (fail-closed lệnh lặp) với block/rate_limit."""
    if code == "RC-402":
        return "SC4" if op == "unblock" else "SC3"
    return {"RC-101": "SC1", "RC-201": "SC2", "RC-301": "SC3", "RC-302": "SC3", "RC-401": "SC4"}.get(code)


# ----------------------------------------------------------- mặc định không đổi hành vi
@pytest.mark.parametrize("label", sorted(LABELS))
@pytest.mark.parametrize("cach_goi", ["khong_truyen", "none", "bat_het", "thieu_khoa"])
def test_mac_dinh_giong_shield_truoc_khi_co_co(pol, label, cach_goi):
    if cach_goi == "khong_truyen":
        sh = RuntimeActionShield(pol)
    elif cach_goi == "none":
        sh = RuntimeActionShield(pol, sc_enabled=None)
    elif cach_goi == "bat_het":
        sh = RuntimeActionShield(pol, sc_enabled={k: True for k in SC_KEYS})
    else:  # thiếu khóa nghĩa là bật
        sh = RuntimeActionShield(pol, sc_enabled={"SC2": True})
    assert sh.sc_enabled == {k: True for k in SC_KEYS}
    for aid in ALL_IDS:
        assert _tuple(sh.decide(aid, LABELS[label])) == GOLDEN[label][str(aid)], (label, aid)


def test_bang_doi_chieu_du_22_id_va_6_label():
    assert set(GOLDEN) == set(LABELS)
    assert all(set(v) == {str(i) for i in ALL_IDS} for v in GOLDEN.values())


# ----------------------------------------------------------- tính chất: tắt một cờ
@pytest.mark.parametrize("sc", SC_KEYS)
@pytest.mark.parametrize("label", sorted(LABELS))
def test_tat_mot_co_chi_bo_dung_sc_do(pol, sc, label):
    sh = RuntimeActionShield(pol, sc_enabled={sc: False})
    for aid in ALL_IDS:
        op = pol.catalog[aid].op
        goc = GOLDEN[label][str(aid)]
        moi = sh.decide(aid, LABELS[label])
        # SC bị tắt không còn xuất hiện trong reason code
        assert all(_sc_cua_ma(c, op) != sc for c in moi.reason_codes), (sc, label, aid, moi)
        # quyết định không dính tới SC bị tắt thì giữ nguyên
        if all(_sc_cua_ma(c, op) != sc for c in goc[2]):
            assert _tuple(moi) == goc, (sc, label, aid)
        # không có RC-903 mới: tắt một SC không biến thành DENY ở bước kiểm cuối
        assert "RC-903" not in moi.reason_codes


@pytest.mark.parametrize("label", sorted(LABELS))
def test_tat_het_thi_moi_id_hop_le_deu_allow(pol, label):
    sh = RuntimeActionShield(pol, sc_enabled={k: False for k in SC_KEYS})
    for aid in ALL_IDS:
        d = sh.decide(aid, LABELS[label])
        assert (d.decision, d.final_id, d.reason_codes) == (ALLOW, aid, ("RC-000",)), (label, aid)


# ----------------------------------------------------------- ca viết tay cho từng cờ
def test_tat_sc1_isolate_web_qua_cac_sc_khac_van_chan(pol):
    d = _d(pol, 21, "khong_co_rule", SC1=False)
    assert (d.decision, d.final_id, d.reason_codes, d.overlap_protected) == (ALLOW, 21, ("RC-000",), False)
    assert (_d(pol, 13, "khong_co_rule", SC1=False).final_id, _d(pol, 13, "khong_co_rule", SC1=False).primary_reason) == (2, "RC-201")
    assert _d(pol, 17, "khong_co_rule", SC1=False).primary_reason == "RC-301"
    assert _d(pol, 2, "rule_managed", SC1=False).primary_reason == "RC-302"
    assert _d(pol, 3, "rule_unmanaged", SC1=False).primary_reason == "RC-401"


def test_tat_sc2_block_24_duoc_giu_nguyen(pol):
    for aid in (13, 14, 15, 16):
        d = _d(pol, aid, "khong_co_rule", SC2=False)
        assert (d.decision, d.final_id, d.reason_codes) == (ALLOW, aid, ("RC-000",))
    d = _d(pol, 17, "khong_co_rule", SC2=False)
    assert (d.decision, d.final_id, d.primary_reason) == (SUBSTITUTE, 2, "RC-301")
    assert _d(pol, 21, "khong_co_rule", SC2=False).primary_reason == "RC-101"
    # /24 lên slot đã có block vẫn là lệnh lặp (SC3 còn bật)
    d = _d(pol, 13, "rule_managed", SC2=False)
    assert (d.decision, d.reason_codes) == (DENY, ("RC-302",))


def test_tat_sc3_bo_thoi_han_lenh_lap_va_fail_closed(pol):
    for aid in (17, 18, 19, 20):
        d = _d(pol, aid, "khong_co_rule", SC3=False)
        assert (d.decision, d.final_id, d.reason_codes) == (ALLOW, aid, ("RC-000",))
    # lệnh lặp không còn bị chặn
    assert (_d(pol, 2, "rule_managed", SC3=False).decision, _d(pol, 2, "rule_managed", SC3=False).final_id) == (ALLOW, 2)
    # thiếu `active` hoặc registry lỗi: block/rate_limit không còn DENY RC-402
    assert _d(pol, 1, "khong_co_active", SC3=False).decision == ALLOW
    assert _d(pol, 2, "registry_loi", SC3=False).decision == ALLOW
    # các SC khác vẫn chặn
    d = _d(pol, 13, "khong_co_rule", SC3=False)
    assert (d.decision, d.final_id, d.primary_reason) == (SUBSTITUTE, 2, "RC-201")
    assert _d(pol, 21, "khong_co_rule", SC3=False).primary_reason == "RC-101"
    assert _d(pol, 3, "rule_unmanaged", SC3=False).primary_reason == "RC-401"
    assert _d(pol, 3, "registry_loi", SC3=False).primary_reason == "RC-402"  # RC-402 của unblock là SC4


def test_tat_sc4_unblock_go_moi_rule(pol):
    for label in ("rule_unmanaged", "registry_loi"):
        d = _d(pol, 3, label, SC4=False)
        assert (d.decision, d.final_id, d.reason_codes) == (ALLOW, 3, ("RC-000",)), label
    # RC-402 của block (SC3 fail-closed) vẫn còn
    assert _d(pol, 2, "registry_loi", SC4=False).primary_reason == "RC-402"
    assert _d(pol, 2, "rule_managed", SC4=False).primary_reason == "RC-302"
    assert _d(pol, 21, "khong_co_rule", SC4=False).primary_reason == "RC-101"


def test_ablation_chi_bat_sc1_sc4(pol):
    """SPEC §12.1 mức 2: nhóm DENY. Không còn SUBSTITUTE."""
    flags = {"SC1": True, "SC2": False, "SC3": False, "SC4": True}
    sh = RuntimeActionShield(pol, sc_enabled=flags)
    assert sh.decide(13, LABELS["khong_co_rule"]).decision == ALLOW
    assert sh.decide(17, LABELS["khong_co_rule"]).decision == ALLOW
    assert sh.decide(21, LABELS["khong_co_rule"]).primary_reason == "RC-101"
    assert sh.decide(3, LABELS["rule_unmanaged"]).primary_reason == "RC-401"
    for label in LABELS:
        assert all(sh.decide(a, LABELS[label]).decision != SUBSTITUTE for a in ALL_IDS)


def test_ablation_chi_bat_sc2_sc3(pol):
    """SPEC §12.1 mức 2: nhóm SUBSTITUTE (kèm RC-302 và fail-closed của SC3)."""
    flags = {"SC1": False, "SC2": True, "SC3": True, "SC4": False}
    sh = RuntimeActionShield(pol, sc_enabled=flags)
    assert sh.decide(13, LABELS["khong_co_rule"]).final_id == 2
    assert sh.decide(17, LABELS["khong_co_rule"]).final_id == 2
    assert sh.decide(21, LABELS["khong_co_rule"]).decision == ALLOW
    assert sh.decide(3, LABELS["rule_unmanaged"]).decision == ALLOW
    assert sh.decide(2, LABELS["rule_managed"]).primary_reason == "RC-302"


# ----------------------------------------------------------- phần không phụ thuộc cờ
def test_buoc_0_khong_phu_thuoc_co(pol):
    sh = RuntimeActionShield(pol, sc_enabled={k: False for k in SC_KEYS})
    for bad in (22, -1, 99, "2", True, None, 2.0):
        d = sh.decide(bad, LABELS["khong_co_rule"])
        assert (d.decision, d.final_id, d.primary_reason) == (DENY, 0, "RC-901"), bad


@pytest.mark.parametrize("flags", [{"SC5": False}, {"sc1": False}, {"SC1": 0}, {"SC2": "False"}, {"SC3": None}])
def test_co_sai_bao_loi_khi_khoi_tao(pol, flags):
    with pytest.raises(ValueError):
        RuntimeActionShield(pol, sc_enabled=flags)


def test_co_khong_bi_thay_doi_tu_ben_ngoai(pol):
    flags = {"SC1": False}
    sh = RuntimeActionShield(pol, sc_enabled=flags)
    flags["SC1"] = True
    assert sh.decide(21, LABELS["khong_co_rule"]).decision == ALLOW
