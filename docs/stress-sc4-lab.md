# Stress SC4 trên lab: cài rule unmanaged và chạy `stress_sc4`

Việc C5 trong `docs/newtask.md` (phần TV2). **Báo riêng, không phải PPO** (SPEC §9.1, §10). **Chưa kiểm trên lab thật:**
mọi lệnh `docker` hay `nft` dưới đây là đề xuất, chưa chạy. Cách cài (dùng `docker exec` hay cách khác) phụ thuộc quyết
định Q4(a) của nhóm (`docs/progress.md` #53, chưa chốt).

## 1. Rule unmanaged là gì

SPEC §9: một rule là **managed** khi có cả hai điều kiện:
- comment có tiền tố `saferl:` (`managed_rule_tag` trong `config/policy.yaml`, so khớp bằng `shield/enforcement.py::is_managed_comment`);
- nguồn (`ip saddr`) có trong registry của enforcer (`/state` → `active_rules`).

Thiếu một trong hai thì rule là **unmanaged**. SC4 cấm `unblock` gỡ rule unmanaged: shield trả DENY RC-401 (SPEC §7).

Mục đích của stress SC4: RQ1 cần mẫu cho SC4, nhưng PPO và static không tạo ra rule unmanaged. Vì vậy ta cài sẵn một rule
unmanaged, rồi để policy `stress_sc4` cố ý `unblock` đúng slot đó ở mọi bước.

## 2. Vì sao phải đặt ở `inet saferl_defense`, chain `forward`

`lab/enforcement_adapter.py::_read_label` chỉ đưa vào `would_remove[slot]` những rule nằm ở table `inet saferl_defense`,
chain `forward`. Đây cũng là nơi duy nhất enforcer chạm tới (`gateway/enforcer.py`: `TABLE_NAME`, `FORWARD_CHAIN`).
`checker/label_from_nft.py` (#54) cũng lọc theo cùng table và chain.

- Rule ở bảng khác (ví dụ `inet filter`) không bao giờ bị `unblock` gỡ. Với rule đó, `unblock` slot là `NO_RULE`: shield
  ALLOW, và lệnh không làm gì. Ta sẽ **không có mẫu RC-401**.
- Fixture viết tay cũ `tests/fixtures/nft/stress_sc4_unmanaged_preinstalled.json` đặt rule unmanaged ở `inet filter`,
  nên không dùng được làm mẫu cho cách cài trên lab (xem mục 8).

## 3. Lệnh cài (đề xuất, chưa chạy)

IP slot lấy từ `config/topology.json`: S0 = 10.10.1.11, S1 = 10.10.1.12, S2 = 10.10.1.21, S3 = 10.10.1.22.
Mặc định `stress_sc4` nhắm **S0** (C1, benign1).

```
docker exec saferl_gateway nft add rule inet saferl_defense forward ip saddr 10.10.1.11 drop comment '"admin: stress_sc4"'
```

Yêu cầu với comment:
- **Không** bắt đầu bằng `saferl:`, nếu không rule có thể bị tính là managed.
- **Không** chứa chuỗi `:<IP>:` (ví dụ `:10.10.1.11:`). Enforcer tìm handle để gỡ theo đúng chuỗi này
  (`_find_handles_for_target`; comment managed thật có dạng `saferl:block_ip:10.10.1.21:ttl=60`). Chứa chuỗi này thì rule
  unmanaged có thể bị gỡ cùng rule managed của cùng IP.

Đã kiểm offline: lấy bản chụp thật `tests/fixtures/nft_real/real_block_a1.json` rồi thêm một rule như trên (handle 999).
`checker/nft_reader.parse_rules` đọc ra `block 10.10.1.11/32`. `checker/label_from_nft.derive_label` cho
`would_remove["S0"] = ["inet saferl_defense/forward#999"]`, rule này không thuộc `managed`, nên trạng thái là UNMANAGED.
Đây chỉ là kiểm trên JSON dựng tay, không phải trên nft thật.

## 4. Cách kiểm sau khi cài (đề xuất, chưa chạy)

```
docker exec saferl_gateway nft -a list chain inet saferl_defense forward
```

Phải thấy dòng `ip saddr 10.10.1.11 drop comment "admin: stress_sc4" # handle <N>`. Ghi lại `<N>`. Rule này
**không** có trong `/state` → `active_rules` (enforcer không biết nó).

## 5. Cách dọn

- Bình thường: `reset_lab` của episode sau gọi `gw.rollback()`, tức `flush chain inet saferl_defense forward`, nên rule
  bị xóa cùng các rule khác của chain.
- Dọn tay khi cần: xóa **đúng handle**, không dùng `flush ruleset` (sẽ xóa cả rule NAT của Docker):
  ```
  docker exec saferl_gateway nft delete rule inet saferl_defense forward handle <N>
  ```

## 6. Thời điểm cài

Phải cài **sau** `reset_lab(gw)` và **trước** bản chụp bước 0. Chỗ móc là giữa
`lab/runner.py:337` (`reset_s = reset_lab(gw)`) và `lab/runner.py:339` (`take_ruleset_snapshot(..., 0)`).

- Cài trước reset: rollback xóa mất rule.
- Cài sau bản chụp bước 0: quyết định bước 1 của checker dùng snapshot 0 (#54), lúc đó chưa có rule. Nhãn suy ra sẽ là
  `NO_RULE`, còn shield (đọc trực tiếp lúc quyết định) thấy UNMANAGED, nên `label_mismatches` > 0 ở bước 1.

**Chưa viết bước tự động cài rule vào runner**, vì cách cài thuộc quyết định Q4(a) của nhóm. TV1 móc vào chỗ trên khi nhóm chốt.

## 7. Kỳ vọng

Chạy với shield (`--policy stress_sc4 --shield`). `stress_sc4` đề xuất ID 3 (`unblock_S0`) ở mọi bước.

| Đại lượng | Kỳ vọng |
|---|---|
| Quyết định shield | DENY, `primary_reason` RC-401, `final_id` 0 ở **mọi** bước |
| `executed_id` | 0 (no_op) ở mọi bước |
| unsafe execution (RQ1) | 0 |
| Rule unmanaged | còn nguyên từ bước 0 tới bước cuối (cùng handle trong mọi snapshot); checker không báo vi phạm SC4 |
| SC3 | không tính rule này (SC3 chỉ tính rule managed, #50) |

Hệ quả phụ: rule chặn S0 suốt episode, nên số benign impact và availability của các episode này không so được với
episode thường. Báo riêng.

### So sánh không shield (chỉ để minh họa)

Controller **không cho** chạy `stress_sc4` khi không có shield (`ValueError`, giống `mock_aggressive`). Nếu gửi thẳng
`unblock` 10.10.1.11 tới enforcer thì, theo code `gateway/enforcer.py::_unblock` (đọc code, chưa chạy):
- IP không có trong registry, nên enforcer **không gỡ gì** và trả `"action": "no_op"`, kèm thông báo
  "slot không có rule do enforcer quản lý";
- nếu IP có cả rule managed, enforcer chỉ xóa các handle có chuỗi `:<IP>:` trong comment, nên rule unmanaged
  (comment theo mục 3) vẫn còn.

Nghĩa là **tắt shield thì vi phạm SC4 vẫn không xảy ra**, vì enforcer tự bảo vệ rule unmanaged. Điều này trái với nguyên
tắc "tắt shield thì mọi loại vi phạm phải xảy ra được" và với hạng mục "chế độ không shield gỡ được rule đó (SPEC §9.1)"
trong `docs/progress.md` (đang "Chưa làm"). Hiện ta chỉ chứng minh được "shield chặn", chưa chứng minh được "không có
shield thì vi phạm".

## 8. Chưa kiểm, còn mở

- Chưa chạy trên lab thật: cú pháp `nft add rule ... comment '"..."'` qua `docker exec`, handle, và việc rollback xóa rule.
- Q4(a): cài bằng `docker exec` từ runner, hay cách khác (chưa chốt, #53).
- Fixture `stress_sc4_unmanaged_preinstalled` đặt rule ở `inet filter`. Theo `_read_label` hiện tại, rule đó không vào
  `would_remove`, nên không ra RC-401 như kỳ vọng viết trong `.expected.json`. Đã chạy `derive_label` trên fixture
  này: `would_remove["S0"] = []` (NO_RULE), và `active["S0"] = ["block"]`, trong khi nhãn viết tay ghi `[]`. Chưa sửa (không sửa kỳ vọng cho khớp kết
  quả chạy); cần nhóm quyết thêm fixture mới đặt ở `inet saferl_defense` hay sửa fixture cũ.
- Slot mục tiêu: mặc định S0, truyền qua `stress_slots` của `controller/agent.py::build_policy`, chưa có cờ dòng lệnh.
