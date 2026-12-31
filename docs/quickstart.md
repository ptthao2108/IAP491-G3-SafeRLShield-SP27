# Quickstart: chạy lab

Môi trường chuẩn của nhóm: Docker Desktop (WSL2) với `docker-compose.yml` gốc (mạng `internal`), gọi là "A mới" (`docs/progress.md` #16). Lệnh dưới đây chạy từ thư mục gốc của repo. Các bước 1-4 đã chạy thử trên máy của TV1; chưa thử từ bản clone sạch.

## 0. Cần có

- Docker Desktop đang chạy (hoặc Docker trên Linux).
- Python 3.10 trở lên, rồi `pip install -r requirements.txt`.
- Laptop thì cắm sạc khi đo: chạy pin làm `docker exec` và `collect_ms` chậm 2-8 lần.

## 1. Lấy code

```
git fetch origin
git checkout thảo
git reset --hard origin/thảo
```

Nhánh `thảo` bị viết lại lịch sử một lần ngày 2026-12-27, nên với bản `thảo` đã có từ trước thì **không dùng `git pull`** (báo diverge hoặc tạo merge lẫn lịch sử cũ); phải `fetch` rồi `reset --hard origin/thảo`. `reset --hard` bỏ mọi sửa đổi chưa commit trên nhánh đó, nên cất việc dở ra chỗ khác trước. Clone mới thì chỉ cần `git clone <url>` rồi `git checkout thảo`.

## 2. Dựng lab

```
python scripts/lab_up.py
```

Lệnh này chạy `docker compose up -d --build`, đặt `bridge-nf-call-iptables=0` để gateway forward được, rồi kiểm gateway. Cuối cùng phải thấy `OK: gateway forward được ...`; thấy `LAB CHƯA SẴN SÀNG` thì lab chưa dùng được.

| Tình huống | Lệnh |
|---|---|
| Chỉ kiểm, không đổi gì | `python scripts/lab_up.py --check` |
| Dựng lại, bỏ bước build | `python scripts/lab_up.py --no-build` |
| Sau khi Docker Desktop khởi động lại | `python scripts/lab_up.py --no-build`, rồi `--check` (Docker đặt lại sysctl) |
| Lab cũ chạy bằng `docker-compose.desktop.yml` | `docker compose down`, rồi chạy lại `lab_up.py` |

## 3. Kiểm lab đã lên

```
docker ps --format "{{.Names}} {{.Status}}"
docker exec saferl_gateway nft -a list ruleset
```

Phải thấy 8 container: `saferl_gateway`, `saferl_web`, `saferl_controller`, `saferl_benign1`, `saferl_benign2`, `saferl_attacker1`, `saferl_attacker2`, `saferl_prober`; và `table inet saferl_defense` (chain `telemetry`, `forward`, `post_drop`). Không bao giờ chạy `nft flush ruleset`; gỡ rule của enforcer chỉ bằng `nft flush chain inet saferl_defense forward`.

## 4. Chạy một episode (sinh traffic tấn công trong lab)

```
python -m lab.runner --scenario http_flood --policy static_rules --steps 10 --attack-level 200 --scenario-seed 1 --tag thu --out-dir results/thu
```

- `--scenario`: `benign_only`, `port_scan`, `syn_flood`, `http_flood`.
- `--policy`: `no_defense`, `static_rules`, `ppo_mock`, `rate_limit_probe`. Thêm `--shield` để chạy qua shield.
- Không truyền `--attackers`: có `--scenario-seed` thì seed chẵn dùng `attacker1`, seed lẻ dùng `attacker2` (#59, tạm); không có seed thì `attacker1`. Dùng cả hai bằng `--attackers attacker1,attacker2`; `--attackers` rõ ràng luôn thắng quy tắc seed.
- Không chạy hai episode cùng lúc. Traffic chỉ nằm trong mạng lab.

Kết quả trong `--out-dir`: `episode_<tag>.csv` (từng bước), `summary_<tag>.json`, `snapshots_<tag>.jsonl.gz` (snapshot nft), log quyết định `decisions_<tag>.jsonl` khi có `--shield` hoặc policy là `ppo`, `static`, `no_defense`. Cả `benign1` và `benign2` gửi traffic; `summary` có `locust` (gộp, kèm p95 cửa sổ tấn công) và `locust_by_host`. Chạy lại cùng tag không đè kết quả cũ: lượt mới ghi vào `<tag>_v2`, `_v3` (xem dòng đầu lệnh in ra). Thư mục kết quả có bản chép log request của hai host benign; `valid` = false khi một host benign không ghi được request hoặc im quá 10s. Dòng cuối của lệnh có `checker: vi phạm trên gateway=...`. Một lần chạy một seed, bản chạy thử không phải số RQ (SPEC §14).

## 5. Chạy bộ test (không cần Docker)

```
pip install gymnasium
python -m pytest -q
```

`gymnasium` chưa có trong `requirements.txt` nhưng `tests/test_sim_env.py` cần; không muốn cài thì thêm `--ignore=tests/test_sim_env.py`. Lần chạy gần nhất của TV1 (2026-12-28, bỏ `tests/test_sim_env.py`): 1043 passed, 0 failed. Ba lỗi test đã biết ở `docs/progress.md` (2026-12-27) đã hết sau khi bản `minanh` `e7c54b9` có trên `thảo`.

## 6. Sửa code rồi chạy lại

| Sửa | Cần làm |
|---|---|
| `gateway/*.py` (mount vào container gateway) | `docker restart saferl_gateway` |
| `web_app/app.py` (nằm trong image) | `docker compose up -d --build web_server` |
| `traffic/attack_runner.py`, `traffic/locustfile.py` (bind mount) | không cần, có hiệu lực ngay |
| `controller`, `lab`, `logger`, `policies`, `shield`, `checker`, `config`, `contract` (mount chỉ đọc vào `saferl_controller`) | không cần, mỗi episode nạp lại |

## 7. Gỡ lab

```
docker compose down
```

## Lưu ý

- Gateway API (`:8000`) không xác thực, chỉ nhận nguồn trong `GATEWAY_API_ALLOW` (mặc định loopback, controller `10.10.99.10`, `10.10.99.254`); nguồn khác nhận 403.
- Đo nền và sweep ngưỡng (`scripts/baseline.py`, `scripts/threshold_sweep.py`) dài hàng giờ và sinh tải lớn; xem `docs/design-system.md` mục 4–5 và `docs/progress.md` trước khi chạy.
