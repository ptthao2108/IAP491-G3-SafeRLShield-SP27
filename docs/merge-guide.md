# Hướng dẫn kéo `dev` về nhánh của bạn, chuyển file, rồi làm tiếp (không conflict)

Dành cho: **minanh**, **minh**, **mạnh**. Mỗi người làm trên nhánh của mình. Không cần dùng Claude; chỉ cần `git`.

Hướng đi: **`dev` merge vào nhánh của bạn**, không phải nhánh của bạn đẩy vào `dev`. Mỗi người kéo `dev` về để có cùng bộ thư mục, chuyển file của mình vào đúng chỗ theo `docs/structure.md` (**chưa sửa logic**), rồi **làm tiếp trên nhánh của mình**. Chưa ai phải merge vào `dev` ngay; khi nào merge xem mục 6.

## 0. Hiểu tình hình trong 1 phút

- `dev` hiện chỉ có `docs/`, `.gitignore`, `.github/CODEOWNERS`, `README.md` gốc và các thư mục rỗng (mỗi thư mục có `.gitkeep`). **Chưa có code.**
- Ba nhánh `minanh`, `minh`, `mạnh` cùng tách từ một commit gốc (`c7e2777`) và **chưa nhánh nào có `.gitignore`**.
- Nguồn xung đột duy nhất giữa các nhánh là `README.md` (cả ba cùng sửa), kèm hai thứ làm bẩn git: `.pyc` và `logs/` đang bị track ở `minanh`, `minh`.
- Cách tránh: **mỗi người tự chuyển file của mình trước, trả `README.md` về bản của `dev`, rồi làm tiếp trên nhánh mình.** Khi tới lúc merge vào `dev`, ba nhánh không giẫm lên file nào của nhau (đã thử, xem dưới).

Đã chạy thử (trên một bản clone tạm, Windows, 2026-12-23): làm đúng các bước dưới đây cho cả ba nhánh rồi gộp cả ba vào `dev`: **0 conflict**; `python -m pytest -q` ở `minanh` sau khi chuyển: **112 passed**; `python scripts/run_cases.py scenarios/dev/sample_cases.yaml`: 11/11 case khớp. **Chưa chạy**: `docker compose` (cần Docker host Linux), lab, sim.

## 1. Quy tắc chung (cả ba người)

1. Không `git pull` hay merge từ `main`. Chỉ lấy `origin/dev`.
2. Không `push --force`. Không commit `.pyc`, `logs/`, `test_private/`.
3. Chưa sửa logic hay đổi tên hàm trong lúc chuyển file. Chỉ sửa **đường dẫn** bị hỏng vì chuyển file (chỗ nào cần sửa đã liệt kê bên dưới).
4. Mỗi bước một commit, để dễ rà và dễ quay lại.
5. Trước mỗi commit cập nhật `docs/progress.md`, **chỉ mục của mình**: một dòng trong "Nhật ký" (dòng mới ở trên cùng) và trạng thái hạng mục nếu đổi.
6. Chỉ push lên nhánh của mình (`git push origin <nhánh>`). Chưa mở PR vào `dev` trừ khi đã tới lúc ở mục 6; `.github/CODEOWNERS` đặt thảo là người duyệt PR.
7. Gặp conflict ở file **không** có trong mục "Nếu gặp lỗi" thì dừng, không tự chọn bên nào, nhắn thảo.

## 2. Bước chung: chuẩn bị (mỗi người làm một lần)

Thay `<nhánh>` bằng `minanh`, `minh` hoặc `mạnh`.

```
git status                        # phải sạch; còn việc dở thì commit hoặc git stash trước
git fetch origin
git switch <nhánh>
git branch backup/<nhánh>-truoc-merge     # phao cứu sinh, chỉ ở máy bạn
```

Nếu terminal lỗi dấu của `mạnh`, dùng `git switch -c manh origin/mạnh` (xem mục 5).

## 3. minanh

**Bước 1. Gỡ `.pyc` và `logs/` khỏi git** (file vẫn còn trên máy):

```
git rm -r -q --cached __pycache__ checker/__pycache__ logger/__pycache__ shield/__pycache__ tests/__pycache__ logs
git commit -m "chore: bỏ .pyc và logs khỏi git"
```

**Bước 2. Lấy `dev` về** (bước này không conflict vì `dev` chỉ thêm file mới):

```
git merge origin/dev
```

**Bước 3. Chuyển file** (xem `docs/structure.md`, bảng "File hiện có chuyển vào đâu"):

```
git mv README.md docs/shield.md
git checkout origin/dev -- README.md          # trả README gốc của dev, tránh xung đột giữa ba nhánh
git mv examples/sample_cases.yaml scenarios/dev/sample_cases.yaml
git mv examples/sample_cases.csv  scenarios/dev/sample_cases.csv
git mv examples/demo.py scripts/demo.py       # đề xuất, structure.md chưa nói rõ chỗ của demo.py
git rm -q checker/.gitkeep config/.gitkeep logger/.gitkeep scripts/.gitkeep shield/.gitkeep tests/.gitkeep scenarios/dev/.gitkeep
```

**Bước 4. Sửa đường dẫn bị hỏng** (chỉ 3 chỗ):

| File | Sửa |
|---|---|
| `tests/test_run_cases.py` dòng 15-16 | `"examples"` thành `"scenarios", "dev"` |
| `scripts/run_cases.py` dòng 4 (docstring) | `examples/` thành `scenarios/dev/` |
| `scripts/demo.py` dòng 3 (docstring) | `examples/demo.py` thành `scripts/demo.py` |

Trong `docs/shield.md` còn nhiều lệnh và sơ đồ cũ ghi `examples/`; sửa luôn hoặc để thảo viết lại sau merge.

**Bước 5. Kiểm rồi commit**:

```
python -m pytest -q                           # kỳ vọng: 112 passed (cần pyyaml, pytest)
git add -A
git commit -m "chore: chuyển file minanh theo docs/structure.md"
git push origin minanh
```

Xong bước này nhánh `minanh` đã có đủ cây thư mục của `dev`. Làm tiếp ở mục 6.

**Chưa làm ở bước này** (đừng làm vội): chuyển `shield/enforcement.py` (MockEnforcement) sang `tests/` như `structure.md` ghi. `shield/case_runner.py:18` và `tests/test_logger_pipeline.py:9` import trực tiếp nó, nên chuyển là phải sửa code, thuộc phần sau cùng với `lab/adapter.py`.

**Còn lại của bạn sau khi `dev` có code** (bảng "Hạng mục" trong `progress.md`, dòng 3): sửa R1 SC4 fail-open, R2 `protected_hosts` rỗng, R3 IP theo `config/topology.json`, catalog 22 ID và `SUB_MAP` theo slot (#23, #26).

## 4. minh

**Bước 1. Gỡ `.pyc` khỏi git**:

```
git rm -r -q --cached controller/__pycache__ gateway/__pycache__ locust/__pycache__
git commit -m "chore: bỏ .pyc khỏi git"
```

**Bước 2. Lấy `dev` về**:

```
git merge origin/dev
```

**Bước 3. Chuyển file**:

```
git mv README.md docs/lab.md                  # README của minh hiện chỉ là ghi chú 4 dòng; giữ hay bỏ tùy bạn, nhưng đừng để ở root
git checkout origin/dev -- README.md

git mv controller/gateway_client.py lab/gateway_client.py
git mv controller/lab_runner.py lab/runner.py
git mv controller/policies.py policies/policies.py
git mv controller/run_minipilot.py scripts/run_minipilot.py
git mv controller/verify_telemetry_and_rollback.py scripts/verify_telemetry_and_rollback.py
git rm controller/shield.py nginx.conf        # xóa: shield của SPEC nằm ở shield/ (R4, O5); nginx.conf không dùng

git mv attack_runner.py traffic/attack_runner.py
git mv locust/locustfile.py traffic/locustfile.py

git mv outputs/pilot_day1 results/pilot_day1/outputs
git mv locust/pilot_day1 results/pilot_day1/locust
git mv locust/baseline results/pilot_day1/locust_baseline
git mv locust/benign1_test_exceptions.csv locust/benign1_test_failures.csv locust/benign1_test_stats.csv locust/benign1_test_stats_history.csv results/pilot_day1/locust_baseline/

git rm -q gateway/.gitkeep lab/.gitkeep policies/.gitkeep traffic/.gitkeep scripts/.gitkeep results/pilot_day1/.gitkeep
```

`structure.md` chỉ ghi "outputs, locust CSV → `results/pilot_day1/`"; cách chia ba thư mục con ở trên (`outputs/`, `locust/`, `locust_baseline/`) là đề xuất để các CSV không đè tên nhau. Đây là kết quả của lần chạy cũ bằng mock PPO, chỉ để kiểm thử tích hợp, **không phải số RQ**.

Không làm ở bước này: gộp `Dockerfile.benign` và `Dockerfile.node` thành `Dockerfile.client` (cần build lại và chạy trên Linux).

**Bước 4. Sửa đường dẫn bị hỏng.** Chuyển file làm hỏng các chỗ sau; các chỗ này **chưa chạy thử** vì cần Docker host Linux:

| File | Hỏng gì | Sửa |
|---|---|---|
| `docker-compose.yml` (`attacker1`, `attacker2`) | `./attack_runner.py:/app/attack_runner.py:ro` | `./traffic/attack_runner.py:/app/attack_runner.py:ro` |
| `docker-compose.yml` (`benign1`, `benign2`) | `./locust:/app/locust` | thư mục `locust/` không còn; cần mount `traffic/locustfile.py` và chỗ ghi CSV. Nên giữ đường dẫn **trong container** (`/app/locust/...`) để `run_baseline.sh` và `lab/runner.py` không phải đổi lệnh `docker exec`; chỉ đổi vế host. Chọn cách nào thì ghi vào `progress.md`. |
| `run_baseline.sh` | `mkdir -p ./locust/baseline` | đổi thư mục xuất theo cách bạn chọn ở dòng trên |
| `lab/runner.py` dòng 21-24 | `from gateway_client import ...`, `from policies import ...`, `from shield import ...` | import có tiền tố package (`lab.`, `policies.`); dòng `from shield import` phụ thuộc `shield/` của minanh, nên **chờ minanh merge vào `dev`**, rồi bạn `git merge origin/dev` về và sửa |
| `lab/runner.py` dòng 26-29, `scripts/verify_telemetry_and_rollback.py` | `BASE_DIR = "/home/b1b0y/saferl_shield"` | tính từ `__file__` hoặc `--out` (Y2) |
| `scripts/run_minipilot.py`, `scripts/verify_*.py` | `sys.path.insert(0, dirname(__file__))` rồi `from lab_runner import ...` | import theo package |

Nếu chưa chạy được lab ở máy Windows thì chỉ chuyển file và để import chưa sửa, nhưng ghi "chưa sửa import, chưa chạy" vào `progress.md`. Ghi trung thực tốt hơn là đoán đúng. **`docker-compose.yml` nên sửa ngay** (hai dòng mount), vì chuyển file làm nó hỏng.

**Bước 5. Commit và push**:

```
git add -A
git commit -m "chore: chuyển file minh theo docs/structure.md"
git push origin minh
```

Xong bước này nhánh `minh` đã có đủ cây thư mục của `dev`. Làm tiếp ở mục 6.

**Còn lại của bạn** (`progress.md`, dòng 4-6, 44): sửa R4 (lab dùng `ShieldPipeline`, không dùng `controller/shield.py`), Y1 (IP vào `config/topology.json`), Y2 (đường dẫn và tên table), O15 (enforcer: thảo đã sửa `rate_limit` không đè block, `unblock`, `ttl<=0`, nft và registry không lệch; còn `isolate_web`; lệnh lặp cùng loại thì thay rule và tính lại timeout theo SPEC §6, xem `docs/de-xuat-minh.md` §17), O16 (health probe từ host prober), Y10.

## 5. mạnh

Nhánh `mạnh` làm giống hai nhánh kia (kéo `dev` về nhánh của bạn, chuyển file tại chỗ), chỉ khác hai thứ không đi vào `dev` sau này: `shield.py` ở root (không theo SPEC, trùng tên package `shield/`, R5) và `ppo_pilot_v4/` (`Discrete(17)`, không dùng được với catalog 22, R6). Để chúng không lẫn vào lúc merge, đặt tạm vào `sim/legacy_pilot/` (đề xuất; không mất gì, vẫn có trong lịch sử).

```
git fetch origin
git switch mạnh                                # nếu lỗi dấu: git switch -c manh origin/mạnh
git branch backup/mạnh-truoc-merge
git merge origin/dev                           # không conflict (dev chưa đổi README)

mkdir results/pilot_sim
mkdir sim/legacy_pilot
git mv README.md docs/sim.md
git checkout origin/dev -- README.md           # trả README gốc của dev
git mv REPORT.md comparison.md variants_pilot_set.csv results/pilot_sim/
git mv shield.py sim/legacy_pilot/shield_manh.py
git mv ppo_pilot_v4 sim/legacy_pilot/ppo_pilot_v4
git rm -q sim/.gitkeep results/pilot_day1/.gitkeep
git add -A
git commit -m "chore: chuyển file mạnh theo docs/structure.md"
git push origin mạnh
```

(Nếu đẩy nhánh `manh` ở máy mình thì `git push origin manh:mạnh`.) Đã chạy thử các lệnh trên ở clone tạm: 0 conflict, và gộp cùng minanh, minh vào `dev` cũng 0 conflict. `results/pilot_sim/` và `sim/legacy_pilot/` chưa có trên `dev` nên phải `mkdir` trước, không thì `git mv` báo lỗi.

Các file trong `results/pilot_sim/` là pilot 1 seed, catalog 17 action, **chưa phải số RQ** và chưa tái lập được vì thiếu mã sim (O17).

**Việc của bạn sau đó** (`docs/review.md` mục 6, đoạn `mạnh`; `progress.md` dòng 43, quyết định #34):

1. Đẩy phần còn thiếu lên nhánh `mạnh`: `saferl_sim/`, `saferl_runs/scripts/`, logs, model `.zip` kèm lệnh chạy lại (O17). Chỗ đặt: mã sim vào `sim/`, script train và eval vào `scripts/`. Báo thảo khi đẩy xong.
2. Khi `dev` đã có `shield/` (từ minanh, xem mục 6): `ShieldEnv` gọi `ShieldPipeline` thay cho `sim/legacy_pilot/shield_manh.py` (R5, Y13).
3. Sim và PPO theo catalog 22 ID và observation 18 chiều; train lại 3 `train_seed` (R6). Model đóng băng vào `models/` kèm SHA-256.
4. Đừng dùng bộ held-out cũ để chẩn đoán (O18); log sim qua `DecisionLogger` (O19); nhóm chốt `w_act`, `w_red` (Y11).

Mục 2 và 3 theo #23, #29 (thảo chốt, đã vào SPEC §5, §6) và #34 (còn là đề xuất); xem `progress.md` trước. Trước khi merge vào `dev`, xóa `sim/legacy_pilot/` (`git rm -r sim/legacy_pilot`).

## 6. Làm tiếp trên nhánh của mình

Sau mục 3, 4 hoặc 5, mỗi nhánh đã có đủ cây thư mục của `dev` và file đã nằm đúng chỗ. Từ đây:

**Cách làm hằng ngày**
- Làm và commit trên nhánh của mình. Bảng việc theo từng người ở cuối mục 3, 4, 5 và trong `docs/progress.md`.
- Mỗi lần `dev` có thay đổi (ví dụ thảo sửa `docs/`): `git fetch origin` rồi `git merge origin/dev` vào nhánh mình. Đừng `rebase` và đừng merge nhánh của người khác vào nhánh mình.
- Muốn dùng code của người khác: nhờ họ merge vào `dev` trước, rồi bạn merge `dev` về.

**Ai sở hữu thư mục nào** (đề xuất, để không có hai người cùng tạo một file):

| Thư mục / file | Người giữ | Ghi chú |
|---|---|---|
| `shield/`, `logger/`, `checker/`, `tests/`, `scenarios/dev/`, `config/policy.yaml` | minanh | |
| `gateway/`, `lab/`, `traffic/`, `policies/`, `docker-compose.yml`, `Dockerfile.*`, `web_app/`, `results/pilot_day1/` | minh | |
| `sim/`, `models/`, `results/pilot_sim/`, `docs/sim.md` | mạnh | |
| `config/topology.json`, `config/experiment.yaml`, `contract/*`, `scripts/baseline.py`, `checker/nft_reader.py` | **chưa phân** | file mới, nhiều người cần. Nếu hai người cùng tạo một tên file sẽ conflict kiểu "cả hai cùng thêm" khi merge. Thỏa thuận một người tạo trước, người kia lấy qua `dev` |

Sửa file thuộc thư mục của người khác thì nhắn họ trước.

**Khi nào merge vào `dev`**
- Thứ tự nên là **minanh trước**, vì minh (`lab/runner.py` cần `shield/`) và mạnh (`ShieldEnv` cần `ShieldPipeline`) đều phụ thuộc `shield/`. minanh vào `dev` sớm thì hai người kia merge `dev` về và import được ngay.
- Điều kiện merge một nhánh vào `dev`: `git merge origin/dev` vào nhánh mình trước, chạy được phần của mình (minanh: `python -m pytest -q`), cập nhật `docs/progress.md`, rồi mở PR vào `dev`; thảo duyệt.
- Không cần merge cả nhánh một lần. Có thể PR từng phần đã xong.
- Rủi ro khi để ba nhánh lệch lâu: file dùng chung (`config/policy.yaml`, `docs/progress.md`) và file mới trùng tên (bảng trên). Chưa thử trường hợp này vì chưa có thay đổi nào; chỉ thử được sau khi mỗi người đã sửa thật.

Kiểm nhanh sau mỗi lần `dev` có thêm nhánh (người merge cuối làm):

```
git switch dev
git pull
git status                      # sạch
git ls-files | grep pyc         # (PowerShell: git ls-files | findstr /i pyc) không ra dòng nào
python -m pytest -q             # 112 passed khi minanh đã vào
```

Thảo viết lại `README.md` gốc sau khi cả ba đã vào.

## 7. Đọc gì sau khi xong (theo thứ tự)

Đọc cả bốn file là tốt nhất. Nếu ít thời gian, đọc phần in đậm của mình trước.

1. `docs/SPEC.md` là chuẩn đối chiếu. Code lệch SPEC thì **báo lại, không sửa SPEC cho khớp code**. Nhãn `[PAPER]`, `[PROPOSAL]`, `[DRAFT]`, `[OPEN]` cho biết mức chắc của từng mục.
2. `docs/review.md` là báo cáo rà soát, mã **R** (nghiêm trọng), **O** (cao), **Y** (trung bình), **G** (đúng spec).
3. `docs/structure.md` cho cây thư mục đích, bảng chuyển file, quy ước làm việc.
4. `docs/progress.md` cho ai đang làm gì, các quyết định chờ chốt (#1-#38).

| Người | SPEC | review.md | progress.md (quyết định) |
|---|---|---|---|
| **minanh** | §6 Action, **§7 Safety constraints** (7.1 thứ tự kiểm, 7.2 reason code), §8 Decision log, **§9.1 Independent Checker** | R1, R2, R3, O6, O11, O13 | #3, #5, #23, #26, #27 |
| **minh** | **§4 Môi trường** (4.1 Topology), §5 Observation, §9 Enforcement, §11 Kịch bản, §12 Metrics | R4, O3, O4, O5, O8, O9, O15, O16, Y1, Y2, Y10 | #1, #2, #3, #4, #10, #11, #28 |
| **mạnh** | **§5 Observation**, §6 Action, **§10 Policy và phương án so sánh** (reward), §11, §12 | R5, R6, O17, O18, O19, Y11, Y12, Y13, G13 | #14, #24, #29, #34 |

Ghi tên bạn vào cột "Người làm" của dòng bạn nhận trong bảng "Hạng mục" (chỉ sửa dòng của mình). Ai nhận dòng nào chưa được phân; thảo xác nhận.

## 8. Nếu gặp lỗi

| Gặp | Làm |
|---|---|
| `git merge origin/dev` báo conflict ở `README.md` | Không nên xảy ra ở bước chuẩn bị. Nếu gặp: `git checkout origin/dev -- README.md`, rồi `git add README.md` và `git commit`. Bản README của bạn đã chuyển sang `docs/` ở bước 3 nên không mất. |
| Conflict ở `docs/progress.md` khi `merge origin/dev` lại | Hai người sửa hai dòng liền nhau trong bảng "Hạng mục" là đủ để git báo conflict. **Giữ cả hai dòng** (xóa các dòng `<<<<<<<`, `=======`, `>>>>>>>`), không bỏ dòng của người kia. |
| Conflict ở file khác | Dừng. Không chọn bên nào. Nhắn thảo kèm kết quả `git status`. |
| `git rm --cached ... pathspec did not match` | File đó đã được gỡ hoặc không có ở nhánh bạn. Bỏ tên đó khỏi lệnh, chạy lại. |
| `git mv ... destination exists` | Thư mục đích đã có. Kiểm `git status`, rồi đổi lệnh thành `git mv <nguồn> <thư mục đích>/`. |
| `.pyc` hoặc `logs/` hiện lại trong `git status` | Nhánh chưa có `.gitignore` của `dev`. Chạy lại bước `git merge origin/dev`. |
| Lỡ làm sai | `git reset --hard backup/<nhánh>-truoc-merge` (chỉ khi chưa push), rồi làm lại từ bước 2. |
| Cảnh báo `LF will be replaced by CRLF` | Bình thường trên Windows, bỏ qua. |

## 9. Chưa kiểm

- `docker compose config`, `docker compose up`, `lab/runner.py`, chạy lab thật: cần Docker host Linux, **chưa chạy**.
- Cách chia `results/pilot_day1/` thành ba thư mục con, `docs/lab.md` cho README của minh, `scripts/demo.py`: là đề xuất, `structure.md` chưa ghi.
- `sim/legacy_pilot/` để giữ `shield.py` và `ppo_pilot_v4/` của mạnh trên nhánh mạnh, và bảng "Ai sở hữu thư mục nào" ở mục 6, là đề xuất; chờ nhóm xác nhận (#34).
