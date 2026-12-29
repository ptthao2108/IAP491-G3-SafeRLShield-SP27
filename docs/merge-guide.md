# Quy trình làm việc chung: nhánh, `dev`, `main`

Dành cho cả nhóm (TV1–TV4). Chỉ cần `git`; không bắt buộc dùng Claude. Kế hoạch việc hiện hành: `docs/newtask.md` (`docs/Task.md` chỉ để đối chiếu việc cũ).

## 0. Mô hình

```
nhánh của bạn  ──(1) merge dev vào đây──►  nhánh của bạn  ──(2) merge vào dev──►  dev  ──(chỉ Thảo)──►  main
```

- **Nhánh của bạn:** nơi làm việc hằng ngày. Tên nhánh tự đặt, giữ nguyên sau khi đặt.
- **`dev`:** nơi cả nhóm gom code đã kiểm. Mọi người merge vào `dev` bằng git, **không cần PR**. Mọi người pull `dev` để có cùng một bản.
- **`main`:** chỉ Thảo merge. Không ai merge hay push vào `main`.
- Luôn theo thứ tự: **lấy `dev` về nhánh mình trước** (giải quyết xung đột ở nhánh mình), rồi mới đưa nhánh mình vào `dev`. Không bao giờ merge nhánh của người khác vào nhánh mình; muốn dùng code của họ thì nhờ họ đưa vào `dev`, rồi bạn lấy `dev` về.

## 1. Quy tắc cứng

1. Không merge, không push vào `main`.
2. Không `push --force` lên `dev` và `main`. Nhánh cá nhân thì chủ nhánh tự quyết.
3. Không commit `.pyc`, `/logs/` ở thư mục gốc, `test_private/`, `.claude/`, file khóa hay `.env`.
4. Con số nào nêu ra phải truy được về một lần chạy (lệnh, log, thư mục kết quả). Chưa chạy thì ghi **chưa chạy**. Chưa đo thì ghi "kế thừa, chưa kiểm". Không bịa số.
5. Code lệch `docs/SPEC.md` thì **báo lại nhóm, không sửa SPEC cho khớp code**.
6. `dev` phải luôn dùng được. Nếu bản bạn vừa đưa vào làm `dev` hỏng, sửa ngay trước khi làm việc khác.
7. Dấu xuống dòng: repo có `.gitattributes` (`* text=auto eol=lf`). Cảnh báo `LF will be replaced by CRLF` trên Windows là bình thường. Thấy file bị đổi chỉ vì dấu xuống dòng thì **đừng commit**, báo Thảo.

## 2. Mỗi ngày: trước khi sửa code

1. `git status` phải sạch. Còn việc dở thì commit (hoặc `git stash`) trước.
2. Lấy `dev` về nhánh mình:
   ```
   git fetch origin
   git switch <nhánh của bạn>
   git merge origin/dev
   ```
   Có xung đột thì làm theo mục 5. Nhánh có dấu như `mạnh` mà terminal lỗi: `git switch -c manh origin/mạnh`, đẩy lên bằng `git push origin manh:mạnh`.
3. Đọc cái người khác vừa đưa vào: `git log --oneline -15` và các dòng mới trong `docs/progress.md` (mục của từng người). Mục đích: không làm trùng, không sửa trên bản cũ.
4. Xem việc của mình và việc đang chặn mình trong `docs/newtask.md`.

## 3. Sau khi sửa code

1. **Cập nhật tài liệu liên quan**, cùng commit hoặc commit ngay sau:
   - `docs/progress.md`: thêm một dòng vào **mục của mình** ở "Nhật ký" (dòng mới ở trên cùng) và sửa trạng thái dòng của mình trong bảng "Hạng mục". Cột "Kiểm" ghi lệnh đã chạy và kết quả. Chỉ ghi tiến độ kỹ thuật (code, số đo, quyết định thiết kế); **không ghi thao tác git** (`git log` đã có).
   - `docs/newtask.md` và `docs/Task.md`: **tích** việc đã xong và ghi chú phần mình đã làm. Đổi trạng thái việc của mình là được; đổi nội dung kế hoạch thì xem mục 4.
   - Tài liệu khác (`docs/quickstart.md`, `docs/design-system.md`...) nếu lệnh, số liệu hoặc hành vi đã đổi.
2. **Review diff trước khi commit.**
   - Dùng Claude Code thì chạy `/code-review`.
   - Không dùng thì tự đọc `git diff` theo danh sách: test bị xóa hoặc bỏ qua; sửa ngoài phạm vi việc của mình; file cấm ở mục 1; số liệu không có nguồn; comment kể lịch sử sửa.
3. **Kiểm phần mình đã sửa** và ghi lệnh cùng kết quả vào `docs/progress.md`. Đừng sửa kỳ vọng của test chỉ để test qua; nếu kỳ vọng cũ sai thật (ví dụ lệch SPEC) thì ghi lý do và xem mục 4.

## 4. Ai được sửa gì

| Phần | Ai sửa | Ghi chú |
|---|---|---|
| `docs/progress.md` | Mọi người, **chỉ mục và dòng của mình** | Nhật ký và bảng "Hạng mục" theo mục 3 |
| `docs/newtask.md`, `docs/Task.md` | Mọi người: tích, đổi trạng thái, ghi chú việc **của mình** | Đổi nội dung kế hoạch, phụ thuộc, ngày, phân công, thêm hay bỏ việc: **hỏi nhóm** |
| `docs/review.md` | **Chỉ Thảo** | Muốn thêm phát hiện: nhắn Thảo |
| `docs/SPEC.md`, `config/experiment.yaml`, `config/policy.yaml` | **Hỏi nhóm** | Đổi giá trị, không chỉ chú thích |
| Phần của người khác | Nhắn họ trước | Phân công TV1–TV4 theo `docs/Task.md` (Cụm 1–3): TV1 lab, runner, đo nền, checker độc lập; TV2 shield, policies; TV3 sim, train, model; TV4 kịch bản, bộ test, metric |

## 5. Sau commit: verify, lấy `dev`, rồi đưa vào `dev`

1. **Verify lần cuối:**
   - `git status` sạch.
   - `git diff origin/dev --stat` chỉ gồm file bạn định đổi, không có file cấm (mục 1).
   - Phần mình đã sửa chạy được, đúng như dòng "Kiểm" trong `docs/progress.md`.
2. **Lấy `dev` về nhánh mình lần nữa** (có thể có người vừa đưa vào):
   ```
   git fetch origin
   git merge origin/dev
   ```
   Giải quyết xung đột theo bảng bên dưới, rồi kiểm lại phần mình.
3. **Đưa vào `dev`:**
   ```
   git switch dev
   git pull
   git merge <nhánh của bạn>
   git push origin dev
   ```
   Vì nhánh bạn đã chứa `dev`, lần merge này thường là fast-forward. Nếu `git push` bị từ chối vì `dev` vừa đổi: quay lại bước 2, **không force**.
4. `git switch <nhánh của bạn>` rồi làm tiếp.

### Giải quyết xung đột

| Loại | Khi nào | Ai quyết |
|---|---|---|
| **Tự quyết** | Chỉ khác định dạng, chú thích, đường dẫn, tên biến, thứ tự import, câu chữ trong docs. Hai bên **cùng thêm** vào một chỗ (nhật ký, bảng): **giữ cả hai**, xóa dòng `<<<<<<<`, `=======`, `>>>>>>>`. File sinh ra: sinh lại bằng script, không chọn tay (ví dụ `models/*/policy.npz` sinh bằng `scripts/export_ppo_npz.py` từ `model.zip`). Thay đổi mới nằm trong phần việc của mình và hợp lý. | **Chủ commit** |
| **Phải hỏi nhóm** | Diff chạm vào một trong: `docs/SPEC.md`; **giá trị** trong `config/experiment.yaml` hoặc `config/policy.yaml`; catalog 22 action, SC1–SC4, reason code; trọng số reward; ngưỡng gate; quy tắc `scenario_seed`; danh sách hoặc hash held-out, hash bộ test; số chiều observation hoặc hình dạng mạng; phạm vi đóng băng `freeze-v1`; nội dung kế hoạch trong `docs/newtask.md` hoặc `docs/Task.md`. Hoặc bạn phải **sửa kỳ vọng của một test** để nó qua. | **Cả nhóm chốt**. Ghi quyết định vào `docs/progress.md` (số `#n`) **trước khi** merge |
| **Không chắc** | Hai bên cùng sửa một hàm theo hướng khác nhau, hoặc không xếp được vào hai loại trên. | **Coi như "phải hỏi nhóm"** |

Hai điều kiện đi kèm:
- Giữ bản của mình đè lên thay đổi của người khác ở chỗ **khác nghĩa** (không phải chỉ định dạng) thì ghi vào `docs/progress.md` và báo người kia.
- Commit giải quyết xung đột ghi rõ file nào lấy bên nào.

Mẫu câu hỏi nhóm: "Xung đột ở `<file>`: bản của tôi `<…>`, bản của `<tên>` `<…>`. Tôi đề xuất giữ `<…>` vì `<lý do>`. Ai không đồng ý thì nói trước `<giờ>`."

## 6. Khi `freeze-v1` đã cắt

Phạm vi đóng băng do nhóm chốt (đề xuất ở `docs/newtask.md` mục 4). Sau khi có tag, sửa phần đóng băng thì phải **hỏi nhóm**, và model sau freeze phải có tag riêng trước lần test đầu của chính model đó. `scripts/check_freeze.py` (chỉ đọc) kiểm các điều kiện trước khi cắt tag; nó chưa kiểm hết, xem việc D3 trong `docs/newtask.md`.

## 7. Gặp lỗi

| Gặp | Làm |
|---|---|
| Conflict ở `docs/progress.md` | Hai người sửa dòng liền nhau là đủ để git báo conflict. **Giữ cả hai dòng**, không bỏ dòng của người kia. |
| `git push origin dev` bị từ chối | `dev` vừa đổi. Quay lại mục 5 bước 2. Không `--force`. |
| `.pyc` hoặc `logs/` hiện trong `git status` | Nhánh chưa có `.gitignore` của `dev`. Chạy lại `git merge origin/dev`. |
| File bị đổi chỉ vì dấu xuống dòng | Đừng commit; báo Thảo. |
| Merge sai | Còn đang merge thì `git merge --abort`. Đã commit hoặc đã vào `dev` thì **sửa tiếp ở nhánh của mình** bằng commit mới, rồi merge lại như bình thường (mục 5). Không sửa lịch sử của `dev`. |
| Gặp xung đột ngoài mục 5 | Dừng. Không chọn bên nào. Nhắn nhóm kèm kết quả `git status`. |

## 8. Đọc gì

1. `docs/SPEC.md`: chuẩn đối chiếu. Nhãn `[PAPER]`, `[PROPOSAL]`, `[DRAFT]`, `[OPEN]` cho biết mức chắc của từng mục.
2. `docs/newtask.md`: việc, phụ thuộc, ai chặn ai.
3. `docs/progress.md`: ai đang làm gì, quyết định đã chốt và chưa chốt (#n).
4. `docs/structure.md`: cây thư mục đích.
5. `docs/quickstart.md`: dựng lab và chạy từng bước.
