# LLM Agent hỗ trợ SOC triage cảnh báo IDS

Agent nhận một cảnh báo Suricata, tự gọi các tool chỉ đọc để lấy ngữ cảnh
(flow mạng, cảnh báo liên quan, danh sách kỹ thuật MITRE ATT&CK), rồi quyết định có cần ưu tiên điều tra hay không
(`decision` = 1/0). Agent được so sánh với baseline **B0**: ưu tiên theo mức severity có sẵn của Suricata.

- Dữ liệu: CIC-IDS2017, hai ngày Tuesday (FTP-Patator) và Wednesday (DoS Hulk, GoldenEye, Slowhttptest, Heartbleed).
- LLM: Claude Haiku 5.5 (`claude-haiku-5-5`), vòng lặp tool-use tự viết trên Anthropic Messages API, không dùng framework agent.
- Đánh giá: Precision, Recall, F1, FPR trên tập test 402 alert cân bằng 0/1; lớp dương = `decision=1`.

## Kết quả chính (test, n = 402)

| Phương pháp | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| B0: severity ≤ 3 (ngưỡng tốt nhất) | 0,500 | 1,000 | 0,667 | 1,000 |
| Agent có tool, 3 lượt (TB ± độ lệch chuẩn) | 0,820 ± 0,001 | 0,983 ± 0,006 | 0,894 ± 0,002 | 0,216 ± 0,003 |
| LLM không tool, 3 lượt | 1,000 ± 0,000 | 0,015 ± 0,000 | 0,029 ± 0,000 | 0,000 ± 0,000 |

Chi tiết: [results/eval_test.md](results/eval_test.md), [results/error_analysis_test.md](results/error_analysis_test.md).

## Cấu trúc thư mục

```
src/
  suricata_run.py    chạy Suricata trên PCAP -> data/suricata/<day>/eve.json   (Linux/WSL)
  build_alerts.py    eve.json -> bảng alert, mã T000001... / W000001...
  label_alerts.py    gán nhãn ground truth theo IP + khung giờ tấn công, khớp flow CSV để xác nhận
  make_splits.py     chia dev/test (seed 42, tách theo flow)
  baseline.py        B0: decision = 1 nếu severity <= ngưỡng (1, 2, 3)
  tools.py           DB ngữ cảnh + 3 tool chỉ đọc (không có cột nhãn)
  agent.py           vòng lặp agent + kiểm tra JSON schema          
  anonymize_ips.py   tạo DB ngữ cảnh đã ẩn danh IP
  agent_anon.py      chạy agent đã chốt trên DB ẩn danh IP
  agent_notool.py    ablation: cùng agent nhưng không có tool
  evaluate.py        metric, bảng so sánh, danh sách ca sai
  error_analysis.py  phân tích ca lỗi theo nhóm signature
  plots.py           biểu đồ PNG
  demo.py            triage 1 alert, in từng bước
data/
  attack_techniques.json   31 kỹ thuật ATT&CK viết tay cho tool tra cứu
  splits/                  dev/test (CSV có nhãn + danh sách alert_id)
results/                   kết quả từng lượt chạy (jsonl), metric, phân tích, biểu đồ
```

## Cài đặt

Cần Python 3.11+.

```bash
python -m venv .venv
# Windows:      .venv\Scripts\activate
# Linux / WSL:  source .venv/bin/activate
pip install -r requirements.txt
```

Các bước gọi API cần key Anthropic. Chép `.env.example` thành `.env` và điền key:

```
ANTHROPIC_API_KEY=sk-ant-...
```

Các lệnh dưới đây chạy từ thư mục gốc dự án và dùng `python` của venv. Script nào dùng thư viện ngoài
(`anthropic`, `jsonschema`, `matplotlib`) đều cần venv; các bước còn lại chỉ dùng thư viện chuẩn.

## Cách 1: Tính lại metric và biểu đồ từ kết quả có sẵn (không cần dữ liệu, không tốn API)

Repo đã có kết quả agent trên test (`results/agent_test_*.jsonl`) và tập test có nhãn (`data/splits/test.csv`).

```bash
python src/evaluate.py                                          # agent 3 lượt vs B0 -> results/eval_test.*
python src/evaluate.py --runs anon1 --tag anon                  # lượt ẩn danh IP -> results/eval_test_anon.*
python src/evaluate.py --runs notool1 notool2 notool3 --tag notool   # không tool -> results/eval_test_notool.*
python src/error_analysis.py                                    # -> results/error_analysis_test.*
python src/plots.py                                             # -> results/figures/*.png
```

## Cách 2: Chạy lại toàn bộ pipeline

### Bước 0. Tải dữ liệu CIC-IDS2017

Từ trang https://www.unb.ca/cic/datasets/ids-2017.html, tải vào `data/raw/`:

- `Tuesday-WorkingHours.pcap` và `Wednesday-workingHours.pcap` (tổng khoảng 24 GB)
- `GeneratedLabelledFlows.zip`, rồi giải nén hai file sau vào `data/raw/csv/`
  (bản này có cột IP và timestamp; bản `MachineLearningCSV.zip` thì không, nên không dùng được):
  - `Tuesday-WorkingHours.pcap_ISCX.csv`
  - `Wednesday-workingHours.pcap_ISCX.csv`

Cần khoảng 30 GB trống cho PCAP, `eve.json` và DB ngữ cảnh.

### Bước 1. Suricata (Linux hoặc WSL2)

```bash
sudo apt install suricata
sudo suricata-update            # tải ruleset ET Open
python3 src/suricata_run.py --pcap data/raw/Tuesday-WorkingHours.pcap   --outdir data/suricata/tuesday
python3 src/suricata_run.py --pcap data/raw/Wednesday-workingHours.pcap --outdir data/suricata/wednesday
```

Script chạy Suricata với `-k none` (PCAP của CIC có checksum offload). Đồ án dùng Suricata 7.0.3 và ET Open
khoảng 69k rule, ra 5.939 alert (Tuesday) và 17.993 alert (Wednesday).

> **Lưu ý:** ET Open được cập nhật liên tục. Chạy lại với ruleset mới có thể ra số alert và mã `alert_id`
> khác, khi đó tập `data/splits/` trong repo sẽ không còn khớp. Muốn tái tạo đúng số liệu của đồ án thì
> dùng kết quả đã commit (Cách 1).

### Bước 2. Bảng alert, gán nhãn, chia tập, baseline

```bash
python src/build_alerts.py --day tuesday
python src/build_alerts.py --day wednesday
python src/label_alerts.py --day tuesday       # -> results/label_report_tuesday.json
python src/label_alerts.py --day wednesday
python src/make_splits.py                      # -> data/splits/ (seed 42)
python src/baseline.py                         # B0 trên test -> results/baseline_b0_test.json
python src/baseline.py --split natural         # B0 trên mọi alert đã khớp flow
```

**Quy tắc gán nhãn:** alert được gán `1` nếu nằm giữa máy tấn công và máy nạn nhân (`172.16.0.1` ↔ nạn nhân của
từng kịch bản), đồng thời thời điểm alert hoặc lúc flow bắt đầu rơi vào khung giờ tấn công. Lịch và IP lấy từ
trang CIC; khung giờ được nới theo các flow đã gán nhãn trong CSV. Các trường hợp còn lại gán `0`. Alert không
khớp được flow nào trong CSV (390 alert, 1,6%, gần như toàn bộ là UDPv6) bị loại.

### Bước 3. DB ngữ cảnh cho tool

```bash
python src/tools.py --build            # -> data/processed/context.db
python src/tools.py --demo W014535     # thử 3 tool trên 1 alert, không gọi API
```

### Bước 4. Chạy agent (tốn API)

Bắt buộc chạy thử một ít alert dev trước để đo token thực:

```bash
python src/agent.py --split dev --limit 10 --run-id trial10
python src/agent.py --split dev --run-id dev64
```

Chạy test (chỉ sau khi đã chốt prompt; cờ `--allow-test` là bắt buộc):

```bash
python src/agent.py --split test --allow-test --run-id run1
python src/agent.py --split test --allow-test --run-id run2
python src/agent.py --split test --allow-test --run-id run3
```

Mỗi lượt 402 alert tốn khoảng **$0,29** và 1,5 - 2 giờ nếu chạy tuần tự; ba lượt có thể chạy song song.
Bị ngắt giữa chừng thì chạy lại đúng lệnh đó với `--resume`. Kết quả nằm ở `results/agent_test_<run-id>.jsonl`.
Lưu ý: `--resume` bỏ qua mọi alert đã có trong file, kể cả alert từng bị lỗi API.

### Bước 5. Thí nghiệm kiểm soát

```bash
# Ẩn danh IP: cùng agent, chỉ đổi IP trong dữ liệu đưa cho agent (~$0,32/lượt)
python src/anonymize_ips.py
python src/agent_anon.py --split test --allow-test --run-id anon1

# Không tool: cùng prompt tiêu chí, model, schema, nhưng không gọi tool (~$0,06/lượt)
python src/agent_notool.py --split test --allow-test --run-id notool1
python src/agent_notool.py --split test --allow-test --run-id notool2
python src/agent_notool.py --split test --allow-test --run-id notool3
```

### Bước 6. Đánh giá

Giống Cách 1.

## Demo một alert

Cần `data/processed/context.db` (Bước 3) và key API. Mỗi lần chạy mất khoảng 10 - 20 giây, tốn dưới $0,002.

```bash
python src/demo.py W014535              # agent có tool: in alert, từng lần gọi tool, quyết định, nhãn thật
python src/demo.py W014535 --no-tool    # cùng alert, bản không tool, để so sánh
python src/demo.py W014535 --hide-label # không in nhãn thật
```

Mã alert hợp lệ nằm trong `data/splits/test_ids.txt` và `data/splits/dev_ids.txt`. Vài ca nên thử:

| Alert | Nội dung |
|---|---|
| W014535 | DoS GoldenEye: Agent có tool bắt được, bản không tool bỏ sót |
| T000238 | Máy nội bộ tải gói cài đặt Ubuntu (lành tính): Agent loại đúng, B0 báo động |
| W016992 | Heartbleed: Signature tự mô tả kiểu tấn công |
| T000055 | Kerberos lành tính: Agent báo nhầm (lỗi điển hình) |

Model không cho đặt temperature nên kết quả mỗi lần có thể hơi khác, nhất là ở các ca nằm ở ranh giới.

## Kiểm soát rò rỉ và tính công bằng

- Tool không bao giờ trả cột nhãn: DB ngữ cảnh chỉ lấy alert chưa gán nhãn và các đặc trưng flow; `build_db()` có
  assert kiểm tra điều này.
- Mọi truy vấn tool bị giới hạn ở dữ liệu trước hoặc tại thời điểm alert. Timestamp flow trong CSV của CIC chỉ
  chính xác đến phút, nên có thể lọt dữ liệu muộn hơn alert tối đa khoảng 59 giây.
- Prompt không chứa nhãn hay tên kịch bản tấn công.
- Prompt chỉ được chỉnh trên tập dev. Cấu hình chạy test đã được chốt; kiểm tra bằng:

  ```bash
  sha256sum -c results/frozen_test_config.sha256    # Linux / WSL / Git Bash
  ```

## Giới hạn chính

- Nhãn gán theo IP và khung giờ nên có nhiễu: 5,1% alert tấn công không khớp nhãn flow của CIC, và một số hành vi
  đáng ngờ từ IP khác vẫn bị gán `0`.
- Dev và test lấy từ cùng các chiến dịch tấn công. Tên signature tách được hai lớp rất tốt, và IP `172.16.0.1` xuất
  hiện ở mọi alert tấn công. Lượt ẩn danh IP và lượt không tool cho thấy agent không dựa vào hai đường tắt này,
  nhưng khả năng tổng quát sang loại tấn công chưa gặp vẫn chưa được kiểm tra.
- Không đặt được temperature cho Claude Haiku 5.5; độ ổn định được đo bằng 3 lượt chạy.
- Danh sách ATT&CK trong `data/attack_techniques.json` được viết tay, chưa đối chiếu lại với MITRE.
