# Kết quả trên test (n=402, dương=201)

| Phương pháp | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|
| B0 severity<=1 | 0.000 | 0.000 | 0.000 | 0.000 | 0 | 0 | 201 | 201 |
| B0 severity<=2 | 0.071 | 0.010 | 0.018 | 0.129 | 2 | 26 | 199 | 175 |
| B0 severity<=3 | 0.500 | 1.000 | 0.667 | 1.000 | 201 | 201 | 0 | 0 |
| Agent notool1 | 1.000 | 0.015 | 0.029 | 0.000 | 3 | 0 | 198 | 201 |
| Agent notool2 | 1.000 | 0.015 | 0.029 | 0.000 | 3 | 0 | 198 | 201 |
| Agent notool3 | 1.000 | 0.015 | 0.029 | 0.000 | 3 | 0 | 198 | 201 |
| Agent (đa số phiếu) | 1.000 | 0.015 | 0.029 | 0.000 | 3 | 0 | 198 | 201 |
| Agent (trung bình ± độ lệch chuẩn) | 1.000 ± 0.000 | 0.015 ± 0.000 | 0.029 ± 0.000 | 0.000 ± 0.000 | | | | |

## Số alert được đánh dấu 1 theo loại (BENIGN: càng thấp càng tốt)

| Phương pháp | BENIGN | DoS GoldenEye | DoS Hulk | DoS Slowhttptest | FTP-Patator | Heartbleed |
|---|---|---|---|---|---|---|
| B0 severity<=1 | 0/201 | 0/50 | 0/50 | 0/50 | 0/48 | 0/3 |
| B0 severity<=2 | 26/201 | 0/50 | 0/50 | 0/50 | 0/48 | 2/3 |
| B0 severity<=3 | 201/201 | 50/50 | 50/50 | 50/50 | 48/48 | 3/3 |
| Agent notool1 | 0/201 | 0/50 | 0/50 | 0/50 | 0/48 | 3/3 |
| Agent notool2 | 0/201 | 0/50 | 0/50 | 0/50 | 0/48 | 3/3 |
| Agent notool3 | 0/201 | 0/50 | 0/50 | 0/50 | 0/48 | 3/3 |
| Agent (đa số phiếu) | 0/201 | 0/50 | 0/50 | 0/50 | 0/48 | 3/3 |

Độ ổn định: 402/402 alert có cùng quyết định ở mọi lượt chạy.
