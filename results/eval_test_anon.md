# Kết quả trên test (n=402, dương=201)

| Phương pháp | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|
| B0 severity<=1 | 0.000 | 0.000 | 0.000 | 0.000 | 0 | 0 | 201 | 201 |
| B0 severity<=2 | 0.071 | 0.010 | 0.018 | 0.129 | 2 | 26 | 199 | 175 |
| B0 severity<=3 | 0.500 | 1.000 | 0.667 | 1.000 | 201 | 201 | 0 | 0 |
| Agent anon1 | 0.820 | 1.000 | 0.901 | 0.219 | 201 | 44 | 0 | 157 |

## Số alert được đánh dấu 1 theo loại (BENIGN: càng thấp càng tốt)

| Phương pháp | BENIGN | DoS GoldenEye | DoS Hulk | DoS Slowhttptest | FTP-Patator | Heartbleed |
|---|---|---|---|---|---|---|
| B0 severity<=1 | 0/201 | 0/50 | 0/50 | 0/50 | 0/48 | 0/3 |
| B0 severity<=2 | 26/201 | 0/50 | 0/50 | 0/50 | 0/48 | 2/3 |
| B0 severity<=3 | 201/201 | 50/50 | 50/50 | 50/50 | 48/48 | 3/3 |
| Agent anon1 | 44/201 | 50/50 | 50/50 | 50/50 | 48/48 | 3/3 |

Độ ổn định: 402/402 alert có cùng quyết định ở mọi lượt chạy.
