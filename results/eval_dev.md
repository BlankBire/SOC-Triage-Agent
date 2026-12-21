# Kết quả trên dev (n=64, dương=32)

| Phương pháp | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|
| B0 severity<=1 | 0.000 | 0.000 | 0.000 | 0.000 | 0 | 0 | 32 | 32 |
| B0 severity<=2 | 0.000 | 0.000 | 0.000 | 0.156 | 0 | 5 | 32 | 27 |
| B0 severity<=3 | 0.500 | 1.000 | 0.667 | 1.000 | 32 | 32 | 0 | 0 |
| Agent dev64 | 0.912 | 0.969 | 0.939 | 0.094 | 31 | 3 | 1 | 29 |

## Số alert được đánh dấu 1 theo loại (BENIGN: càng thấp càng tốt)

| Phương pháp | BENIGN | DoS GoldenEye | DoS Hulk | DoS Slowhttptest | FTP-Patator |
|---|---|---|---|---|---|
| B0 severity<=1 | 0/32 | 0/8 | 0/8 | 0/8 | 0/8 |
| B0 severity<=2 | 5/32 | 0/8 | 0/8 | 0/8 | 0/8 |
| B0 severity<=3 | 32/32 | 8/8 | 8/8 | 8/8 | 8/8 |
| Agent dev64 | 3/32 | 7/8 | 8/8 | 8/8 | 8/8 |

Độ ổn định: 64/64 alert có cùng quyết định ở mọi lượt chạy.
