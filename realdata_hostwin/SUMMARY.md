# Real-traffic belief evaluation (CIC-IDS2017 flow windows)

Windows: 300 ({'benign': 60, 'recon': 60, 'traffic_pressure': 60, 'exploit': 60, 'pivot': 60}), 8 flows each.
`none` = game without belief, `oracle` = true class. decision_loss = expected loss of the defense the game picks.

| source | acc | macro-F1 | Brier | recall recon | traffic | exploit | pivot | benign | valid | latency med/p95 (s) | decision loss |
|---|---|---|---|---|---|---|---|---|---|---|---|
| oracle | 1.000 | 1.000 | 0.002 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.0/0.0 | 0.061 |
| claude:haiku | 0.383 | 0.323 | 0.760 | 0.983 | 0.133 | 0.400 | 0.383 | 0.017 | 1.000 | 37.5/57.3 | 0.117 |
| none | -- | -- | -- | -- | -- | -- | -- | -- | 1.000 | 0.0/0.0 | 0.121 |
| classifier | 0.200 | 0.067 | 1.600 | 1.000 | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 0.0/0.0 | 0.121 |
| claude:sonnet | 0.343 | 0.296 | 0.746 | 1.000 | 0.233 | 0.117 | 0.083 | 0.283 | 0.987 | 16.8/36.4 | 0.127 |
| keyword | 0.200 | 0.067 | 0.805 | 0.000 | 1.000 | 0.000 | 0.000 | 0.000 | 1.000 | 0.0/0.0 | 0.149 |
