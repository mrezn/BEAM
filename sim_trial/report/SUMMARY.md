# Journal report (simulation)

Tables (LaTeX + CSV): `tables/`. Figures (PNG + PDF): `figures/`.
pgfplots data for the old-paper style figures: `pgf/`.

| Condition | realized loss | SAL | attack success | DC |
|---|---|---|---|---|
| No defense | 0.486 | 0.639 | 0.715 | 0.010 |
| Rule | 0.193 | 0.278 | 0.410 | 0.108 |
| Thompson bandit | 0.228 | 0.344 | 0.446 | 0.114 |
| EGT (game only) | 0.187 | 0.340 | 0.412 | 0.089 |
| EGT + placebo belief | 0.195 | 0.343 | 0.442 | 0.077 |
| EGT + keyword belief | 0.115 | 0.233 | 0.317 | 0.081 |
| EGT + classifier belief | 0.121 | 0.239 | 0.310 | 0.084 |
| LLM only | 0.137 | 0.191 | 0.246 | 0.148 |
| EGT + LLM selector | 0.136 | 0.201 | 0.267 | 0.134 |
| LLM-MTD (EGT + LLM belief) | 0.124 | 0.240 | 0.329 | 0.086 |
| LLM-MTD + pool mgmt | 0.181 | 0.307 | 0.415 | 0.085 |
| Oracle belief (diagnostic) | 0.101 | 0.209 | 0.254 | 0.094 |

Gap to oracle closed (realized loss): No defense=-3.45, Rule=-0.06, Thompson bandit=-0.46, EGT (game only)=0.00, EGT + placebo belief=-0.08, EGT + keyword belief=0.83, EGT + classifier belief=0.76, LLM only=0.58, EGT + LLM selector=0.60, LLM-MTD (EGT + LLM belief)=0.73, LLM-MTD + pool mgmt=0.07, Oracle belief (diagnostic)=1.00
