# Data

Nothing in this folder is committed except this README, `.gitkeep` files and `lab/labels.csv`. Everything else is rebuilt from the steps below.

## Sources

| Dataset | Source | Version / date downloaded | Size | Used for |
|---|---|---|---|---|
| CIC-IDS2017 (corrected, WTMC 2021) | https://downloads.distrinet-research.be/WTMC2021 | downloaded by 2026-12-16 | 1.1 GB (5 CSVs) | train / validation |
| CSE-CIC-IDS2018 | https://registry.opendata.aws/cse-cic-ids2018 | days: | ~ GB | cross-dataset test |
| UNSW-NB15 (optional) | UNSW Canberra | YYYY-MM-DD | ~ GB | second dataset |
| Lab captures | own isolated lab, see `lab/labels.csv` | ongoing | ~ MB | real-world test |

Citation for the corrected CIC-IDS2017: G. Engelen, V. Rimmer, W. Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study," IEEE SPW 2021.

## Layout

```
raw/           untouched downloads; never edit these files
  cicids2017/  corrected CSVs, one per capture day
  cicids2018/  only the days you use
  unsw-nb15/
lab/
  pcaps/       raw captures from the home lab
  flows/       pcaps converted with CICFlowMeter / Zeek
  labels.csv   attack log: when, who, what tool
interim/       cleaned data: cicids2017/<day>.parquet + clean_report.json (`make data`)
processed/     train / val / test parquet files (Phase 2)
```

## Rebuild

1. `bash scripts/download_data.sh`
2. `make data` (reads `configs/data.yaml`)

## Known issues and fixes

Keep this list current during EDA; it becomes the Phase 1 data-quality note.
`data/interim/cicids2017/clean_report.json` records the counts for each run.

First full run on the corrected CIC-IDS2017 (2026-12-16): 2,100,814 flows in, 2,100,021 out, 77 feature columns.

| Issue | Count | Fix |
|---|---|---|
| Infinite values in `flow_packets_s` (793) and `flow_bytes_s` (191) | 984 values | replaced with NaN; affected rows dropped (793 rows, mostly zero-duration flows) |
| Flows labeled `<attack> - Attempted` (attack launched, no effect on victim) | 9,144 rows | relabeled BENIGN (`attempted_policy: benign`) |
| Exact duplicate rows within a day | 3,143 rows | counted, kept (`drop_duplicates: false`); revisit before modeling |
| Repeated header rows, non-numeric values, bad timestamps | 0 | none needed in the corrected release |

Class balance after cleaning: 1,666,172 BENIGN (79.3%) vs 433,849 attack flows. Rarest classes: Heartbleed 11, Web Attack - Sql Injection 12, Web Attack - XSS 27, Infiltration 32. These are too small to learn reliably; consider grouping web attacks, or leaving the rarest for the anomaly model in Phase 3.

Original CIC files (not used here) also have mojibake dashes in web-attack labels and a duplicated `Fwd Header Length` column; the cleaner handles both.
