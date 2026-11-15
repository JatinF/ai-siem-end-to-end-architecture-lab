# ADR 007: Validation protocol

## Status

Accepted. The numbers below are copied from `benchmarks/selection-seed-29.json`. `decision.py` was not edited. `benchmarks/latest.json` remains the seed-17 measurement.

## Decision

Candidate selection uses `siem-v1-seed-29`, 3000 rows, seed 29, and a chronological cut of 1800 train, 600 validation, and 600 test. The grid is rules plus Isolation Forest percentiles 1, 5, and 10 on the base features and on the base features plus `failure` and `src_prior_count`. A forest candidate is eligible only when validation precision and recall are at least the rules scores and the false-positive rate is at most the rules rate plus 0.02. The winner is the highest validation recall, then precision, then the lowest false-positive rate, then the name.

The production alerting bar is precision at least 0.9, recall at least 0.5, and false-positive rate at most 0.01, on validation and once on the already chosen candidate's test. A miss does not select a replacement.

## Result

Validation selected `forest-p5-burst` (precision 1.0, recall 1.0, false-positive rate 0.0). Its test precision was 0.35714285714285715 and its test false-positive rate was 0.015151515151515152. `production_alerting_threshold_acceptable` is false. The published served detector remains `rules`.
