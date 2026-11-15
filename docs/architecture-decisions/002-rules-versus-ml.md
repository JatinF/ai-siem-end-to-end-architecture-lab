# ADR 002: Rules versus the anomaly model

## Status

Accepted after the measurement in `benchmarks/latest.json`. The comparison constants were written before that run and were not edited afterward.

## Decision

Serve the deterministic rules. The Isolation Forest remains a batch comparison, not the detector that opens alerts.

The frozen bars are:

- Model precision must be at least rule precision plus 0.0.
- Model recall must be at least rule recall plus 0.0.
- Model false-positive rate must be at most rule false-positive rate plus 0.02.

Equal metrics would select `isolation-forest`. These metrics do not.

## Measured result

Dataset `siem-v1-seed-17`, 3000 labeled events, chronological cut at 2100. Test rows 900, of which 14 are attacks. The score is `decision_function`, not a probability. The flag is score at or below the training 5th percentile, which was `-0.08737436434831669`.

Rules: precision 0.5833333333333334, recall 0.5, false-positive rate 0.0056433408577878106, TP 7, FP 5, FN 7, TN 881.

Isolation Forest: precision 0.017948717948717947, recall 1.0, false-positive rate 0.8645598194130926, TP 14, FP 766, FN 0, TN 120. It flagged 780 test rows.

## Where the rule is the better instrument

The rule is explicit about password spray (5 distinct accounts from one address), a success after 3 prior failures, and a successful privilege change. An analyst can point at the evidence ids and the threshold. That is the right tool when the behavior is defined by a count the organization is willing to defend.

The model wins recall by flagging most of the test stream. That fails the precision and false-positive bars, so it is not served. The percentile was not moved after the recall came back as 1.0.

The rule's own errors are also explicit. The spray finding records the accounts present when the threshold is crossed, so later events in a longer burst are not cited. A 4-account burst never fires. Those two choices produce the 7 test false negatives. The benign 6-account NAT burst produces the 5 test false positives. Changing either threshold after seeing this table would be tuning to the label file. The YAML files stay at 5 and 3.

## Consequence

Alerts in the case book come from rules. The model report is the JSON comparison. MLflow was not started.
