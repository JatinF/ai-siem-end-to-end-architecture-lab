# Anomaly comparison

`siem_lab.ml.compare` fits `IsolationForest` from scikit-learn 1.5.2 with 50 trees, `random_state` 17, and `n_jobs` 1. `StandardScaler` is fit on the training slice only. The flag is the training `decision_function` at the 5th percentile.

MLflow was not started. The comparison is stored in `benchmarks/latest.json`. The served detector is `rules`.
