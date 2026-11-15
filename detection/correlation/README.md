# Correlation

`siem_lab.correlation.correlate` groups findings that share a source address, and it also keeps a finding that already cites more than one event. A single-event finding with no partner is left ungrouped. The group id is not a substitute for the finding's evidence list.
