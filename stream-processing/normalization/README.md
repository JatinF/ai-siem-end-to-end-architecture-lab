# Normalization

`siem_lab.schema.validate` rejects a missing required field, a tenant that does not start with `SYN-TENANT-`, a non-integer epoch, or a label other than `attack` or `benign`. Rejected events are dead-lettered and are not indexed. `schemas/security_event.json` lists the same required fields. `dest_ip` is optional.
