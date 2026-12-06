# ATM sample data provenance

`atm_transactions_sample_sanitized.csv` is a sanitized copy of the small
`logs/transactions.csv` file supplied inside the upstream ATM simulation
repository archive. It contains six demo/sample transaction rows. Full card
numbers and holder names were removed and replaced with non-reversible demo
references.

This file is retained as a reference/sample input only. It is **not verified
bank data**, and six rows are not sufficient to train or validate a reliable
fraud-detection model. The ATM behavioral Isolation Forest in this project is
instead fitted against a reproducible, generated synthetic-normal baseline
(5,000 rows) created in `atm_behavior/model.py`. Its results are educational
anomaly indicators, not proof of fraud.
