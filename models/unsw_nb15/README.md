# UNSW-NB15 trained model

## Contents
- `unsw_nb15_random_forest.joblib`: trained scikit-learn Pipeline plus feature metadata.
- `metrics.json`: held-out test metrics.
- `train_model.py`: reproducible training script (expects `UNSW-NB15_3.csv` in the same directory).

## Training
- Dataset: UNSW-NB15_3.csv, 700,001 rows, 49 columns, CSV loaded without a header.
- Target: `label` (0 = normal, 1 = attack).
- Split: stratified 80% train / 20% test, random_state=42.
- Model: RandomForestClassifier, 160 trees, max_depth=24, min_samples_leaf=2, balanced_subsample.
- Excluded from model inputs: srcip, dstip, Stime, Ltime, attack_cat.
- Categorical inputs: proto, state, service. Numeric inputs: remaining 40 fields.
- The preprocessing and classifier are saved together in the Pipeline.

## Important integration note
This artifact is trained and evaluated, but it has NOT been installed into your SmartBank Shield backend because the current backend project files were not provided with this dataset upload. Do not just copy the model into a folder until the API's expected model path, feature schema, and inference code are checked. Use `bundle["feature_columns"]` and pass a DataFrame with those exact columns to `bundle["model"].predict(...)`.

## Metrics on held-out test set
See `metrics.json`. These are offline results on a random split of this dataset, not proof of performance on live bank traffic or a separate external dataset.
