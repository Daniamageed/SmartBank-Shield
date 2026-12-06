"""Reproducible Isolation Forest trained on generated normal demo behavior.

This is an educational baseline, not a model trained on real bank data.
The six-row upstream ATM CSV is too small to train a meaningful model, so the
baseline is generated deterministically and its provenance is exposed by API.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from .features import FEATURE_NAMES

MODEL_VERSION = "atm-iforest-synthetic-v1"
TRAINING_SOURCE = "Deterministically generated synthetic normal ATM transactions"
TRAINING_ROWS = 5000


def _synthetic_normal_features(n: int = TRAINING_ROWS, seed: int = 20261116) -> np.ndarray:
    rng = np.random.default_rng(seed)
    amount = np.clip(rng.lognormal(mean=np.log(3500.0), sigma=0.75, size=n), 100, 30000)
    hour = np.clip(rng.normal(loc=14.0, scale=4.0, size=n), 6, 23.5)
    tx_count = np.clip(rng.poisson(lam=1.4, size=n) + 1, 1, 7)
    failed_count = np.array([rng.binomial(int(count), 0.015) for count in tx_count], dtype=float)
    amount_ratio = np.clip(rng.lognormal(mean=0.0, sigma=0.35, size=n), 0.2, 4.0)
    txn_type = rng.integers(0, 2, size=n)

    hour_sin = np.sin(2.0 * np.pi * hour / 24.0)
    hour_cos = np.cos(2.0 * np.pi * hour / 24.0)
    matrix = np.column_stack([
        np.log1p(amount), hour_sin, hour_cos, tx_count, failed_count,
        amount_ratio, (txn_type == 0).astype(float), (txn_type == 1).astype(float),
    ])
    return matrix.astype(float)


@lru_cache(maxsize=1)
def get_model() -> IsolationForest:
    model = IsolationForest(
        n_estimators=200,
        contamination=0.025,
        random_state=42,
    )
    model.fit(_synthetic_normal_features())
    return model


def score_features(features: dict[str, float]) -> dict[str, Any]:
    vector = np.asarray([[float(features.get(name, 0.0)) for name in FEATURE_NAMES]], dtype=float)
    model = get_model()
    prediction = int(model.predict(vector)[0])
    decision_score = float(model.decision_function(vector)[0])
    return {
        "is_anomaly": prediction == -1,
        "decision_score": round(decision_score, 6),
        "model_version": MODEL_VERSION,
    }


def model_info() -> dict[str, Any]:
    return {
        "model": "IsolationForest",
        "version": MODEL_VERSION,
        "training_source": TRAINING_SOURCE,
        "training_rows": TRAINING_ROWS,
        "feature_names": FEATURE_NAMES,
        "data_notice": "Synthetic demo baseline; not trained on real customer or bank records.",
    }
