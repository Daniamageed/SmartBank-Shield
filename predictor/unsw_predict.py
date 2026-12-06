"""UNSW-NB15 binary NIDS predictor, kept separate from the legacy CICIDS model."""
from pathlib import Path
from typing import Any, Dict
import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "models" / "unsw_nb15" / "unsw_nb15_random_forest.joblib"


class UNSWNB15Predictor:
    def __init__(self, artifact_path: Path = ARTIFACT):
        if not artifact_path.exists():
            raise FileNotFoundError(f"UNSW-NB15 model artifact not found: {artifact_path}")
        bundle = joblib.load(artifact_path)
        self.model = bundle["model"]
        self.feature_columns = list(bundle["feature_columns"])
        self.categorical_columns = list(bundle.get("categorical_columns", []))
        self.numeric_columns = list(bundle.get("numeric_columns", []))
        self.dataset = bundle.get("dataset", "UNSW-NB15")

    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(features, dict) or not features:
            raise ValueError("features must be a non-empty object using UNSW-NB15 feature names")
        missing = [name for name in self.feature_columns if name not in features]
        if missing:
            raise ValueError("Missing UNSW-NB15 features: " + ", ".join(missing))
        row = {name: features[name] for name in self.feature_columns}
        frame = pd.DataFrame([row], columns=self.feature_columns)
        # Mirror training-time normalization exactly: trim categories and coerce numeric
        # values (including blank strings) to NaN for the fitted imputers.
        for column in self.categorical_columns:
            frame[column] = frame[column].astype("string").str.strip().replace({"": pd.NA, "-": "unknown"})
        for column in self.numeric_columns:
            frame[column] = pd.to_numeric(frame[column], errors="coerce")
        prediction = int(self.model.predict(frame)[0])
        probabilities = self.model.predict_proba(frame)[0]
        classes = list(self.model.classes_)
        confidence = float(max(probabilities))
        attack_probability = float(probabilities[classes.index(1)]) if 1 in classes else 0.0
        is_attack = prediction == 1
        return {
            "model": "UNSW-NB15 Random Forest",
            "dataset": self.dataset,
            "prediction": "Attack" if is_attack else "Normal",
            "label": prediction,
            "status": "Unpassed" if is_attack else "Passed",
            "is_intrusion": is_attack,
            "confidence": round(confidence, 6),
            "attack_probability": round(attack_probability, 6),
            "features_count": len(self.feature_columns),
        }

    def predict_single(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """Legacy-compatible adapter for services that consume a single-flow result."""
        prediction = self.predict(features)
        is_attack = prediction["is_intrusion"]
        return {
            "raw_label": str(prediction["label"]),
            "predicted_attack": prediction["prediction"],
            "confidence": prediction["confidence"],
            "is_intrusion": is_attack,
            "model_source": prediction["model"],
        }

    def predict_batch(self, rows: list[Dict[str, Any]]) -> list[Dict[str, Any]]:
        if not rows:
            return []
        missing = [
            name for name in self.feature_columns
            if any(name not in row for row in rows)
        ]
        if missing:
            raise ValueError("Missing UNSW-NB15 features: " + ", ".join(missing))
        frame = pd.DataFrame(
            [{name: row[name] for name in self.feature_columns} for row in rows],
            columns=self.feature_columns,
        )
        for column in self.categorical_columns:
            frame[column] = frame[column].astype("string").str.strip().replace({"": pd.NA, "-": "unknown"})
        for column in self.numeric_columns:
            frame[column] = pd.to_numeric(frame[column], errors="coerce")
        predictions = [int(value) for value in self.model.predict(frame)]
        probabilities = self.model.predict_proba(frame)
        classes = list(self.model.classes_)
        attack_index = classes.index(1) if 1 in classes else None
        results = []
        for prediction, probability_row in zip(predictions, probabilities):
            confidence = float(max(probability_row))
            attack_probability = float(probability_row[attack_index]) if attack_index is not None else 0.0
            results.append({
                "model": "UNSW-NB15 Random Forest",
                "dataset": self.dataset,
                "prediction": "Attack" if prediction == 1 else "Normal",
                "label": prediction,
                "status": "Unpassed" if prediction == 1 else "Passed",
                "is_intrusion": prediction == 1,
                "confidence": round(confidence, 6),
                "attack_probability": round(attack_probability, 6),
                "features_count": len(self.feature_columns),
            })
        return results


_instance = None

def get_unsw_predictor() -> UNSWNB15Predictor:
    global _instance
    if _instance is None:
        _instance = UNSWNB15Predictor()
    return _instance
