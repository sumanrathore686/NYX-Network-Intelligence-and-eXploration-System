from math import isfinite
from numbers import Real
from pathlib import Path

import joblib
import pandas as pd


SCENARIO_B_FEATURE_NAMES = (
    "duration",
    "flowPktsPerSecond",
    "flowBytesPerSecond",
    "min_flowiat",
    "max_flowiat",
    "mean_flowiat",
    "std_flowiat",
    "min_active",
    "mean_active",
    "max_active",
    "std_active",
    "min_idle",
    "mean_idle",
    "max_idle",
    "std_idle",
)

_REQUIRED_EVIDENCE_FEATURES = SCENARIO_B_FEATURE_NAMES[:7]
_UNKNOWN_CLASS = "Unknown / Insufficient evidence"
_DEFAULT_MODEL_PATH = (
    Path(__file__).resolve().parents[1] / "nyx_traffic_model_15features.pkl"
)


class ScenarioBTrafficClassifier:
    """Inference adapter for the saved ISCXFlowMeter Scenario B model."""

    def __init__(self, model_path=None):
        self.model_path = Path(model_path) if model_path else _DEFAULT_MODEL_PATH
        self.model = joblib.load(self.model_path)
        model_features = tuple(getattr(self.model, "feature_names_in_", ()))
        if model_features != SCENARIO_B_FEATURE_NAMES:
            raise ValueError(
                "Saved model feature names/order do not match the Scenario B contract."
            )

        steps = getattr(self.model, "named_steps", {})
        imputer = steps.get("imputer")
        classifier = steps.get("classifier")
        if (
            imputer is None
            or getattr(imputer, "strategy", None) != "median"
            or not getattr(imputer, "add_indicator", False)
        ):
            raise ValueError(
                "Saved model does not contain its expected median imputer "
                "with missing-value indicators."
            )
        if not hasattr(self.model, "predict_proba"):
            raise ValueError("Saved model does not support class probabilities.")
        if hasattr(classifier, "n_jobs"):
            classifier.n_jobs = 1

    @staticmethod
    def _insufficient(reason):
        return {
            "predicted_class": _UNKNOWN_CLASS,
            "communication_type": _UNKNOWN_CLASS,
            "class_probabilities": {},
            "probabilities": {},
            "confidence": 0.0,
            "confidence_category": "Insufficient",
            "model_available": True,
            "insufficient_evidence": True,
            "classification_status": "insufficient_evidence",
            "feature_importance": {},
            "limitations": [
                reason,
                "This experimental model uses observable flow metadata; it does not decrypt traffic.",
            ],
        }

    def predict(self, features):
        return self.predict_many([features])[0]

    def predict_many(self, feature_rows):
        results = [None] * len(feature_rows)
        valid_rows = []
        valid_indices = []

        for index, features in enumerate(feature_rows):
            if not hasattr(features, "get"):
                results[index] = self._insufficient("Flow features are unavailable.")
                continue

            packet_count = features.get("packet_count")
            if (
                not isinstance(packet_count, Real)
                or isinstance(packet_count, bool)
                or packet_count < 2
            ):
                results[index] = self._insufficient(
                    "At least two packets are required for a training-compatible flow."
                )
                continue

            row = {}
            invalid_feature = None
            for name in SCENARIO_B_FEATURE_NAMES:
                value = features.get(name)
                if value is None:
                    row[name] = float("nan")
                elif (
                    isinstance(value, Real)
                    and not isinstance(value, bool)
                    and isfinite(float(value))
                ):
                    row[name] = float(value)
                else:
                    invalid_feature = name
                    break
            if invalid_feature is not None:
                results[index] = self._insufficient(
                    "Flow feature is missing or invalid: " + invalid_feature
                )
                continue

            missing_evidence = [
                name for name in _REQUIRED_EVIDENCE_FEATURES
                if pd.isna(row[name])
            ]
            if missing_evidence:
                results[index] = self._insufficient(
                    "Required timing evidence is missing: "
                    + ", ".join(missing_evidence)
                )
                continue
            if row["duration"] <= 0:
                results[index] = self._insufficient(
                    "A positive observed flow duration is required."
                )
                continue

            valid_rows.append(row)
            valid_indices.append(index)

        if not valid_rows:
            return results

        classes = self.model.named_steps["classifier"].classes_
        for start in range(0, len(valid_rows), 512):
            batch_rows = valid_rows[start:start + 512]
            input_frame = pd.DataFrame(
                [
                    [row[name] for name in SCENARIO_B_FEATURE_NAMES]
                    for row in batch_rows
                ],
                columns=SCENARIO_B_FEATURE_NAMES,
            )
            probability_rows = self.model.predict_proba(input_frame)
            for offset, probabilities in enumerate(probability_rows):
                results[valid_indices[start + offset]] = (
                    self._prediction_from_probabilities(probabilities, classes)
                )
        return results

    @staticmethod
    def _prediction_from_probabilities(probabilities, classes):
        index = int(probabilities.argmax())
        predicted_class = str(classes[index])
        confidence = float(probabilities[index])

        confidence_category = "Low"
        if confidence >= 0.80:
            confidence_category = "High"
        elif confidence >= 0.55:
            confidence_category = "Moderate"

        class_probabilities = {
            str(label): float(probability)
            for label, probability in zip(classes, probabilities)
        }
        ranked_scores = sorted(class_probabilities.values(), reverse=True)
        classification_status = (
            "ambiguous"
            if len(ranked_scores) > 1 and ranked_scores[0] - ranked_scores[1] <= 0.08
            else "classified"
        )
        return {
            "predicted_class": predicted_class,
            "communication_type": predicted_class,
            "class_probabilities": class_probabilities,
            "probabilities": class_probabilities,
            "confidence": confidence,
            "confidence_category": confidence_category,
            "model_available": True,
            "insufficient_evidence": False,
            "classification_status": classification_status,
            "feature_importance": {},
            "limitations": [
                "Class probabilities are model scores and are not calibrated.",
                "This experimental model uses observable flow metadata; it does not decrypt traffic or identify unsupported application contents.",
            ],
        }
