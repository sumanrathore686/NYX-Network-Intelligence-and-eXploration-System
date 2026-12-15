import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier


COMMUNICATION_CLASSES = (
    "Video conferencing",
    "Audio/voice communication",
    "Video streaming",
    "Web browsing",
    "Online gaming",
    "File transfer",
    "Background synchronization",
    "Unknown / Insufficient evidence",
)


def numeric_feature_names(features):
    return [
        key for key, value in features.items()
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    ]


class TrafficClassifier:
    def __init__(self, confidence_threshold=0.55, model_path=None):
        self.confidence_threshold = confidence_threshold
        self.model_path = Path(model_path) if model_path else None
        self.pipeline = None
        self.feature_names = []

    def train(self, dataset_path, target_column="communication_type", model_name="random_forest"):
        frame = pd.read_csv(dataset_path)
        if target_column not in frame.columns:
            raise ValueError("Dataset is missing target column: " + target_column)
        if frame.empty:
            raise ValueError("Dataset contains no records")

        X = frame.drop(columns=[target_column])
        X = X.select_dtypes(include=["number"])
        y = frame[target_column]
        self.feature_names = list(X.columns)

        numeric = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
        ])
        preprocessing = ColumnTransformer([("numeric", numeric, self.feature_names)])

        if model_name == "logistic_regression":
            classifier = LogisticRegression(max_iter=1000, class_weight="balanced")
            preprocessing = ColumnTransformer([
                ("numeric", Pipeline([
                    ("imputer", SimpleImputer(strategy="median")),
                    ("scale", StandardScaler()),
                ]), self.feature_names)
            ])
        else:
            classifier = RandomForestClassifier(
                n_estimators=300,
                random_state=42,
                class_weight="balanced",
                n_jobs=-1,
            )

        self.pipeline = Pipeline([
            ("preprocess", preprocessing),
            ("classifier", classifier),
        ])
        self.pipeline.fit(X, y)
        return self

    def evaluate(self, dataset_path, target_column="communication_type"):
        frame = pd.read_csv(dataset_path)
        X = frame.drop(columns=[target_column]).select_dtypes(include=["number"])
        y = frame[target_column]
        predictions = self.pipeline.predict(X)
        labels = sorted(set(y) | set(predictions))
        report = classification_report(y, predictions, labels=labels, output_dict=True, zero_division=0)
        return {
            "accuracy": accuracy_score(y, predictions),
            "precision_macro": precision_score(y, predictions, average="macro", zero_division=0),
            "recall_macro": recall_score(y, predictions, average="macro", zero_division=0),
            "f1_macro": f1_score(y, predictions, average="macro", zero_division=0),
            "confusion_matrix": confusion_matrix(y, predictions, labels=labels).tolist(),
            "labels": labels,
            "per_class": report,
        }

    def predict(self, features):
        if self.pipeline is None:
            return {
                "communication_type": "Unknown / Insufficient evidence",
                "confidence": 0.0,
                "confidence_category": "Insufficient",
                "model_available": False,
                "insufficient_evidence": True,
                "classification_status": "insufficient_evidence",
                "probabilities": {},
                "feature_importance": {},
                "limitations": ["No trained model is loaded."],
            }
        row = pd.DataFrame([{
            name: features.get(name)
            for name in self.feature_names
        }])
        probabilities = self.pipeline.predict_proba(row)[0]
        index = int(probabilities.argmax())
        classes = list(self.pipeline.named_steps["classifier"].classes_)
        confidence = float(probabilities[index])
        predicted = classes[index]
        ranked_scores = sorted(
            (float(score) for score in probabilities), reverse=True
        )
        runner_up_score = ranked_scores[1] if len(ranked_scores) > 1 else 0.0
        insufficient_evidence = not bool(features.get("reliable_rate", False))
        if confidence < self.confidence_threshold:
            predicted = "Unknown / Insufficient evidence"

        if insufficient_evidence:
            classification_status = "insufficient_evidence"
        elif confidence < self.confidence_threshold:
            classification_status = "low_confidence"
        elif confidence - runner_up_score <= 0.08:
            classification_status = "ambiguous"
        elif predicted == "Unknown / Insufficient evidence":
            classification_status = "unknown"
        else:
            classification_status = "classified"

        category = "Low"
        if confidence >= 0.80:
            category = "High"
        elif confidence >= 0.55:
            category = "Moderate"

        return {
            "communication_type": predicted,
            "confidence": confidence,
            "confidence_category": category,
            "model_available": True,
            "insufficient_evidence": insufficient_evidence,
            "classification_status": classification_status,
            "probabilities": {
                str(label): float(probability)
                for label, probability in zip(classes, probabilities)
            },
            "feature_importance": self.feature_importance(features),
            "limitations": [
                "Prediction is probabilistic and based on observable encrypted-flow metadata.",
                "Confidence is not calibrated unless the model is calibrated with representative data.",
            ],
        }

    def feature_importance(self, features):
        classifier = self.pipeline.named_steps["classifier"]
        values = getattr(classifier, "feature_importances_", None)
        if values is None:
            return {}
        return {
            name: float(value)
            for name, value in sorted(
                zip(self.feature_names, values),
                key=lambda item: item[1],
                reverse=True,
            )[:10]
        }

    def save(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({
            "pipeline": self.pipeline,
            "feature_names": self.feature_names,
            "confidence_threshold": self.confidence_threshold,
        }, path)

    def load(self, path):
        path = Path(path)
        if not path.exists():
            return False
        state = joblib.load(path)
        self.pipeline = state["pipeline"]
        self.feature_names = state["feature_names"]
        self.confidence_threshold = state.get("confidence_threshold", 0.55)
        return True
