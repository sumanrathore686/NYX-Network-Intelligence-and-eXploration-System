
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    f1_score,
    classification_report
)

# 1. Load the prepared dataset
df = pd.read_csv("scenario_b_15s_cleaned.csv")

X = df.drop(columns=["class1"])
y = df["class1"]

# 2. Remove the questionable FIAT/BIAT features
fiat_biat_features = [
    "total_fiat", "total_biat",
    "min_fiat", "min_biat",
    "max_fiat", "max_biat",
    "mean_fiat", "mean_biat"
]

X_reduced = X.drop(columns=fiat_biat_features)

# 3. Use the same train/test split as the original model
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

X_train_reduced = X_train.drop(columns=fiat_biat_features)
X_test_reduced = X_test.drop(columns=fiat_biat_features)

# 4. Load the original model
original_model = joblib.load("nyx_traffic_model.pkl")

# 5. Train the reduced-feature model
reduced_model = Pipeline([
    ("imputer", SimpleImputer(
        strategy="median",
        add_indicator=True
    )),
    ("classifier", RandomForestClassifier(
        n_estimators=300,
        class_weight="balanced_subsample",
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1
    ))
])

reduced_model.fit(X_train_reduced, y_train)

# 6. Generate predictions
original_predictions = original_model.predict(X_test)
reduced_predictions = reduced_model.predict(X_test_reduced)

# 7. Compare performance
models = {
    "Original 23-feature model": original_predictions,
    "Reduced 15-feature model": reduced_predictions
}

print("\nNYX MODEL COMPARISON")
print("=" * 55)

for name, predictions in models.items():
    print(f"\n{name}")
    print("-" * 45)

    print("Accuracy:",
          round(accuracy_score(y_test, predictions), 4))

    print("Balanced Accuracy:",
          round(balanced_accuracy_score(y_test, predictions), 4))

    print("Macro F1:",
          round(f1_score(y_test, predictions, average="macro"), 4))

# 8. Detailed report for the reduced model
print("\nREDUCED MODEL CLASSIFICATION REPORT")
print("=" * 55)

print(classification_report(
    y_test,
    reduced_predictions,
    zero_division=0
))

# 9. Save separately; do not overwrite the original
joblib.dump(
    reduced_model,
    "nyx_traffic_model_15features.pkl"
)

print("\nReduced model saved successfully.")
print("Features used:", len(X_reduced.columns))
print("Original model remains unchanged.")
