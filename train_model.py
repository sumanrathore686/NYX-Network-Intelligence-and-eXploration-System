
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score
)

# 1. Load cleaned dataset
print("Loading cleaned dataset...")

df = pd.read_csv("scenario_b_15s_cleaned.csv")

X = df.drop(columns=["class1"])
y = df["class1"]

print("Total records:", len(df))
print("Total features:", X.shape[1])
print("Classes:", sorted(y.unique()))

# 2. Split into training and testing sets
# Stratification preserves class proportions.

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))

# 3. Build the ML pipeline

model = Pipeline([
    (
        "imputer",
        SimpleImputer(
            strategy="median",
            add_indicator=True
        )
    ),
    (
        "classifier",
        RandomForestClassifier(
            n_estimators=300,
            class_weight="balanced_subsample",
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1
        )
    )
])

# 4. Train
print("\nTraining Random Forest...")

model.fit(X_train, y_train)

print("Training completed!")

# 5. Predict on unseen test records
predictions = model.predict(X_test)

# 6. Evaluate
print("\n========== MODEL EVALUATION ==========")

print(
    "Accuracy:",
    round(accuracy_score(y_test, predictions), 4)
)

print(
    "Balanced Accuracy:",
    round(balanced_accuracy_score(y_test, predictions), 4)
)

print(
    "Macro F1-score:",
    round(
        f1_score(
            y_test,
            predictions,
            average="macro"
        ),
        4
    )
)

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        zero_division=0
    )
)

print("\nConfusion Matrix:")

labels = sorted(y.unique())

matrix = confusion_matrix(
    y_test,
    predictions,
    labels=labels
)

print("Class order:", labels)
print(matrix)

# 7. Save trained model
joblib.dump(model, "nyx_traffic_model.pkl")

print("\nModel saved as nyx_traffic_model.pkl")
