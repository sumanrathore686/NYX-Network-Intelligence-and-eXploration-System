
import joblib
import pandas as pd
from pathlib import Path

MODEL_FILE = Path("nyx_traffic_model.pkl")
DATA_FILE = Path("scenario_b_15s_cleaned.csv")

print("Loading trained NYX model...")

model = joblib.load(MODEL_FILE)

print("Model loaded successfully!")

df = pd.read_csv(DATA_FILE)

# Separate features and labels
X = df.drop(columns=["class1"])
y = df["class1"]

# Select five records for testing
sample = X.sample(5, random_state=42)
actual = y.loc[sample.index]

# Generate predictions
predictions = model.predict(sample)

print("\n========== NYX PREDICTION TEST ==========")

for i, (real, predicted) in enumerate(zip(actual, predictions), 1):
    print(f"\nRecord {i}")
    print("Actual traffic type    :", real)
    print("Predicted traffic type :", predicted)
    print("Result                 :", "CORRECT" if real == predicted else "INCORRECT")

print("\nAvailable traffic categories:")
print(model.classes_)
