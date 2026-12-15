
import csv
from pathlib import Path
import numpy as np
import pandas as pd

file_path = Path(
    "hardware/Scenario B-ARFF/"
    "TimeBasedFeatures-Dataset-15s-AllinOne.arff"
)

attributes = []
records = []
reading_data = False

with open(file_path, "r", encoding="utf-8") as file:
    for line in file:
        line = line.strip()

        if not line or line.startswith("%"):
            continue

        if line.upper().startswith("@ATTRIBUTE"):
            attributes.append(line.split()[1])

        elif line.upper().startswith("@DATA"):
            reading_data = True

        elif reading_data:
            values = next(csv.reader([line]))
            if len(values) == len(attributes):
                records.append(values)

df = pd.DataFrame(records, columns=attributes)

# Convert feature columns into numerical values
for column in attributes[:-1]:
    df[column] = pd.to_numeric(df[column], errors="coerce")

# Treat -1 as unavailable for this analysis
features = df[attributes[:-1]].replace(-1, np.nan)

print("\n========== FEATURE ANALYSIS ==========")

summary = pd.DataFrame({
    "Missing_Count": features.isna().sum(),
    "Missing_Percentage": features.isna().mean() * 100,
    "Minimum": features.min(),
    "Maximum": features.max(),
    "Mean": features.mean(),
    "Median": features.median(),
    "Unique_Values": features.nunique()
})

print(summary.round(3).to_string())

print("\n========== CLASS COUNTS ==========")
print(df["class1"].value_counts())
