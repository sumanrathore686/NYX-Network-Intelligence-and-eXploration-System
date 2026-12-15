
import csv
import pandas as pd
from pathlib import Path

path = Path(
    "hardware/Scenario B-ARFF/"
    "TimeBasedFeatures-Dataset-15s-AllinOne.arff"
)

attributes = []
records = []
reading_data = False

with open(path, encoding="utf-8") as file:
    for line in file:
        line = line.strip()

        if not line or line.startswith("%"):
            continue

        if line.upper().startswith("@ATTRIBUTE"):
            attributes.append(line.split()[1])

        elif line.upper().startswith("@DATA"):
            reading_data = True

        elif reading_data:
            row = next(csv.reader([line]))
            if len(row) == len(attributes):
                records.append(row)

df = pd.DataFrame(records, columns=attributes)

features = attributes[:-1]

for col in features:
    df[col] = pd.to_numeric(df[col], errors="coerce")

# Convert unavailable markers to NaN
X = df[features].replace(-1, float("nan"))

# A record is uninformative if all features are
# missing or zero.
uninformative = X.isna().all(axis=1) | X.fillna(0).eq(0).all(axis=1)

print("Total records:", len(df))
print("Uninformative records:", uninformative.sum())

print("\nUninformative records by class:")
print(df.loc[uninformative, "class1"].value_counts())

print("\nInformative records by class:")
print(df.loc[~uninformative, "class1"].value_counts())
