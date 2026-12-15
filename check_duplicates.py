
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

# Find duplicated feature combinations
duplicate_mask = df.duplicated(
    subset=features,
    keep=False
)

duplicates = df[duplicate_mask]

print("Total duplicated rows:", len(duplicates))

# Check whether identical features have different labels
label_counts = (
    duplicates.groupby(features, dropna=False)["class1"]
    .nunique()
)

conflicts = label_counts[label_counts > 1]

print("Feature combinations with conflicting labels:", len(conflicts))

if len(conflicts):
    print("\nExamples of conflicting records:")

    example_features = conflicts.index[0]

    if not isinstance(example_features, tuple):
        example_features = (example_features,)

    mask = pd.Series(True, index=df.index)

    for feature, value in zip(features, example_features):
        mask &= df[feature] == value

    print(df[mask].to_string(index=False))

print("\nDuplicate rows by class:")
print(duplicates["class1"].value_counts())
