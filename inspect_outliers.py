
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

for col in attributes[:-1]:
    df[col] = pd.to_numeric(df[col], errors="coerce")

print("\n===== NEGATIVE VALUES OTHER THAN -1 =====")

for col in attributes[:-1]:
    bad = df[(df[col] < 0) & (df[col] != -1)]

    if not bad.empty:
        print(f"\n{col}: {len(bad)} records")
        print(bad[[col, "class1"]].head(10).to_string())

print("\n===== EXTREME VALUES =====")

for col in [
    "duration",
    "min_flowiat",
    "max_flowiat",
    "flowPktsPerSecond",
    "flowBytesPerSecond"
]:
    print(f"\nTop 5 values: {col}")

    print(
        df.nlargest(5, col)[[col, "class1"]]
        .to_string(index=False)
    )
