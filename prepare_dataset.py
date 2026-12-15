
import pandas as pd
import numpy as np
from pathlib import Path
from io import StringIO

# --------------------------------------------------
# 1. Dataset configuration
# --------------------------------------------------

INPUT_FILE = Path(
    "hardware/Scenario B-ARFF/TimeBasedFeatures-Dataset-15s-AllinOne.arff"
)

OUTPUT_FILE = Path("scenario_b_15s_cleaned.csv")
REPORT_FILE = Path("preparation_report.txt")

columns = [
    "duration",
    "total_fiat",
    "total_biat",
    "min_fiat",
    "min_biat",
    "max_fiat",
    "max_biat",
    "mean_fiat",
    "mean_biat",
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
    "class1"
]

feature_columns = columns[:-1]

# --------------------------------------------------
# 2. Read ARFF data
# --------------------------------------------------

print("Reading dataset...")

with open(INPUT_FILE, "r", encoding="utf-8-sig") as file:
    lines = file.readlines()

data_start = None

for i, line in enumerate(lines):
    if line.strip().upper().startswith("@DATA"):
        data_start = i
        break

if data_start is None:
    print("Could not find @DATA in the file.")
    print("Last 15 lines of the header:")
    print("".join(lines[:30]))
    raise ValueError("ARFF data section not found.")

data = "".join(lines[data_start + 1:])
df = pd.read_csv(
    StringIO(data),
    header=None,
    names=columns,
    skipinitialspace=True
)

for col in feature_columns:
    df[col] = pd.to_numeric(df[col], errors="coerce")

df["class1"] = df["class1"].astype(str).str.strip()

original_count = len(df)

print("Original records:", original_count)

# --------------------------------------------------
# 3. Identify uninformative records
# --------------------------------------------------

diagnostic = df[feature_columns].replace(-1, np.nan)

uninformative = (
    diagnostic.isna().all(axis=1)
    | diagnostic.fillna(0).eq(0).all(axis=1)
)

uninformative_count = int(uninformative.sum())

df = df.loc[~uninformative].copy()

# --------------------------------------------------
# 4. Identify conflicting feature combinations
# --------------------------------------------------

# A feature combination is conflicting if it has
# more than one associated class label.

conflict_groups = (
    df.groupby(feature_columns, dropna=False)["class1"]
    .nunique()
)

conflict_keys = conflict_groups[conflict_groups > 1].index

conflict_mask = pd.MultiIndex.from_frame(
    df[feature_columns]
).isin(conflict_keys)

conflicting_count = int(conflict_mask.sum())

df = df.loc[~conflict_mask].copy()

# --------------------------------------------------
# 5. Remove exact duplicate records
# --------------------------------------------------

before_deduplication = len(df)

df = df.drop_duplicates()

duplicates_removed = before_deduplication - len(df)

# --------------------------------------------------
# 6. Handle invalid/missing feature values
# --------------------------------------------------

# -1 is treated as a missing-value marker.
df[feature_columns] = df[feature_columns].replace(-1, np.nan)

# Negative inter-arrival times other than -1
# are treated as invalid measurements.
df.loc[df["min_flowiat"] < 0, "min_flowiat"] = np.nan

# --------------------------------------------------
# 7. Save cleaned dataset
# --------------------------------------------------

df.to_csv(OUTPUT_FILE, index=False)

# --------------------------------------------------
# 8. Generate preparation report
# --------------------------------------------------

remaining_count = len(df)

report = []

report.append("NYX DATASET PREPARATION REPORT")
report.append("=" * 40)
report.append(f"Original records: {original_count}")
report.append(f"Uninformative records removed: {uninformative_count}")
report.append(f"Conflicting records removed: {conflicting_count}")
report.append(f"Exact duplicate records removed: {duplicates_removed}")
report.append(f"Final records: {remaining_count}")

report.append("\nRemaining records by class:")
report.append(df["class1"].value_counts().to_string())

report.append("\nMissing values by feature:")
report.append(df[feature_columns].isna().sum().to_string())

report_text = "\n".join(report)

REPORT_FILE.write_text(report_text, encoding="utf-8")

print("\n" + report_text)

print("\nCleaned dataset saved:", OUTPUT_FILE)
print("Report saved:", REPORT_FILE)
