
import csv
from pathlib import Path
from collections import defaultdict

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

# Count -1 values separately for every class
stats = defaultdict(lambda: defaultdict(int))
class_counts = defaultdict(int)

for row in records:
    label = row[-1]
    class_counts[label] += 1

    for index, feature in enumerate(attributes[:-1]):
        if row[index] == "-1":
            stats[label][feature] += 1

print("\n===== -1 DISTRIBUTION BY CLASS =====")

for label in sorted(class_counts):
    print(f"\n{label} ({class_counts[label]} records)")

    for feature, count in stats[label].items():
        if count:
            print(f"  {feature}: {count}")

print("\n===== NUMERIC VALIDITY CHECK =====")

for index, feature in enumerate(attributes[:-1]):
    invalid = 0

    for row in records:
        try:
            value = float(row[index])
            if not (value == value):  # NaN check
                invalid += 1
        except ValueError:
            invalid += 1

    if invalid:
        print(feature, "invalid:", invalid)
