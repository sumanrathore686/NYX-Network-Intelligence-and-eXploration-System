
from pathlib import Path
import csv
from collections import Counter

# Dataset location
file_path = Path(
    "hardware/Scenario B-ARFF/"
    "TimeBasedFeatures-Dataset-15s-AllinOne.arff"
)

attributes = []
records = []
reading_data = False

# Read the ARFF file
with open(file_path, "r", encoding="utf-8") as file:

    for line in file:

        line = line.strip()

        if not line or line.startswith("%"):
            continue

        if line.upper().startswith("@ATTRIBUTE"):
            attribute_name = line.split()[1]
            attributes.append(attribute_name)

        elif line.upper().startswith("@DATA"):
            reading_data = True

        elif reading_data:
            values = next(csv.reader([line]))

            if len(values) != len(attributes):
                print("Invalid row:", values)
                continue

            records.append(values)


# Basic dataset information
print("\n========== DATASET SUMMARY ==========")

print("Total records:", len(records))
print("Total columns:", len(attributes))

print("\nFeatures:")
for feature in attributes[:-1]:
    print("-", feature)

print("\nTarget column:", attributes[-1])


# Class distribution
labels = Counter(row[-1] for row in records)

print("\n========== CLASS DISTRIBUTION ==========")

for label, count in labels.most_common():
    percentage = count / len(records) * 100

    print(
        f"{label:12s} : "
        f"{count:5d} records "
        f"({percentage:.2f}%)"
    )


# Inspect -1 values
print("\n========== -1 VALUES ==========")

for index, feature in enumerate(attributes[:-1]):

    count = sum(
        row[index] == "-1"
        for row in records
    )

    if count:
        print(f"{feature:20s}: {count}")


# Duplicate records
unique_records = len(set(tuple(row) for row in records))

print("\nUnique records:", unique_records)
print("Duplicate records:", len(records) - unique_records)

print("\nDataset inspection completed.")
