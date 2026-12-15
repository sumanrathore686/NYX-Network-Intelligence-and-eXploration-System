import argparse
import json

from analysis.traffic_classifier import TrafficClassifier


def main():
    parser = argparse.ArgumentParser(description="Train NYX communication-type classifier")
    parser.add_argument("dataset", help="Labelled CSV dataset")
    parser.add_argument("--evaluate", help="Evaluation CSV dataset")
    parser.add_argument("--model", default="models/traffic_classifier.joblib")
    parser.add_argument("--baseline", action="store_true", help="Train Logistic Regression instead")
    parser.add_argument("--target", default="communication_type")
    args = parser.parse_args()

    model_name = "logistic_regression" if args.baseline else "random_forest"
    classifier = TrafficClassifier(model_path=args.model).train(args.dataset, args.target, model_name)
    classifier.save(args.model)
    print(json.dumps({"trained_model": args.model, "model": model_name}, indent=2))

    if args.evaluate:
        evaluation = classifier.evaluate(args.evaluate, args.target)
        print(json.dumps(evaluation, indent=2))


if __name__ == "__main__":
    main()
