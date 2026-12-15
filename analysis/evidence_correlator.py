class EvidenceCorrelator:
    """Combine flow, service, pattern, network and classifier evidence."""

    def correlate(self, flow, features, service, prediction, direction, alerts):
        supporting = []
        conflicting = []
        if features:
            if features["inbound_bytes"] > features["outbound_bytes"] * 2:
                supporting.append("Inbound traffic substantially exceeds outbound traffic.")
            elif features["outbound_bytes"] > features["inbound_bytes"] * 2:
                supporting.append("Outbound traffic substantially exceeds inbound traffic.")
            if features["duration_seconds"] >= 60:
                supporting.append("Flow has sustained activity lasting at least 60 seconds.")
            if features["bidirectional_ratio"] >= 0.35:
                supporting.append("Traffic is meaningfully bidirectional.")
            if features["packets_per_second"] > 0 and features["reliable_rate"]:
                supporting.append("A measurable packet rate was observed.")

        for alert in alerts:
            alert_type = alert.get("type", "")
            if alert_type in ("LARGE_INBOUND_TRANSFER", "LARGE_OUTBOUND_TRANSFER",
                              "HIGH_VOLUME_FLOW", "PERIODIC_COMMUNICATION"):
                supporting.append(alert.get("description", alert_type))

        if prediction["confidence_category"] == "Low":
            conflicting.append("The model confidence is low; class prediction is uncertain.")
        if service and service.get("confidence") == "Port-based":
            conflicting.append("Service identification is only port-based.")

        return {
            "flow_id": flow["flow_id"],
            "protocol": flow["protocol"],
            "source": (flow["src_ip"], flow["src_port"]),
            "destination": (flow["dst_ip"], flow["dst_port"]),
            "canonical_endpoint_1": flow["endpoint_1"],
            "canonical_endpoint_2": flow["endpoint_2"],
            "traffic_direction": direction,
            "identified_service": service,
            "predicted_communication_type": prediction["communication_type"],
            "confidence": prediction["confidence"],
            "confidence_category": prediction["confidence_category"],
            "insufficient_evidence": prediction.get("insufficient_evidence", False),
            "classification_status": prediction.get("classification_status", "unknown"),
            "probabilities": prediction.get(
                "probabilities", prediction.get("class_probabilities", {})
            ),
            "supporting_evidence": supporting,
            "behavioral_patterns": [alert["type"] for alert in alerts],
            "related_alerts": alerts,
            "conflicting_evidence": conflicting,
            "observation_limitations": prediction["limitations"] + [
                "Encrypted application payload was not decrypted.",
                "Observable metadata may resemble multiple communication types.",
            ],
            "supporting_features": features or {},
            "feature_importance": prediction.get("feature_importance", {}),
            "model_available": prediction["model_available"],
        }
