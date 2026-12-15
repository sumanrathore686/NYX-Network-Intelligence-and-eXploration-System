# NYX Feature Compatibility Audit

## Scope and evidence

This audit compares the 15 input columns of `nyx_traffic_model_15features.pkl`
with the current live flow feature extractor and the ISCXFlowMeter source code.
It is a compatibility audit, not a claim that the trained model has been
validated on live traffic.

Evidence inspected:

- The local 15-second Scenario B ARFF header in
  `hardware/Scenario B-ARFF/TimeBasedFeatures-Dataset-15s.arff` and the
  all-in-one dataset used by `prepare_dataset.py`.
- ISCXFlowMeter's [`BasicFlow.java`](https://github.com/ahlashkari/ISCXFlowMeter/blob/master/src/main/java/iscx/cs/unb/ca/ifm/data/BasicFlow.java),
  [`FlowGenerator.java`](https://github.com/ahlashkari/ISCXFlowMeter/blob/master/src/main/java/iscx/cs/unb/ca/ifm/flowgen/FlowGenerator.java),
  [`BasicPacketInfo.java`](https://github.com/ahlashkari/ISCXFlowMeter/blob/master/src/main/java/iscx/cs/unb/ca/ifm/data/BasicPacketInfo.java),
  [`PacketReader.java`](https://github.com/ahlashkari/ISCXFlowMeter/blob/master/src/main/java/iscx/cs/unb/ca/ifm/reader/PacketReader.java),
  [`InitIscxFlowMeter.java`](https://github.com/ahlashkari/ISCXFlowMeter/blob/master/src/main/java/iscx/cs/unb/ca/ifm/InitIscxFlowMeter.java),
  and the [ISCXFlowMeter README](https://github.com/ahlashkari/ISCXFlowMeter/blob/master/README.md).
- NYX's `analysis/flow_feature_extractor.py`, `analysis/flow_tracker.py`,
  `analysis/packet_parser.py`, `prepare_dataset.py`, and `compare_models.py`.
- The saved reduced model's metadata, loaded read-only: its
  `feature_names_in_` is the 15-column order below; its pipeline uses
  `SimpleImputer(strategy="median", add_indicator=True)` followed by a random
  forest.

The ISCXFlowMeter README states that flows are bidirectional and that the first
packet defines forward versus backward. `PacketReader.java` obtains packet
timestamps in microseconds for IPv4. `BasicFlow.java` computes duration as
last-seen timestamp minus first timestamp, documents duration as microseconds,
and computes the flow rates using duration converted to seconds. Its byte
counter is incremented with `BasicPacketInfo.getPayloadBytes()` (transport
payload), not captured frame length.

## Per-feature comparison

| Model feature | ISCXFlowMeter source definition and unit | NYX live implementation after this audit | Compatibility finding |
|---|---|---|---|
| `duration` | `flowLastSeen - flowStartTime`; packet timestamp difference in **microseconds**. | Adds `duration` in **microseconds**; keeps legacy `duration_seconds`. | Compatible when timestamps are valid and flow boundaries match. A one-packet flow has zero observed duration; the inference adapter rejects it. |
| `flowPktsPerSecond` | `packetCount / (flowDuration / 1,000,000)`; **packets/second**. | Adds this model field using packet count and observed duration in seconds. | Compatible for positive-duration flows with matching boundaries. It is missing when duration cannot be measured or is zero; it is not fabricated as a model input. |
| `flowBytesPerSecond` | `(forwardBytes + backwardBytes) / (flowDuration / 1,000,000)`; **transport-payload bytes/second**, because source byte counters add each packet's payload length. | Adds this model field using `total_payload_bytes`; keeps legacy `bytes_per_second` based on captured frame length. | Model feature now uses the training numerator. Legacy NYX behavior remains available separately. |
| `min_flowiat` | Minimum of `current packet timestamp - previous flow packet timestamp`; **microseconds**. | Adds `min_flowiat` in **microseconds**, retaining `min_interarrival` in seconds. | Compatible for valid in-order timestamps. Timing features are missing if any timestamp is absent or out of order. |
| `max_flowiat` | Maximum of sequential flow-packet timestamp gaps; **microseconds**. | Adds `max_flowiat` in **microseconds**. | Compatible for valid in-order timestamps; missing when timing validity fails. |
| `mean_flowiat` | Arithmetic mean of sequential flow-packet timestamp gaps (`SummaryStatistics`); **microseconds**. | Adds `mean_flowiat` in **microseconds**. | Compatible for valid in-order timestamps; missing when timing validity fails. |
| `std_flowiat` | `SummaryStatistics` sample standard deviation of sequential gaps; **microseconds**. | Adds `std_flowiat` in **microseconds**, using sample standard deviation and zero for one measured gap. | Matches the source statistic for valid in-order timestamps. |
| `min_active` | Minimum recorded active-segment duration; **microseconds**. An active segment is closed only when the next packet arrives after a gap strictly greater than the activity timeout; only positive active durations are recorded. | Adds source-style active segment tracking with the confirmed 5,000,000-microsecond timeout; emits missing when there are no recorded samples. | Compatible with the confirmed source configuration for observed closed segments. The source does not flush the final active segment at flow end. |
| `mean_active` | Mean of recorded active-segment durations; **microseconds**. | Same source-style samples, in **microseconds**; missing when there are no recorded samples. | Compatible for observed closed segments; no-sample values pass through the saved model imputer. |
| `max_active` | Maximum recorded active-segment duration; **microseconds**. | Same source-style samples, in **microseconds**; missing when there are no recorded samples. | Compatible for observed closed segments; no-sample values pass through the saved model imputer. |
| `std_active` | Sample standard deviation of recorded active-segment durations; **microseconds**. | Same source-style samples, in **microseconds**; zero for one sample, missing for no samples. | Compatible for observed closed segments; no-sample values pass through the saved model imputer. |
| `min_idle` | Minimum observed idle gap, recorded when the gap between a packet and the current active-segment end is strictly greater than the activity timeout; **microseconds**. | Adds source-style idle samples using the confirmed 5-second threshold; emits missing when there are no recorded samples. | Compatible for observed gaps and the confirmed threshold. The feature is not the minimum of all inter-arrival times. |
| `mean_idle` | Mean of recorded idle-gap samples; **microseconds**. | Same source-style samples, in **microseconds**; missing when there are no recorded samples. | Compatible for observed gaps; no-sample values pass through the saved model imputer. |
| `max_idle` | Maximum of recorded idle-gap samples; **microseconds**. | Same source-style samples, in **microseconds**; missing when there are no recorded samples. | Compatible for observed gaps; no-sample values pass through the saved model imputer. |
| `std_idle` | Sample standard deviation of recorded idle-gap samples; **microseconds**. | Same source-style samples, in **microseconds**; zero for one sample, missing for no samples. | Compatible for observed gaps; no-sample values pass through the saved model imputer. |

`SummaryStatistics` receives one flow-IAT sample for each packet added after the
first. In the source, forward/backward direction is relative to the first
packet, not to NYX's `Inbound`/`Outbound` network-context labels. The reduced
model omits the eight directional FIAT/BIAT fields, so those fields are not
part of its input.

## Mismatches and unresolved source details

1. **Duration and timing units:** NYX's relevant elapsed-time features are
   seconds; the dataset/source values are microseconds. Duration and every
   inter-arrival/active/idle statistic require a `seconds * 1_000_000`
   conversion before model inference.
2. **Byte-rate numerator:** NYX's byte rate is based on captured frame length;
   ISCXFlowMeter's byte rate is based on transport payload bytes. These are not
   interchangeable.
3. **Inter-arrival standard deviation:** NYX currently computes population
   standard deviation; ISCXFlowMeter uses `SummaryStatistics` standard
   deviation. Their conventions differ.
4. **Active/idle threshold provenance:** ISCXFlowMeter accepts the activity
   timeout as a generator parameter. The user confirmed that the local Scenario
   B dataset uses the checked-in sample initializer, which passes `5_000_000`
   microseconds (5 seconds). The ARFF itself still contains no threshold
   metadata.
5. **No-period values:** ISCXFlowMeter source currently emits zero when its
   active/idle statistics collection is empty. The local preparation report
   shows `-1` in `min_active`, `max_active`, `min_idle`, and `max_idle` for
   10,581 rows, and `prepare_dataset.py` treats `-1` as missing. That is a
   source/data representation discrepancy; it must not be resolved by silently
   substituting zero in live extraction.
6. **Flow lifecycle differs:** The checked source's `FlowGenerator` uses a
   configured flow timeout and handles TCP FIN; the example initializer sets a
   120-second timeout. NYX's `FlowTracker` uses a 60-second inactivity timeout
   by default and finalizes on TCP FIN or RST. Flow boundaries can therefore
   differ even if per-packet arithmetic is aligned.
7. **Training evidence floor differs:** ISCXFlowMeter's generator writes only
   flows with more than one packet. NYX currently calls its classifier after
   each packet, including the first; a one-packet flow is outside the training
   generator's emitted-flow behavior and should not receive an ordinary model
   prediction.
8. **Active/idle finalization behavior:** In the checked `FlowGenerator`
   implementation the `endActiveIdleTime(...)` call at flow timeout is
   commented out. Active/idle samples may therefore omit a final segment that
   was never closed by a later packet gap. This needs to be preserved or
   separately reconciled against the exact generator version used for the
   dataset; a more intuitive implementation would not automatically be
   training-compatible.

## Implementation decision

The extractor now adds all 15 named model features while retaining its legacy
fields. Timing fields use microseconds, rate fields use packet/transport-payload
bytes per second, and active/idle segments use the confirmed five-second
threshold and the checked FlowMeter closure behavior. Missing or invalid timing
data remains missing. The reduced model's stored median imputer handles
incomplete active/idle statistics; its missing indicators are fitted for
`min_flowiat`, `min_active`, `max_active`, `min_idle`, and `max_idle`.

The remaining cross-cutting incompatibility is flow segmentation: NYX's
bidirectional tracker uses an inactivity timeout and FIN/RST handling, while
the checked ISCXFlowMeter generator uses its own configured flow timeout and
TCP FIN behavior. Feature arithmetic can match without guaranteeing identical
flow boundaries.

The original and reduced model files were inspected read-only and were not
modified.
