# NYX - Network Intelligence and eXploration System

NYX is a Python backend that converts live network metadata into flow statistics, behavioural observations, explainable service indications, and optional communication-type predictions. It does not decrypt TLS or otherwise inspect application contents.

## Architecture

`NYX Website -> FastAPI -> (capture controller -> Scapy -> NYX analysis) and (single-owner USB serial bridge -> Arduino UNO -> SSD1306 OLED)`

The reusable capture controller in `capture/controller.py` owns one capture session independently of HTTP. `api.py` exposes health, interface, start, stop, status, and results routes plus capture and OLED WebSocket streams. Managed capture uses the same `main.run_capture` analysis and export pipeline as the CLI. Its Scapy callback places packets into a bounded queue (default capacity **4,096**); a separate worker processes queued packets and drains all accepted packets before finishing. If the queue is full, NYX rejects the incoming packet without blocking capture and increments `queue_overflow_drops`. Set `NYX_CAPTURE_QUEUE_CAPACITY` to a positive integer to change the managed-capture capacity. On shutdown, NYX waits up to **10 seconds** for the capture producer; if it does not stop, capture reports an explicit timeout, closes queue admission, and drains already accepted packets. As soon as packet intake is closed, the website status changes from **STOPPING** to **PROCESSING** while accepted packets and final results are handled. Queue overflow is an application-level loss count; driver/Npcap drops remain unknown because NYX does not currently retrieve driver drop statistics. The CLI continues to use synchronous Scapy callbacks and does not use this managed-capture queue. Live progress contains packet metadata, flow updates, prediction evidence, alerts, and accounting, not payload bytes.

The backend is the **only NYX process that opens the Arduino serial port**. Its reconnecting worker owns COM12 and bridges website commands/events to the board. Browser code uses HTTP/WebSocket only; `nyx_keyboard_controller.py` also forwards input through FastAPI and never opens COM12. Run one Uvicorn worker for the hardware connection. If the board is absent or serial communication fails, capture and analysis continue; status and errors remain visible in Settings.

## Modules

- `capture/packet_capture.py`: existing low-level capture helper.
- `analysis/packet_parser.py`: Ether, ARP, IPv4, IPv6, TCP, UDP, ICMP, ICMPv6 and DNS parsing.
- `analysis/network_context.py`: local IP discovery and broadcast/multicast/host/inbound/outbound context.
- `analysis/service_identifier.py`: indicative port mappings plus HTTP, TLS, SSH, DNS and conservative QUIC signatures.
- `analysis/flow_tracker.py`: bidirectional TCP/UDP flow lifecycle and timeout finalization.
- `analysis/flow_feature_extractor.py`: statistical, directional, temporal, sequence and reliability features, including the ISCXFlowMeter Scenario B model fields.
- `analysis/traffic_pattern_analyzer.py`: deduplicated behavioural observations and configurable thresholds.
- `analysis/traffic_classifier.py`: Random Forest and Logistic Regression training, evaluation and loading.
- `analysis/scenario_b_classifier.py`: opt-in inference with the saved Scenario B 15-feature model.
- `analysis/evidence_correlator.py`: structured explainable intelligence records.
- `analysis/storage.py`: SQLite and JSON/CSV exports.
- `analysis/packet_inspector.py`: on-demand, bounded protocol details and sensitive HTTP-header redaction.
- `capture/pcap.py` and `capture/offline.py`: original-PCAP indexing, export retention, and isolated offline analysis.

## Installation on Windows

1. Install Python 3.10-3.13.
2. Install Npcap with WinPcap-compatible API support.
3. Open PowerShell as Administrator when required.
4. Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Capture uses OS privileges; in most environments run NYX in an elevated terminal.

## Running the UI-controlled capture service

Install the frontend dependencies once:

```powershell
npm --prefix ui install
```

Start the backend and frontend in separate PowerShell windows from the project root. Use one Uvicorn worker so there is a single serial-port owner:

```powershell
python -m uvicorn api:app --host 127.0.0.1 --port 8000 --workers 1
npm --prefix ui run dev
```

Open `http://127.0.0.1:5173`, select **Live monitor**, choose an available interface returned by the backend, then start capture. The duration field is in seconds; `0` means continue until **Stop capture** is pressed. The live monitor displays rolling packet/byte rates, recent packet metadata, flow activity, predictions, and alerts. The Overview and Analytics views surface observed traffic trends, packet-size and inter-packet-gap distributions, flow durations, evidence, and confidence; an unknown or low-evidence result is not treated as an application identity. Packet updates are batched over `/api/ws/capture`; raw payload contents are not displayed or persisted. On completion, backend results replace the historical snapshot in the UI.

The API binds to localhost by default. Do not expose it to untrusted networks: capture control can monitor host interfaces. The CLI remains available independently:

```powershell
python main.py
python main.py --interface "Ethernet" --duration 60
python main.py --database nyx.db --export-dir exports --model models/traffic_classifier.joblib
```

The capture runs until Ctrl+C unless `--duration` is set.

### Device Intelligence

The **Devices** view builds profiles from packet endpoints observed on local interface networks. MAC addresses are used only when present and valid in captured link-layer headers; otherwise IP-only identifiers are scoped to one capture. NYX does not infer a device owner, model, or vendor. Remote endpoints appear as destinations, not local devices, and hostnames are included only when observed in captured DNS answers.

Profiles include observed packet/byte totals, direction, flows, destinations, minute-level activity, service indicators, classifier outputs, and existing NYX alerts. Historical comparisons require at least three prior capture sessions; traffic changes and new destinations are explainable observations, not proof of malicious activity. Local-to-local packets can contribute to both endpoints' totals, and capture durations affect comparisons. Offline PCAP imports use isolated in-memory analysis and do not add device profiles to the persistent live-capture history.

Device routes are `GET /api/devices`, `GET /api/devices/{device_id}`, and the detail routes `/activity`, `/destinations`, `/statistics`, `/alerts`, and `/insights`. The live inventory combines persisted capture history with the currently observed device profiles.

### Packet investigation and PCAP files

The Packet Explorer can open a selected packet's protocol-layer details, inspect its associated flow and prediction evidence, and show bounded model candidate scores. Candidate scores are model outputs, not calibrated probabilities; low-confidence and insufficient-evidence results remain explicitly uncertain. The detail view reads the original packet from the capture PCAP when opened. It shows a maximum 64-byte payload preview; visible HTTP metadata excludes Authorization, Proxy-Authorization, Cookie, and Set-Cookie values. Packet metadata may still contain sensitive addresses, DNS names, URLs, and TLS server names. An exported original PCAP contains the unmodified packets and may contain sensitive payload data; store and share it accordingly.

Use the Packet Explorer's offline import control to analyze an existing classic `.pcap` file. The backend accepts uploads up to **50 MiB** and **100,000 packets**. PCAPNG, malformed files, and files over either limit are rejected. Offline analysis uses fresh flow/classifier state and an in-memory database; it does not start or replace a live capture and never transmits imported packets. Imported timestamps are preserved. Very short captures may not provide enough timing evidence for a flow prediction.

Live original-packet recordings are capped at **500 MiB per capture**; if that limit is reached, recording stops and analysis continues, with the PCAP marked partial. The backend keeps up to **five** live PCAP files and **ten** imported PCAP files. Offline result history is held in memory and is lost on backend restart, although retained PCAP files remain on disk and can be re-imported. Live captures are stored under `exports/captures/live/`; offline imports are stored under `exports/captures/offline/`.

Wireshark can open a downloaded classic PCAP. PCAPNG import/export and packet-detail lookup from PCAPNG are not currently supported.

## Arduino OLED companion

### Connect and run

1. Install the **U8g2** library in Arduino IDE's Library Manager.
2. Open `firmware/nyx_oled/nyx_oled.ino`, select **Arduino Uno** and the board's COM port, and upload. The sketch preserves the supplied eye drawing and uses U8g2 page-buffer mode; its face and compact status screen rotate every three seconds.
3. Connect the Arduino UNO and SSD1306 I2C OLED to USB and confirm its serial port in Windows Device Manager. The default is `COM12`; change it if necessary. Close Arduino IDE's Serial Monitor before starting NYX so the backend is the only process opening the port.
4. Install backend requirements (including `pyserial`) with the command above.
5. In the backend PowerShell window, set the port if it is not COM12 and start the API with one worker:

```powershell
$env:NYX_SERIAL_PORT = "COM12"
python -m uvicorn api:app --host 127.0.0.1 --port 8000 --workers 1
```

6. In a separate PowerShell window, start the website:

```powershell
npm --prefix ui run dev
```

The UI works when the Arduino is disconnected; Settings reports bridge and companion status, provides preview controls for every firmware expression, and includes laptop controls for the OLED menu. Capture and classification continue if serial communication fails.

Optionally run the Windows keyboard controller in another terminal. It sends its button/expression commands through the API:

```powershell
python nyx_keyboard_controller.py
```

### Serial protocol

The single backend serial worker exchanges newline-terminated ASCII text at **115200 baud**:

- Backend to Arduino: the existing `EXPR:<NAME>\n` command, where `<NAME>` is `IDLE`, `CURIOUS`, `FOCUSED`, `SLEEPY`, `WAKE`, `ALERT`, `HAPPY`, `CONFUSED`, `EXCITED`, `LOVE`, or `SAD`.
- Backend to Arduino: a one-second status heartbeat: `STAT:<STATE>|<packets>|<active_flows>|<completed_flows>|<significant_alerts>|<summary>\n`. `<STATE>` is `CLEAR`, `ANALYSING`, `UNCERTAIN`, `ALERT`, `IDLE`, or `DISCONNECTED`; counts are bounded unsigned integers and the printable summary is sanitized and limited to 18 characters. Lines fit the UNO sketch's fixed 96-byte serial buffer.
- Backend to Arduino: `UP\n`, `DOWN\n`, `SELECT\n`, or `BACK\n` for navigation; existing expression commands remain supported.
- Arduino menu: `NYX COMPANION` contains `LIVE MONITOR`, `SELECT INTERFACE`, `NETWORK STATUS`, `ALERT SUMMARY`, and `SYSTEM INFO`. Selections emit `EVENT:LIVE_MONITOR\n`, `EVENT:SELECT_INTERFACE\n`, `EVENT:NETWORK_STATUS\n`, `EVENT:ALERT_SUMMARY\n`, or `EVENT:SYSTEM_INFO\n`. The backend still accepts the previous menu action names for compatibility. Legacy bare button lines and `BTN:<BUTTON>` lines are also accepted.
- The UNO treats the backend as disconnected after **five seconds** without a status heartbeat, switches to the sleepy expression, and shows `DISCONNECTED`. The board does not capture packets or run classification.
- Empty, non-ASCII, overlong, and unsupported input lines are ignored and logged. The serial worker reconnects every two seconds by default. No browser code accesses the serial port.

The website/backend API uses `GET /api/oled/status`, `POST /api/oled/expression` with `{"expression":"CURIOUS"}`, `POST /api/oled/button` with `{"button":"UP"}`, and `WS /api/ws/oled` for status, button, and menu-action events. Button commands are also forwarded to the board when connected; the website still receives keyboard navigation if the board is offline. Desired status and expressions are retained and sent after serial reconnection. Override the port with `NYX_SERIAL_PORT`.

Companion status priority and expression mapping:

| NYX status | When it is shown | Expression |
|---|---|---|
| `ALERT` | One or more medium/high-severity behavioural alerts, excluding unfamiliar-port-only alerts | `ALERT` |
| `UNCERTAIN` | Insufficient evidence, unknown or ambiguous classification, or low model confidence without a meaningful alert | `CURIOUS` |
| Capture starting | The capture service is initializing | `WAKE` |
| Capture stopping/processing | Packet intake has stopped; queued packet analysis is finishing | `FOCUSED` |
| `ANALYSING` | Capture is active and neither of the higher-priority conditions applies | `FOCUSED` |
| `CLEAR` | Capture completed with no significant alert and no uncertain final-flow result; this is not a safety guarantee | `HAPPY` |
| `IDLE` | No active capture session | `IDLE` |
| `DISCONNECTED` | Board watchdog expires because backend heartbeats stop; API reports this display state when serial is unavailable | `SLEEPY` |

Packet counts and active/completed flow counts come from capture summaries; the suspicious count includes only qualifying behavioural alerts. `CLEAR` means no significant detection was raised, not that the network is guaranteed safe. A low-confidence or failed/unavailable final prediction is never presented as a confirmed classification or promoted to `ALERT`. The OLED rotates between the preserved animated face and a compact status screen. Settings provides laptop UP/DOWN/SELECT/BACK controls and clickable menu options, including **Select interface**, which opens Live monitor and focuses its interface picker. The supplied sketch has no physical button-reading hardware; the firmware emits menu events when it receives SELECT.

The Uno uses a fixed-size serial buffer and the existing U8g2 page buffer to fit its memory limits. Physical COM12/OLED behavior still needs validation on the actual board; automated tests use a fake serial connection.

### Capture API

- `GET /api/health`: backend health.
- `GET /api/interfaces`: Scapy-discovered interfaces, availability, and addresses.
- `POST /api/capture/start`: JSON `{"interface_id":"<id from interfaces>","duration_seconds":0}`.
- `POST /api/capture/stop`: gracefully stop the active session.
- `GET /api/capture/status`: lifecycle state, elapsed duration, packet count, and latest update.
- `GET /api/capture/results`: completed capture exports in JSON form; returns 404 until results are available.
- `WS /api/ws/capture`: versioned updates and one-second heartbeat messages.
- `GET /api/captures/history`: current live capture and in-memory offline-import history.
- `POST /api/offline/import`: multipart field `file`, for isolated classic-PCAP analysis.
- `GET /api/capture/pcap`: download the current live capture's original packets.
- `GET /api/captures/{capture_id}/pcap`: download an archived live or imported PCAP.
- `GET /api/capture/packets/{packet_index}` and `GET /api/captures/{capture_id}/packets/{packet_index}`: on-demand packet details, where packet indices start at 1.
- `GET /api/oled/status`, `POST /api/oled/expression`, `POST /api/oled/button`, and `WS /api/ws/oled`: OLED bridge state, expression requests, navigation input, and status/button events.

Only one capture runs at a time. Backend shutdown requests a stop and joins the capture worker. Scapy/Npcap permission or interface errors are returned through capture status and shown in the UI.
For isolated runs, the backend accepts `NYX_MODEL_PATH`, `NYX_DATABASE_PATH`, and `NYX_EXPORT_DIR` environment variables; defaults use the repository model, `nyx.db`, and `exports/`.

## Training

The supported labelled CSV format requires numeric flow-feature columns and a `communication_type` column:

```csv
packet_count,total_bytes,duration_seconds,communication_type
24,16000,12,Web browsing
500,800000,180,Video streaming
```

Supported communication classes are:

- Video conferencing
- Audio/voice communication
- Video streaming
- Web browsing
- Online gaming
- File transfer
- Background synchronization
- Unknown / Insufficient evidence

Train Random Forest:

```powershell
python train_classifier.py labelled_flows.csv --model models/traffic_classifier.joblib
```

Train the Logistic Regression baseline:

```powershell
python train_classifier.py labelled_flows.csv --baseline --evaluate evaluation_flows.csv --model models/traffic_classifier.joblib
```

The generic `TrafficClassifier` is trained from user-supplied data; evaluation reports accuracy, macro precision, macro recall, macro F1 and a confusion matrix.

### Scenario B integration experiment

The saved `nyx_traffic_model_15features.pkl` can be used explicitly without
changing the generic model path:

```powershell
python main.py --iscx-model nyx_traffic_model_15features.pkl --interface "Ethernet" --duration 60
```

This experimental model requires at least two packets and valid flow timing.
Timing features are passed in microseconds, as in the training data; missing
active/idle measurements use the saved pipeline's median imputer. Its classes
are the Scenario B labels (`BROWSING`, `CHAT`, `FT`, `MAIL`, `P2P`,
`STREAMING`, `VOIP`). Probabilities are not calibrated and this integration
does not establish real-world classification accuracy, decrypt traffic, or
identify application contents.

## Storage and exports

SQLite database tables:

- `captures`: capture boundaries and totals.
- `flows`: completed flow records and extracted features.
- `classifications`: communication-type predictions and evidence.
- `alerts`: behavioural observations.
- `device_profiles`: one observed local-endpoint profile per device and live capture, including measured activity and identifiers.

Exports are written under `exports/`:

- `summary.json`: capture and protocol/service/type summaries.
- `captures/live/*.pcap`: original packets captured by the backend, subject to the 500 MiB per-capture cap and five-file retention.
- `captures/offline/*.pcap`: retained originals from offline imports, subject to the 50 MiB / 100,000-packet import limits and ten-file retention.
- `intelligence.json`: packet-level prediction events; repeated records for one flow are intentionally retained as its evidence evolves.
- `final_flow_predictions.json`: one latest-observation prediction per completed flow, including its confidence, insufficient-evidence status, completion status, timestamps, and supporting flow features. A final result is not automatically reliable; confidence is not calibrated.
- `prediction_outcomes.json`: one accounted outcome per captured packet, including predictions, intentional skips with reasons, and processing errors.
- `flows.csv`: one completed-flow feature row with first/last packet timestamps, active packet-observation duration, packet/byte totals, direction-specific bytes, protocol, and the endpoints in the first-observed packet direction.
- `alerts.csv`: behavioural alerts.

In intelligence and final-flow prediction records, `source` and `destination` identify the first-observed packet direction and match the corresponding endpoint IP/port fields and `supporting_features`. `canonical_endpoint_1` and `canonical_endpoint_2` retain the sorted endpoint pair used internally to identify a bidirectional flow; their order is not a traffic direction.

Raw payload bytes and payload text are not persisted.

`summary.json` reports `prediction_event_distribution` (counts every packet-level prediction event) separately from `final_completed_flow_prediction_distribution` (counts one latest prediction per completed flow). Final predictions are reclassified from final flow features; failed or incomplete final classification is marked rather than reusing a prior packet prediction. The legacy `communication_type_distribution` field remains an alias for the event-level distribution. `packet_accounting` distinguishes callback deliveries, queue enqueues, application-level queue overflow, dequeues, packets processed, final outcomes, parsed/tracked packets, prediction attempts, and errors by stage. Accepted packets that cannot produce another outcome are marked as processing errors. `packets_captured` retains its compatibility meaning: packets handed to NYX packet processing, not adapter-level receives. `driver_drop_count` is `null` and `driver_drop_statistics_available` is false unless a supported driver statistic is added; NYX does not infer driver loss from unmatched counters. Queue-delay and processing-duration totals/maxima, queue depth, capture duration, processing wall duration, and processing throughput are included for performance visibility. A successful prediction event indicates successful processing/storage, not a confident or definitive classification. Capture timing is also split into `capture_wall_clock_duration_seconds`, `capture_active_packet_observation_duration_seconds`, `whole_capture_packet_rate_per_second`, and `capture_active_observation_packet_rate_per_second`, distinct from per-flow duration and rates. `traffic_characteristics` also contains observed packet-size and inter-packet-gap distributions and a bounded packet/byte timeline (up to 60 bins); empty captures return an empty timeline. Active observation sums packet intervals within bursts; gaps longer than the existing five-second activity threshold are treated as idle. A single observed packet contributes zero active duration.

## Tests

```powershell
python -m unittest discover -s tests -v
npm --prefix ui test
npm --prefix ui run build
```

Tests cover packet parsing, bidirectional and timed flow lifecycle behavior, feature edge cases, pattern alerts, classifier training/loading/evaluation, and storage.
Packet investigation tests cover TCP/IP, DNS, HTTP header redaction, TLS handshake metadata, DHCP, bounded previews, original-PCAP byte/timestamp preservation, offline-import isolation, and PCAP API routes. OLED bridge/API tests use a fake serial connection and verify status mapping and heartbeat formatting, expression delivery, button/menu events, reconnects, final flow counts, and capture isolation when serial fails. They do not replace a physical COM12/Arduino test.

## Classification boundaries

- Protocol classification identifies packet and transport protocols.
- Service identification suggests application services from ports and safe metadata/signatures.
- Communication-type prediction uses observable flow behavior and only runs with a trained model.
- Behavioural anomaly detection reports informational, low, medium or high-severity observations; alerts are not threat verdicts.
- Packet inspection exposes protocol metadata and a short preview; it does not decrypt TLS, reconstruct arbitrary application streams, or establish application identity from a port.

Port/UDP 443 observations are not proof of HTTPS or QUIC. Confidence is a model output and is not presented as guaranteed or calibrated probability.
