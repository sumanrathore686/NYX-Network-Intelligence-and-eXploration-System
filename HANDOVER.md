# NYX Engineering Handover

Handover for the NYX network-traffic intelligence project, current as of 2026-12-07.

## Project at a glance

NYX captures packet metadata, tracks network flows, extracts features, produces explainable traffic observations, and optionally classifies communication patterns. It does not decrypt TLS or establish application identity from encrypted payloads. The website includes capture monitoring, packet/flow exploration, analytics, alerts, settings, and a Device Intelligence view.

Recent work covered:

- Managed-capture reliability: bounded, non-blocking packet queue, explicit application overflow accounting, and shutdown draining.
- Device Intelligence: observed local endpoint profiles, persistent live-capture history, activity summaries, destinations, and cautious historical comparisons.
- UI: Overview is the initial landing view; glow styling and the Devices inventory/detail experience are present.
- No trained model, training pipeline, 15-feature schema, classification labels, or OLED firmware/protocol were changed for Device Intelligence.

## Architecture and data flow

```text
Scapy -> main.run_capture -> packet parsing -> flow tracking/features
                                  |                  |
                                  |                  +-> prediction / alerts
                                  +-> DeviceIntelligenceTracker
                                           |
                                           +-> incremental live updates -> FastAPI -> React
                                           +-> end-of-capture profiles -> SQLite device_profiles

React UI -> FastAPI capture controller -> main.run_capture
FastAPI -> single-owner serial bridge -> Arduino UNO / SSD1306 OLED
```

`capture/controller.py` manages the website capture lifecycle. It launches the shared analysis pipeline in `main.py`, retains live profile deltas, and exposes completed results. The CLI still uses synchronous Scapy packet callbacks; it has not been moved to the managed queue.

Managed capture uses a bounded queue with a default capacity of **4,096** (`NYX_CAPTURE_QUEUE_CAPACITY` overrides it). The capture callback enqueues without waiting; a full queue causes an application-level overflow count, not a claimed Npcap drop. Shutdown stops the producer, waits up to 10 seconds, closes queue admission, and drains accepted packets. The UI changes to `PROCESSING` once intake is closed, so it distinguishes stopping packet collection from draining accepted work. Driver/Npcap drop statistics are not currently retrieved and remain unknown.

## Device Intelligence behavior

- Devices represent local endpoints identified from network prefixes discovered on host interfaces. Observed valid MAC addresses are preferred; otherwise an IP identifier is scoped to its capture.
- Remote IPs are destinations, not local devices. Hostnames are included only when observed in captured DNS answers. NYX does not infer a person, owner, device model, or vendor.
- Profiles include observed packets/bytes, sent/received totals, flows, destinations, minute activity, service indicators, prediction events, and existing NYX alerts.
- Live capture deltas are merged by the controller for API requests. Final live-capture profiles are stored in the `device_profiles` SQLite table.
- Historical comparisons require **three prior capture sessions**. Unusual volume and new destinations are explainable observations, not proof of malicious activity. Capture duration and network conditions affect comparisons.
- Local-to-local packets may be counted for each endpoint, so aggregate device bytes are endpoint observations and can double-count such packets.
- Offline PCAP analysis uses isolated in-memory state; its device profiles are not persisted to live-capture history.

Device API routes:

| Route | Purpose |
|---|---|
| `GET /api/devices` | Inventory and summary, including recently discovered devices |
| `GET /api/devices/{device_id}` | Full device profile |
| `GET /api/devices/{device_id}/activity` | Timeline and baseline |
| `GET /api/devices/{device_id}/destinations` | Observed destinations |
| `GET /api/devices/{device_id}/statistics` | Traffic statistics, distributions, and baseline |
| `GET /api/devices/{device_id}/alerts` | Existing NYX alerts attached to the device |
| `GET /api/devices/{device_id}/insights` | Baseline status, explanations, and alerts |

## Important files

- [README.md](./README.md) — setup, architecture, capture behavior, Device Intelligence and API documentation.
- [main.py](./main.py) — packet processing, capture lifecycle, prediction, device observation and persistence.
- [api.py](./api.py) — FastAPI routes, including device endpoints.
- [capture/controller.py](./capture/controller.py) — managed capture lifecycle and live device profile accumulation.
- [analysis/device_intelligence.py](./analysis/device_intelligence.py) — tracking, aggregation, historical baselines and insights.
- [analysis/network_context.py](./analysis/network_context.py) — host interface/network discovery.
- [analysis/storage.py](./analysis/storage.py) — SQLite schema and profile persistence.
- [ui/src/DevicesPage.tsx](./ui/src/DevicesPage.tsx) and [ui/src/devicesApi.ts](./ui/src/devicesApi.ts) — Devices interface and typed API client.
- [tests/test_device_intelligence.py](./tests/test_device_intelligence.py) — identity, aggregation, migration, API and live-update tests.
- [tests/test_backend.py](./tests/test_backend.py) — capture pipeline and queue reliability regression tests.

## Setup, run, and verify

From the project root on Windows, install Python dependencies with `python -m pip install -r requirements.txt` and frontend dependencies with `npm --prefix ui install`.

Run the backend and website in separate PowerShell terminals:

```powershell
python -m uvicorn api:app --host 127.0.0.1 --port 8000 --workers 1
npm --prefix ui run dev
```

Use one Uvicorn worker because the backend owns the serial port. Npcap and suitable privileges are needed for live packet capture; the website/backend API should not be exposed to untrusted networks.

Latest recorded validation:

```text
python -m unittest discover -s tests -v    89 tests passed
npm --prefix ui test                      25 tests passed
npm --prefix ui run build                 passed (TypeScript check + Vite build)
python -m py_compile [changed modules]     passed
```

The UI tests run with file parallelism disabled in [ui/vite.config.ts](./ui/vite.config.ts), because concurrent jsdom workers caused the navigation test to exceed its existing timeout. The timeout itself was not increased.

## Follow-up and limitations

1. If driver-level loss measurement is needed, run a controlled capture on a real Windows interface and obtain supported Npcap/driver statistics; current queue metrics only account for NYX-level events.
2. Decide whether offline-import device profiles should be persisted separately. They are intentionally isolated today and do not affect live history.
3. Keep baseline interpretations conservative; sessions of different lengths or network conditions are not directly comparable.
4. Validate hardware behavior on the actual Arduino/OLED. Automated tests use a fake serial connection.
5. Treat original PCAP files and observed network metadata as potentially sensitive.

The workspace was reported as not being a Git repository during this handover, so no Git diff or clean-worktree status is asserted.
