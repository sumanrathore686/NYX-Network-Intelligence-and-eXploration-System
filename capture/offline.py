from collections import OrderedDict
from datetime import datetime
from pathlib import Path
import shutil
import tempfile
import uuid

from scapy.all import PcapReader

from analysis.storage import _json_safe
from main import run_capture
from capture.pcap import prune_pcap_files


MAX_PCAP_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_PCAP_PACKETS = 100_000
MAX_RETAINED_CAPTURES = 10
PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4",
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x4d\x3c\xb2\xa1",
}


class OfflineCaptureService:
    """Run isolated offline analysis over validated, retained PCAP files."""

    def __init__(self, *, project_root, export_dir):
        self.project_root = Path(project_root)
        self.export_dir = Path(export_dir)
        self.capture_dir = self.export_dir / "captures" / "offline"
        self.sessions = OrderedDict()

    def _validate_source(self, path, original_filename):
        source = Path(path)
        if Path(original_filename or "").suffix.lower() != ".pcap":
            raise ValueError("Upload a .pcap file; PCAPNG is not currently supported.")
        size = source.stat().st_size
        if size > MAX_PCAP_UPLOAD_BYTES:
            raise ValueError(
                f"PCAP exceeds the {MAX_PCAP_UPLOAD_BYTES // (1024 * 1024)} MiB upload limit."
            )
        with source.open("rb") as stream:
            magic = stream.read(4)
        if magic not in PCAP_MAGICS:
            raise ValueError("The uploaded file is not a supported classic PCAP capture.")

        packet_count = 0
        try:
            with PcapReader(str(source)) as reader:
                for _packet in reader:
                    packet_count += 1
                    if packet_count > MAX_PCAP_PACKETS:
                        raise ValueError(
                            f"PCAP exceeds the {MAX_PCAP_PACKETS:,} packet processing limit."
                        )
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"PCAP is malformed or unsupported: {exc}") from exc
        return size, packet_count

    def import_capture(self, source_path, original_filename):
        file_size, packet_count = self._validate_source(source_path, original_filename)
        self.capture_dir.mkdir(parents=True, exist_ok=True)
        prune_pcap_files(self.capture_dir, keep=MAX_RETAINED_CAPTURES - 1)
        session_id = str(uuid.uuid4())
        pcap_path = self.capture_dir / f"{session_id}.pcap"
        analysis_dir = None
        try:
            shutil.copyfile(source_path, pcap_path)
            analysis_dir = tempfile.TemporaryDirectory(prefix="nyx-offline-")
            args = type("OfflineCaptureArgs", (), {
                "interface": None,
                "duration": 0,
                "timeout": 60,
                "model": str(self.project_root / "models" / "traffic_classifier.joblib"),
                "iscx_model": str(
                    self.project_root / "nyx_traffic_model_15features.pkl"
                ),
                "database": ":memory:",
                "export_dir": analysis_dir.name,
                "pcap_path": None,
                "pcap_input_path": str(pcap_path),
            })()
            results = run_capture(args)
            imported_at = datetime.now().astimezone().isoformat()
            summary = results.setdefault("summary", {})
            summary["source_type"] = "offline"
            summary["capture_session_id"] = session_id
            summary["pcap_export"] = {
                "available": True,
                "packet_count": packet_count,
                "file_size_bytes": file_size,
                "error": None,
            }
            results["capture_session"] = {
                "id": session_id,
                "source_type": "offline",
                "input_filename": Path(original_filename).name[:255],
                "imported_at": imported_at,
                "packet_count": packet_count,
                "file_size_bytes": file_size,
            }
            results = _json_safe(results)
            self.sessions[session_id] = {
                "results": results,
                "pcap_path": pcap_path,
                "metadata": results["capture_session"],
            }
            self._prune_old_sessions()
            return results
        except Exception:
            if pcap_path.is_file():
                pcap_path.unlink()
            raise
        finally:
            if analysis_dir is not None:
                analysis_dir.cleanup()

    def _prune_old_sessions(self):
        while len(self.sessions) > MAX_RETAINED_CAPTURES:
            _session_id, session = self.sessions.popitem(last=False)
            path = session["pcap_path"]
            if path.is_file():
                path.unlink()

    def get_session(self, session_id):
        return self.sessions.get(session_id)

    def get_history(self):
        return [
            dict(session["metadata"])
            for session in reversed(self.sessions.values())
        ]

