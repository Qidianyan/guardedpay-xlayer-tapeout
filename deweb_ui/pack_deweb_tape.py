"""Package self-contained `deweb_ui/index.html` into a TAP-11 `.tape` PoD Container."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from x402_gateway.pod_merkle import build_pod_bundle, chunk_payload_bytes


def build_deweb_tape_container() -> dict:
    ui_dir = ROOT / "deweb_ui"
    html_bytes = (ui_dir / "index.html").read_bytes()
    chunk_size = 4096
    pod_bundle = build_pod_bundle(html_bytes, chunk_size=chunk_size)
    raw_chunks = chunk_payload_bytes(html_bytes, chunk_size=chunk_size)

    manifest = pod_bundle.to_tap11_manifest(
        resource_uri="web+tape://guardedpay-xlayer.tape/index.html",
        mime_type="text/html; charset=utf-8",
    )
    manifest["chain_id"] = 196
    manifest["circuit_id"] = "0x88e8a66ba55dbfe2f3403b344d82adb45280428cfbc88b096a7c62def6225401"
    for idx, raw_shard in enumerate(raw_chunks):
        manifest["chunks"][idx]["byte_length"] = len(raw_shard)
        manifest["chunks"][idx]["data_base64"] = base64.b64encode(raw_shard).decode("ascii")

    out_path = ui_dir / "guardedpay_audit.tape.json"
    out_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[DeWEB .tape] Packaged {len(html_bytes)} bytes into {pod_bundle.chunk_count} shards")
    print(f"[DeWEB .tape] PoD Merkle Root: {pod_bundle.pod_root_hex}")
    return manifest


if __name__ == "__main__":
    build_deweb_tape_container()
