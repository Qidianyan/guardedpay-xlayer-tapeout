"""TapeOut Proof-of-Data (PoD) Chunked SHA-256 & Binary Merkle Verifier.

Matches `TapeOutEscrowX402.computePoDRoot` bit-for-bit:
  - Payload is sliced into fixed shards (default 512 bytes for API responses / 4096 bytes for DeWEB `.tape`).
  - Chunk hash: `chunk_sha256[i] = sha256(chunk_bytes[i])`
  - Indexed leaf: `leaf[i] = sha256(uint32_be(i) || chunk_sha256[i])`
  - Binary Merkle tree: `parent = sha256(left || right)`, carrying odd trailing node upward unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from typing import Any, Dict, List, Sequence, Tuple


DEFAULT_CHUNK_SIZE = 512


def chunk_payload_bytes(payload: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> List[bytes]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be > 0")
    if len(payload) == 0:
        return [b""]
    return [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)]


def _normalize_hash32(h: bytes | str) -> bytes:
    if isinstance(h, bytes):
        if len(h) != 32:
            raise ValueError(f"Expected 32-byte digest, got {len(h)} bytes")
        return h
    cleaned = h.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    raw = bytes.fromhex(cleaned)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte hex digest, got {h!r}")
    return raw


def compute_pod_root(chunk_sha256s: Sequence[bytes | str]) -> bytes:
    """Compute exact 32-byte PoD Merkle root matching `TapeOutEscrowX402.computePoDRoot`."""
    n = len(chunk_sha256s)
    if n == 0 or n > 256:
        raise ValueError(f"chunk_sha256s length must be in 1..256, got {n}")

    layer: List[bytes] = [
        hashlib.sha256(struct.pack(">I", i) + _normalize_hash32(ch)).digest()
        for i, ch in enumerate(chunk_sha256s)
    ]

    while len(layer) > 1:
        nxt: List[bytes] = []
        for idx in range(0, len(layer) - 1, 2):
            nxt.append(hashlib.sha256(layer[idx] + layer[idx + 1]).digest())
        if len(layer) % 2 == 1:
            nxt.append(layer[-1])
        layer = nxt

    return layer[0]


def build_chunk_merkle_proof(
    chunk_sha256s: Sequence[bytes | str],
    target_index: int,
) -> List[Tuple[str, str]]:
    """Build `(direction, sibling_hex)` Merkle branch for an individual PoD shard."""
    n = len(chunk_sha256s)
    if not (0 <= target_index < n):
        raise IndexError(f"target_index {target_index} out of range [0, {n})")

    layer: List[bytes] = [
        hashlib.sha256(struct.pack(">I", i) + _normalize_hash32(ch)).digest()
        for i, ch in enumerate(chunk_sha256s)
    ]
    pos = target_index
    proof: List[Tuple[str, str]] = []

    while len(layer) > 1:
        if pos % 2 == 0:
            if pos + 1 < len(layer):
                proof.append(("R", "0x" + layer[pos + 1].hex()))
        else:
            proof.append(("L", "0x" + layer[pos - 1].hex()))

        nxt: List[bytes] = []
        for idx in range(0, len(layer) - 1, 2):
            nxt.append(hashlib.sha256(layer[idx] + layer[idx + 1]).digest())
        if len(layer) % 2 == 1:
            nxt.append(layer[-1])
        layer = nxt
        pos //= 2

    return proof


def verify_chunk_merkle_proof(
    chunk_index: int,
    chunk_sha256: bytes | str,
    proof: Sequence[Tuple[str, str]],
    expected_root: bytes | str,
) -> bool:
    node = hashlib.sha256(struct.pack(">I", chunk_index) + _normalize_hash32(chunk_sha256)).digest()
    for direction, sib_hex in proof:
        sib = _normalize_hash32(sib_hex)
        if direction == "R":
            node = hashlib.sha256(node + sib).digest()
        elif direction == "L":
            node = hashlib.sha256(sib + node).digest()
        else:
            raise ValueError(f"Invalid branch direction: {direction!r}")
    return node == _normalize_hash32(expected_root)


@dataclass(frozen=True)
class PoDBundle:
    """Chunked Proof-of-Data descriptor ready for TapeOut `.tape` & Escrow settlement."""

    payload_size_bytes: int
    chunk_size_bytes: int
    chunk_count: int
    full_payload_sha256_hex: str
    chunk_sha256_hexes: Tuple[str, ...]
    pod_root_bytes: bytes

    @property
    def pod_root_hex(self) -> str:
        return "0x" + self.pod_root_bytes.hex()

    def to_tap10_site_bundle(
        self,
        *,
        chain_id: int = 196,
        area_code: int = 2,
        uri_template: str = "tape://<#ID>.2.<cpuNum>.tape/index.html",
        file_path: str = "/index.html",
        mime_type: str = "text/html; charset=utf-8",
        circuit_id: str = "",
        bytecode_sha256: str = "",
    ) -> Dict[str, Any]:
        """Build TAP-10 DeWEB SiteRegistry-compatible chunk bundle + PoD Merkle metadata."""
        return {
            "tap_standard": "TAP-10/DeWEB-SiteBundle-1.0",
            "chain_id": chain_id,
            "area_code": area_code,
            "tap10_uri_template": uri_template,
            "tap10_web_alias_template": uri_template.replace("tape://", "web+tape://", 1),
            "site_path": file_path,
            "mime_type": mime_type,
            "deployment_status": "local_staging_ready_for_siteregistry_upload",
            "circuit_id": circuit_id,
            "bytecode_sha256": bytecode_sha256,
            "xlayer_contracts": {
                "processor_factory": "0x1f09DAeFA827f02CBb40967cc91b259763760761",
                "container_opener": "0x536adD8F30f03b69f6fbF29d425A816A0dC50106",
                "site_registry": "0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6",
                "domain_binding": "0x68809Fd2fb343aA57D0aeB7f33Defe477c9666f9",
                "deweb_hub": "0xe61A9C7213a6Aa616C246a2B569e555B417b25ee",
            },
            "payload_size_bytes": self.payload_size_bytes,
            "chunk_size_bytes": self.chunk_size_bytes,
            "chunk_count": self.chunk_count,
            "siteregistry_chunk_max_bytes": 24000,
            "full_payload_sha256": self.full_payload_sha256_hex,
            "pod_merkle_root": self.pod_root_hex,
            "chunks": [
                {
                    "index": idx,
                    "sha256": ch_hex,
                    "leaf_hash": "0x"
                    + hashlib.sha256(struct.pack(">I", idx) + _normalize_hash32(ch_hex)).hexdigest(),
                }
                for idx, ch_hex in enumerate(self.chunk_sha256_hexes)
            ],
        }

    def to_tap11_manifest(self, resource_uri: str, mime_type: str = "application/json") -> Dict[str, Any]:
        """Legacy helper returning PoD bundle metadata (prefer `to_tap10_site_bundle` + TAP-11 service manifest)."""
        return self.to_tap10_site_bundle(
            uri_template=resource_uri,
            mime_type=mime_type,
        )


def build_pod_bundle(payload: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> PoDBundle:
    chunks = chunk_payload_bytes(payload, chunk_size)
    chunk_hashes = [hashlib.sha256(c).digest() for c in chunks]
    root = compute_pod_root(chunk_hashes)
    return PoDBundle(
        payload_size_bytes=len(payload),
        chunk_size_bytes=chunk_size,
        chunk_count=len(chunks),
        full_payload_sha256_hex="0x" + hashlib.sha256(payload).hexdigest(),
        chunk_sha256_hexes=tuple("0x" + d.hex() for d in chunk_hashes),
        pod_root_bytes=root,
    )


def verify_pod_delivery(
    delivered_bytes: bytes,
    expected_pod_root: bytes | str,
    expected_chunk_count: int,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Tuple[bool, PoDBundle, List[int]]:
    """Verify delivered raw bytes against an x402 PoD commitment."""
    bundle = build_pod_bundle(delivered_bytes, chunk_size=chunk_size)
    exp_root = _normalize_hash32(expected_pod_root)
    ok = (bundle.chunk_count == expected_chunk_count) and (bundle.pod_root_bytes == exp_root)
    mismatched_indices: List[int] = []
    if not ok and bundle.chunk_count != expected_chunk_count:
        mismatched_indices.append(-1)
    return ok, bundle, mismatched_indices
