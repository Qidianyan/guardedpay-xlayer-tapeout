"""Package self-contained `deweb_ui/index.html` into a TAP-10 DeWEB SiteBundle + TAP-11 Manifest Template."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tapeout_circuit import compute_bound_circuit_id, default_circuit_salt
from x402_gateway.crypto_eip712 import (
    derive_ephemeral_keypair,
    keccak256,
    sign_digest_recoverable,
    _abi_word_address,
    _abi_word_uint,
)
from x402_gateway.pod_merkle import build_pod_bundle, chunk_payload_bytes
from x402_gateway.xlayer_rpc import (
    XLAYER_TAPEOUT_DEWEB_HUB,
    XLAYER_TAPEOUT_PROCESSOR_FACTORY,
    XLAYER_TAPEOUT_SITE_REGISTRY,
    format_tap10_xlayer_uri,
)


def _build_tap11_manifest_template(circuits_addr: str, container_addr: str) -> dict:
    """Build a valid TAP-11 TapeAPI v0.1 manifest template signed over Chain ID 196 DeWEB Hub."""
    holder_priv, holder_addr = derive_ephemeral_keypair("evm_circuit_owner")
    _, signer_addr = derive_ephemeral_keypair("xlayer_alpha_data_provider_v1")
    expires = 1_826_000_000  # Unix timestamp for template

    domain_typehash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    )
    delegation_typehash = keccak256(
        b"Delegation(address container,address signer,uint64 expires)"
    )
    domain_sep = keccak256(
        domain_typehash
        + keccak256(b"TapeAPI")
        + keccak256(b"1")
        + _abi_word_uint(196)
        + _abi_word_address(XLAYER_TAPEOUT_DEWEB_HUB)
    )
    struct_hash = keccak256(
        delegation_typehash
        + _abi_word_address(container_addr)
        + _abi_word_address(signer_addr)
        + _abi_word_uint(expires)
    )
    digest = keccak256(b"\x19\x01" + domain_sep + struct_hash)
    sig65 = sign_digest_recoverable(holder_priv, digest)

    return {
        "tapeapi": "0.1",
        "name": "GuardedPay TapeOut x402 Escrow",
        "deployment_status": "local_staging_template_pending_onchain_deploy",
        "circuits": circuits_addr,
        "tokenId": "1",
        "container": container_addr,
        "signer": signer_addr,
        "delegation": {
            "expires": expires,
            "sig": "0x" + sig65.hex(),
        },
        "endpoints": {
            "live": [],
            "async": True,
        },
        "methods": [
            {
                "name": "quote_x402_pod_settlement",
                "priceBEM": "0",
                "params": {
                    "orderId": "bytes32",
                    "circuitId": "bytes32",
                    "amountMicroUsdt": "uint256",
                },
                "returns": {
                    "allowOut": "bool",
                    "stateDigest": "bytes32",
                    "podRoot": "bytes32",
                },
                "description": "Verify TapeOut 376-gate silicon guardrail & PoD Merkle root before X Layer USDT escrow.",
            }
        ],
    }


def build_deweb_tape_container() -> dict:
    ui_dir = ROOT / "deweb_ui"
    html_bytes = (ui_dir / "index.html").read_bytes()
    chunk_size = 4096
    pod_bundle = build_pod_bundle(html_bytes, chunk_size=chunk_size)
    raw_chunks = chunk_payload_bytes(html_bytes, chunk_size=chunk_size)

    _, ref_owner = derive_ephemeral_keypair("evm_circuit_owner")
    tapc_bin = (ROOT / "tapeout_circuit" / "artifacts" / "guardedpay_fuse_v1.tapc.bin").read_bytes()
    bytecode_sha_hex = "0x" + __import__("hashlib").sha256(tapc_bin).hexdigest()
    bound_cid_hex = "0x" + compute_bound_circuit_id(ref_owner, default_circuit_salt(), tapc_bin).hex()

    manifest = pod_bundle.to_tap10_site_bundle(
        chain_id=196,
        area_code=2,
        uri_template="tape://<#ID>.2.<cpuNum>.tape/index.html",
        file_path="/index.html",
        mime_type="text/html; charset=utf-8",
        circuit_id=bound_cid_hex,
        bytecode_sha256=bytecode_sha_hex,
    )
    manifest["tap10_example_uri"] = format_tap10_xlayer_uri(1, 0, "/index.html")
    manifest["xlayer_contracts"]["processor_factory"] = XLAYER_TAPEOUT_PROCESSOR_FACTORY
    manifest["xlayer_contracts"]["site_registry"] = XLAYER_TAPEOUT_SITE_REGISTRY
    manifest["xlayer_contracts"]["deweb_hub"] = XLAYER_TAPEOUT_DEWEB_HUB
    manifest["tapeapi_manifest_template"] = _build_tap11_manifest_template(
        circuits_addr="0x0000000000000000000000000000000000000000",
        container_addr="0x0000000000000000000000000000000000000000",
    )

    for idx, raw_shard in enumerate(raw_chunks):
        manifest["chunks"][idx]["byte_length"] = len(raw_shard)
        manifest["chunks"][idx]["data_base64"] = base64.b64encode(raw_shard).decode("ascii")

    out_path = ui_dir / "guardedpay_audit.tape.json"
    out_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[DeWEB .tape] Packaged {len(html_bytes)} bytes into {pod_bundle.chunk_count} shards (TAP-10/TAP-11)")
    print(f"[DeWEB .tape] PoD Merkle Root: {pod_bundle.pod_root_hex}")
    return manifest


if __name__ == "__main__":
    build_deweb_tape_container()
