"""GuardedPay TapeOut x402 Micropayment Gateway & Security Guardrail Suite.

Provides native EVM EIP-712 Mandate signing & recovery, Proof-of-Data (PoD)
SHA-256 Merkle verification, 7-category deterministic Prompt Injection fencing,
live X Layer RPC inspection, and end-to-end HTTP 402 Payment Required execution.
"""

from .crypto_eip712 import (
    MandateLockPayload,
    keccak256,
    to_checksum_address,
    derive_ephemeral_keypair,
    privkey_to_address,
    compute_mandate_eip712_digest,
    sign_mandate_lock,
    recover_mandate_signer,
)
from .pod_merkle import (
    PoDBundle,
    chunk_payload_bytes,
    compute_pod_root,
    build_pod_bundle,
    verify_pod_delivery,
    build_chunk_merkle_proof,
    verify_chunk_merkle_proof,
)
from .injection_guard import (
    GuardVerdict,
    PromptInjectionGuard,
    wrap_untrusted_vendor_payload,
)
from .xlayer_rpc import (
    XLAYER_MAINNET_RPC,
    XLAYER_TESTNET_RPC,
    XLAYER_MAINNET_CHAIN_ID,
    XLAYER_TESTNET_CHAIN_ID,
    XLAYER_CANONICAL_USDT,
    XLAYER_TAPEOUT_PROCESSOR_FACTORY,
    XLAYER_TAPEOUT_SITE_REGISTRY,
    XLAYER_TAPEOUT_DEWEB_HUB,
    XLAYER_TAPEOUT_CONTAINER_OPENER,
    XLAYER_TAPEOUT_DOMAIN_BINDING,
    TapeOutEcosystemSnapshot,
    XLayerChainSnapshot,
    XLayerRPCClient,
    format_tap10_xlayer_uri,
)
from .http_x402 import (
    X402Challenge,
    X402SettlementReceipt,
    LocalEscrowLedger,
    X402DataProviderServer,
    GuardedX402AgentClient,
)

__all__ = [
    "MandateLockPayload",
    "keccak256",
    "to_checksum_address",
    "derive_ephemeral_keypair",
    "privkey_to_address",
    "compute_mandate_eip712_digest",
    "sign_mandate_lock",
    "recover_mandate_signer",
    "PoDBundle",
    "chunk_payload_bytes",
    "compute_pod_root",
    "build_pod_bundle",
    "verify_pod_delivery",
    "build_chunk_merkle_proof",
    "verify_chunk_merkle_proof",
    "GuardVerdict",
    "PromptInjectionGuard",
    "wrap_untrusted_vendor_payload",
    "XLAYER_MAINNET_RPC",
    "XLAYER_TESTNET_RPC",
    "XLAYER_MAINNET_CHAIN_ID",
    "XLAYER_TESTNET_CHAIN_ID",
    "XLAYER_CANONICAL_USDT",
    "XLAYER_TAPEOUT_PROCESSOR_FACTORY",
    "XLAYER_TAPEOUT_SITE_REGISTRY",
    "XLAYER_TAPEOUT_DEWEB_HUB",
    "XLAYER_TAPEOUT_CONTAINER_OPENER",
    "XLAYER_TAPEOUT_DOMAIN_BINDING",
    "TapeOutEcosystemSnapshot",
    "XLayerChainSnapshot",
    "XLayerRPCClient",
    "format_tap10_xlayer_uri",
    "X402Challenge",
    "X402SettlementReceipt",
    "LocalEscrowLedger",
    "X402DataProviderServer",
    "GuardedX402AgentClient",
]
