"""Live X Layer Mainnet (196) & Testnet (1952) JSON-RPC & TapeOut Inspector.

Queries real X Layer public RPC (`https://rpc.xlayer.tech`) for chain ID,
latest block height, gas price, canonical 6-decimal USDT contract state, and
canonical TapeOut Protocol TAP-02 / TAP-10 / TAP-11 infrastructure:
  - ProcessorFactory: 0x1f09DAeFA827f02CBb40967cc91b259763760761
  - ContainerOpener : 0x536adD8F30f03b69f6fbF29d425A816A0dC50106
  - SiteRegistry    : 0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6
  - DomainBinding   : 0x68809Fd2fb343aA57D0aeB7f33Defe477c9666f9
  - DeWEB Hub       : 0xe61A9C7213a6Aa616C246a2B569e555B417b25ee
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import ssl
import time
from typing import Any, Dict, List, Tuple
import urllib.error
import urllib.request

XLAYER_MAINNET_RPC = "https://rpc.xlayer.tech"
XLAYER_MAINNET_FALLBACK_RPC = "https://xlayerrpc.okx.com"
XLAYER_TESTNET_RPC = "https://testrpc.xlayer.tech"
XLAYER_MAINNET_CHAIN_ID = 196
XLAYER_TESTNET_CHAIN_ID = 1952
XLAYER_CANONICAL_USDT = "0x1E4a5963aBFD975d8c9021ce480b42188849D41d"

# Canonical X Layer Mainnet (196) TapeOut Protocol Contracts (TAP-10 Area Code = 2)
XLAYER_TAPEOUT_AREA_CODE = 2
XLAYER_TAPEOUT_PROCESSOR_FACTORY = "0x1f09DAeFA827f02CBb40967cc91b259763760761"
XLAYER_TAPEOUT_CONTAINER_OPENER = "0x536adD8F30f03b69f6fbF29d425A816A0dC50106"
XLAYER_TAPEOUT_SITE_REGISTRY = "0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6"
XLAYER_TAPEOUT_DOMAIN_BINDING = "0x68809Fd2fb343aA57D0aeB7f33Defe477c9666f9"
XLAYER_TAPEOUT_DEWEB_HUB = "0xe61A9C7213a6Aa616C246a2B569e555B417b25ee"
XLAYER_TAPEOUT_SITE_REGISTRY_ACCEPTED_IMPL = "0xa85c4143d1d4a77f54b8e4ecc9e6d1418afea45f"
ERC1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"


def format_tap10_xlayer_uri(token_id: int, cpu_num: int, path: str = "/index.html", web_alias: bool = False) -> str:
    """Format canonical TAP-10 §3.1/§3.2 URI for X Layer (area code 2): tape://<#ID>.2.<cpuNum>.tape/..."""
    if token_id <= 0:
        raise ValueError(f"TAP-10 token_id must be >= 1, got {token_id}")
    if cpu_num < 0:
        raise ValueError(f"TAP-10 cpu_num must be >= 0, got {cpu_num}")
    norm_path = path if path.startswith("/") else f"/{path}"
    scheme = "web+tape" if web_alias else "tape"
    return f"{scheme}://{token_id}.{XLAYER_TAPEOUT_AREA_CODE}.{cpu_num}.tape{norm_path}"


@dataclass(frozen=True)
class TapeOutEcosystemSnapshot:
    """Live read-only verification of canonical TapeOut contracts on X Layer Mainnet (196)."""

    block_number: int
    processor_factory: str
    cpu_count: int
    genesis_cpu0: str
    genesis_cpu0_next_id: int
    site_registry: str
    site_registry_impl: str
    deweb_hub: str
    deweb_max_payload: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "block_number": self.block_number,
            "processor_factory": self.processor_factory,
            "cpu_count": self.cpu_count,
            "genesis_cpu0": self.genesis_cpu0,
            "genesis_cpu0_next_id": self.genesis_cpu0_next_id,
            "site_registry": self.site_registry,
            "site_registry_impl": self.site_registry_impl,
            "deweb_hub": self.deweb_hub,
            "deweb_max_payload": self.deweb_max_payload,
        }


@dataclass(frozen=True)
class XLayerChainSnapshot:
    """Verified live telemetry from an X Layer JSON-RPC endpoint."""

    rpc_url: str
    chain_id: int
    block_number: int
    gas_price_wei: int
    usdt_address: str
    usdt_decimals: int
    usdt_symbol: str
    latency_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rpc_url": self.rpc_url,
            "chain_id": self.chain_id,
            "block_number": self.block_number,
            "gas_price_wei": self.gas_price_wei,
            "gas_price_gwei": round(self.gas_price_wei / 1e9, 6),
            "usdt_address": self.usdt_address,
            "usdt_decimals": self.usdt_decimals,
            "usdt_symbol": self.usdt_symbol,
            "latency_ms": round(self.latency_ms, 2),
        }


def _decode_abi_string(hex_result: str) -> str:
    cleaned = hex_result[2:] if hex_result.startswith("0x") else hex_result
    raw = bytes.fromhex(cleaned)
    if len(raw) >= 64:
        str_len = int.from_bytes(raw[32:64], "big")
        return raw[64 : 64 + str_len].decode("utf-8", errors="replace")
    return raw.rstrip(b"\x00").decode("utf-8", errors="replace")


def _decode_abi_address(hex_result: str) -> str:
    cleaned = hex_result[2:] if hex_result.startswith("0x") else hex_result
    return "0x" + cleaned[-40:].lower()


class XLayerRPCClient:
    """Zero-dependency HTTP JSON-RPC 2.0 client for OKX X Layer."""

    def __init__(self, rpc_url: str = XLAYER_MAINNET_RPC, timeout_sec: float = 8.0) -> None:
        self.rpc_url = rpc_url
        self.timeout_sec = timeout_sec
        self._req_id = 0

    def _post_json(self, payload: Any) -> Any:
        encoded = json.dumps(payload).encode("utf-8")
        urls = [self.rpc_url]
        if self.rpc_url == XLAYER_MAINNET_RPC:
            urls.append(XLAYER_MAINNET_FALLBACK_RPC)

        last_exc: Exception | None = None
        for attempt in range(4):
            target_url = urls[attempt % len(urls)]
            req = urllib.request.Request(
                target_url,
                data=encoded,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "GuardedPay-TapeOut-XLayer/1.0",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError) as exc:
                last_exc = exc
                time.sleep(0.35 * (attempt + 1))

        assert last_exc is not None
        raise last_exc

    def call(self, method: str, params: List[Any] | None = None) -> Any:
        self._req_id += 1
        body = self._post_json({
            "jsonrpc": "2.0",
            "method": method,
            "params": params or [],
            "id": self._req_id,
        })
        if "error" in body and body["error"]:
            raise RuntimeError(f"X Layer RPC error ({method}): {body['error']}")
        return body["result"]

    def call_batch(self, requests: List[Tuple[str, List[Any]]]) -> List[Any]:
        batch_payload = []
        ids = []
        for method, params in requests:
            self._req_id += 1
            ids.append(self._req_id)
            batch_payload.append({
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
                "id": self._req_id,
            })
        responses = self._post_json(batch_payload)
        by_id = {item["id"]: item for item in responses}
        out = []
        for req_id, (method, _) in zip(ids, requests):
            item = by_id[req_id]
            if "error" in item and item["error"]:
                raise RuntimeError(f"X Layer RPC batch error ({method}): {item['error']}")
            out.append(item["result"])
        return out

    def get_chain_id(self) -> int:
        return int(self.call("eth_chainId"), 16)

    def get_block_number(self) -> int:
        return int(self.call("eth_blockNumber"), 16)

    def get_gas_price_wei(self) -> int:
        return int(self.call("eth_gasPrice"), 16)

    def eth_call(self, to_address: str, call_data_hex: str, block_tag: str = "latest") -> str:
        return str(
            self.call(
                "eth_call",
                [{"to": to_address, "data": call_data_hex}, block_tag],
            )
        )

    def get_storage_at(self, address: str, slot_hex: str, block_tag: str = "latest") -> str:
        return str(self.call("eth_getStorageAt", [address, slot_hex, block_tag]))

    def fetch_live_snapshot(
        self,
        usdt_address: str = XLAYER_CANONICAL_USDT,
    ) -> XLayerChainSnapshot:
        t0 = time.perf_counter()
        batch_reqs: List[Tuple[str, List[Any]]] = [
            ("eth_chainId", []),
            ("eth_blockNumber", []),
            ("eth_gasPrice", []),
            ("eth_call", [{"to": usdt_address, "data": "0x313ce567"}, "latest"]),
            ("eth_call", [{"to": usdt_address, "data": "0x95d89b41"}, "latest"]),
        ]
        chain_hex, blk_hex, gas_hex, dec_hex, sym_hex = self.call_batch(batch_reqs)
        chain_id = int(chain_hex, 16)
        block_number = int(blk_hex, 16)
        gas_price_wei = int(gas_hex, 16)
        usdt_decimals = int(dec_hex, 16) if chain_id == XLAYER_MAINNET_CHAIN_ID else 6
        usdt_symbol = _decode_abi_string(sym_hex) if chain_id == XLAYER_MAINNET_CHAIN_ID else "USDT"

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return XLayerChainSnapshot(
            rpc_url=self.rpc_url,
            chain_id=chain_id,
            block_number=block_number,
            gas_price_wei=gas_price_wei,
            usdt_address=usdt_address,
            usdt_decimals=usdt_decimals,
            usdt_symbol=usdt_symbol,
            latency_ms=elapsed_ms,
        )

    def fetch_tapeout_ecosystem_snapshot(self) -> TapeOutEcosystemSnapshot:
        """Query live X Layer Mainnet (196) TapeOut ProcessorFactory, SiteRegistry & DeWEB Hub."""
        blk_hex, cpu_count_hex, cpu0_raw, site_impl_raw, max_payload_hex = self.call_batch([
            ("eth_blockNumber", []),
            ("eth_call", [{"to": XLAYER_TAPEOUT_PROCESSOR_FACTORY, "data": "0xa94da8a7"}, "latest"]),
            ("eth_call", [{"to": XLAYER_TAPEOUT_PROCESSOR_FACTORY, "data": "0x4bc7cbbd" + (0).to_bytes(32, "big").hex()}, "latest"]),
            ("eth_getStorageAt", [XLAYER_TAPEOUT_SITE_REGISTRY, ERC1967_IMPL_SLOT, "latest"]),
            ("eth_call", [{"to": XLAYER_TAPEOUT_DEWEB_HUB, "data": "0xcfdd2b73"}, "latest"]),
        ])
        block_number = int(blk_hex, 16)
        cpu_count = int(cpu_count_hex, 16)
        cpu0 = _decode_abi_address(cpu0_raw)
        cpu0_next_id = int(self.eth_call(cpu0, "0x61b8ce8c", hex(block_number)), 16)
        site_impl = _decode_abi_address(site_impl_raw)
        max_payload = int(max_payload_hex, 16)
        return TapeOutEcosystemSnapshot(
            block_number=block_number,
            processor_factory=XLAYER_TAPEOUT_PROCESSOR_FACTORY,
            cpu_count=cpu_count,
            genesis_cpu0=cpu0,
            genesis_cpu0_next_id=cpu0_next_id,
            site_registry=XLAYER_TAPEOUT_SITE_REGISTRY,
            site_registry_impl=site_impl,
            deweb_hub=XLAYER_TAPEOUT_DEWEB_HUB,
            deweb_max_payload=max_payload,
        )
