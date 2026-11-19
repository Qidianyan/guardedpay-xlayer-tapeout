"""Live X Layer Mainnet (196) & Testnet (1952) JSON-RPC Inspector.

Queries real X Layer public RPC (`https://rpc.xlayer.tech`) for chain ID,
latest block height, gas price, and canonical 6-decimal USDT contract state.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import time
from typing import Any, Dict, List
import urllib.request

XLAYER_MAINNET_RPC = "https://rpc.xlayer.tech"
XLAYER_TESTNET_RPC = "https://testrpc.xlayer.tech"
XLAYER_MAINNET_CHAIN_ID = 196
XLAYER_TESTNET_CHAIN_ID = 1952
XLAYER_CANONICAL_USDT = "0x1E4a5963aBFD975d8c9021ce480b42188849D41d"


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


class XLayerRPCClient:
    """Zero-dependency HTTP JSON-RPC 2.0 client for OKX X Layer."""

    def __init__(self, rpc_url: str = XLAYER_MAINNET_RPC, timeout_sec: float = 8.0) -> None:
        self.rpc_url = rpc_url
        self.timeout_sec = timeout_sec
        self._req_id = 0

    def call(self, method: str, params: List[Any] | None = None) -> Any:
        self._req_id += 1
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params or [],
            "id": self._req_id,
        }
        req = urllib.request.Request(
            self.rpc_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": "GuardedPay-TapeOut-XLayer/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        if "error" in body and body["error"]:
            raise RuntimeError(f"X Layer RPC error ({method}): {body['error']}")
        return body["result"]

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

    def fetch_live_snapshot(
        self,
        usdt_address: str = XLAYER_CANONICAL_USDT,
    ) -> XLayerChainSnapshot:
        t0 = time.perf_counter()
        chain_id = self.get_chain_id()
        block_number = self.get_block_number()
        gas_price_wei = self.get_gas_price_wei()

        usdt_decimals = 6
        usdt_symbol = "USDT"
        if chain_id == XLAYER_MAINNET_CHAIN_ID:
            dec_hex = self.eth_call(usdt_address, "0x313ce567")
            sym_hex = self.eth_call(usdt_address, "0x95d89b41")
            usdt_decimals = int(dec_hex, 16)
            usdt_symbol = _decode_abi_string(sym_hex)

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
