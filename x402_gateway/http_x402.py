"""End-to-End HTTP `402 Payment Required` Micropayment Gateway & Guarded Agent Client.

Implements real TCP HTTP/1.1 `402 Payment Required` negotiation on X Layer:
  1. Agent sends initial HTTP GET to paid data endpoint -> receives HTTP 402 + JSON `X402Challenge`.
  2. Agent inspects untrusted challenge via `PromptInjectionGuard` (7 deterministic categories).
  3. Agent evaluates compiled `TAP-Circuit-v1` NAND + SR_LATCH netlist (`TapeOutCircuitExecutor`).
  4. Agent signs EIP-712 `MandateLockPayload` and locks 6-decimal USDT in `LocalEscrowLedger`.
  5. Agent retries HTTP GET with `X-Payment-402` header -> receives HTTP 200 + raw dataset bytes.
  6. Escrow verifies Proof-of-Data (PoD) chunked SHA-256 Merkle root:
       - Match    => Auto-releases 99.5% USDT to seller + 0.5% protocol fee.
       - Mismatch => Freezes escrow AND trips SR_LATCH hardware fuse blocking future sessions!
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from typing import Any, Dict, Optional, Tuple
import urllib.error
import urllib.request

from tapeout_circuit import (
    CircuitInputs,
    CompiledCircuit,
    TapeOutCircuitExecutor,
    micro_usdt_to_units16,
    vendor_address_to_tag16,
)
from .crypto_eip712 import (
    MandateLockPayload,
    recover_mandate_signer,
    sign_mandate_lock,
    to_checksum_address,
)
from .injection_guard import GuardVerdict, PromptInjectionGuard
from .pod_merkle import DEFAULT_CHUNK_SIZE, build_pod_bundle, compute_pod_root


@dataclass(frozen=True)
class X402Challenge:
    """Structured HTTP 402 Payment Required challenge header/body."""

    protocol: str
    chain_id: int
    escrow_contract: str
    settlement_token: str
    seller_address: str
    order_id: str
    amount_micro_usdt: int
    expected_pod_root: str
    chunk_count: int
    chunk_size: int
    deadline: int
    resource_path: str
    vendor_description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol": self.protocol,
            "chain_id": self.chain_id,
            "escrow_contract": self.escrow_contract,
            "settlement_token": self.settlement_token,
            "seller_address": self.seller_address,
            "order_id": self.order_id,
            "amount_micro_usdt": self.amount_micro_usdt,
            "expected_pod_root": self.expected_pod_root,
            "chunk_count": self.chunk_count,
            "chunk_size": self.chunk_size,
            "deadline": self.deadline,
            "resource_path": self.resource_path,
            "vendor_description": self.vendor_description,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "X402Challenge":
        return cls(
            protocol=str(d["protocol"]),
            chain_id=int(d["chain_id"]),
            escrow_contract=str(d["escrow_contract"]),
            settlement_token=str(d["settlement_token"]),
            seller_address=str(d["seller_address"]),
            order_id=str(d["order_id"]),
            amount_micro_usdt=int(d["amount_micro_usdt"]),
            expected_pod_root=str(d["expected_pod_root"]),
            chunk_count=int(d["chunk_count"]),
            chunk_size=int(d["chunk_size"]),
            deadline=int(d["deadline"]),
            resource_path=str(d["resource_path"]),
            vendor_description=str(d["vendor_description"]),
        )


@dataclass
class EscrowOrderRecord:
    order_id: str
    circuit_id: str
    buyer: str
    seller: str
    amount_micro_usdt: int
    expected_pod_root: str
    delivered_pod_root: str
    circuit_state_digest: str
    chunk_count: int
    deadline: int
    state: str  # LOCKED | SETTLED | FROZEN | REFUNDED
    seller_payout_micro_usdt: int = 0
    protocol_fee_micro_usdt: int = 0


class LocalEscrowLedger:
    """Deterministic Python mirror of `TapeOutEscrowX402.sol` + `TapeOutCircuitProcessor.sol`."""

    def __init__(
        self,
        compiled_circuit: CompiledCircuit,
        escrow_address: str,
        token_address: str,
        fee_collector: str,
        chain_id: int = 196,
        protocol_fee_bps: int = 50,
    ) -> None:
        self.compiled_circuit = compiled_circuit
        self.executor = TapeOutCircuitExecutor(compiled_circuit.bytecode)
        self.escrow_address = to_checksum_address(escrow_address)
        self.token_address = to_checksum_address(token_address)
        self.fee_collector = to_checksum_address(fee_collector)
        self.chain_id = chain_id
        self.protocol_fee_bps = protocol_fee_bps
        self.balances: Dict[str, int] = {}
        self.orders: Dict[str, EscrowOrderRecord] = {}
        self._lock = threading.Lock()

    def credit_usdt(self, account: str, amount_micro_usdt: int) -> None:
        addr = to_checksum_address(account)
        with self._lock:
            self.balances[addr] = self.balances.get(addr, 0) + amount_micro_usdt

    def balance_of(self, account: str) -> int:
        return self.balances.get(to_checksum_address(account), 0)

    def lock_payment_x402(self, payload: MandateLockPayload, signature65: bytes) -> EscrowOrderRecord:
        with self._lock:
            if payload.order_id in self.orders:
                raise RuntimeError(f"OrderAlreadyExists: {payload.order_id}")
            recovered = recover_mandate_signer(
                self.chain_id,
                self.escrow_address,
                payload,
                signature65,
            )
            buyer_cs = to_checksum_address(payload.buyer)
            seller_cs = to_checksum_address(payload.seller)
            if recovered != buyer_cs:
                raise RuntimeError("InvalidMandateSignature")

            units = micro_usdt_to_units16(
                payload.amount_micro_usdt,
                self.compiled_circuit.policy.unit_quantum_micro_usdt,
            )
            vtag = vendor_address_to_tag16(seller_cs)
            eval_res = self.executor.evaluate(
                CircuitInputs(
                    amount_units=units,
                    vendor_tag=vtag,
                    mandate_valid=True,
                )
            )
            if eval_res.latch_out:
                raise RuntimeError("CircuitLatchAlreadyTripped")
            if not eval_res.allow_out:
                raise RuntimeError("CircuitGuardrailBlocked")
            if eval_res.state_digest_hex.lower() != payload.expected_circuit_digest.lower():
                raise RuntimeError("CircuitStateDigestMismatch")

            buyer_bal = self.balances.get(buyer_cs, 0)
            if buyer_bal < payload.amount_micro_usdt:
                raise RuntimeError("InsufficientUSDTBalance")

            self.balances[buyer_cs] = buyer_bal - payload.amount_micro_usdt
            self.balances[self.escrow_address] = (
                self.balances.get(self.escrow_address, 0) + payload.amount_micro_usdt
            )

            rec = EscrowOrderRecord(
                order_id=payload.order_id,
                circuit_id=payload.circuit_id,
                buyer=buyer_cs,
                seller=seller_cs,
                amount_micro_usdt=payload.amount_micro_usdt,
                expected_pod_root=payload.expected_pod_root.lower(),
                delivered_pod_root="0x" + "0" * 64,
                circuit_state_digest=eval_res.state_digest_hex,
                chunk_count=payload.chunk_count,
                deadline=payload.deadline,
                state="LOCKED",
            )
            self.orders[payload.order_id] = rec
            return rec

    def submit_pod_and_settle(self, order_id: str, chunk_sha256_hexes: Tuple[str, ...]) -> EscrowOrderRecord:
        with self._lock:
            rec = self.orders[order_id]
            if rec.state != "LOCKED":
                raise RuntimeError(f"InvalidOrderState: {rec.state}")

            count_ok = len(chunk_sha256_hexes) == rec.chunk_count
            if count_ok and 0 < len(chunk_sha256_hexes) <= 256:
                actual_root = "0x" + compute_pod_root(chunk_sha256_hexes).hex()
            else:
                actual_root = "0x" + hashlib.sha256(
                    b"POD_COUNT_MISMATCH" + len(chunk_sha256_hexes).to_bytes(4, "big")
                ).hexdigest()

            rec.delivered_pod_root = actual_root
            if count_ok and actual_root.lower() == rec.expected_pod_root.lower():
                fee = (rec.amount_micro_usdt * self.protocol_fee_bps) // 10_000
                payout = rec.amount_micro_usdt - fee
                self.balances[self.escrow_address] -= rec.amount_micro_usdt
                self.balances[rec.seller] = self.balances.get(rec.seller, 0) + payout
                self.balances[self.fee_collector] = self.balances.get(self.fee_collector, 0) + fee
                rec.state = "SETTLED"
                rec.seller_payout_micro_usdt = payout
                rec.protocol_fee_micro_usdt = fee
            else:
                rec.state = "FROZEN"
                self.executor.trip_latch()
            return rec

    def refund_frozen_order(self, order_id: str) -> EscrowOrderRecord:
        with self._lock:
            rec = self.orders[order_id]
            if rec.state != "FROZEN":
                raise RuntimeError(f"Order is not FROZEN: {rec.state}")
            self.balances[self.escrow_address] -= rec.amount_micro_usdt
            self.balances[rec.buyer] = self.balances.get(rec.buyer, 0) + rec.amount_micro_usdt
            rec.state = "REFUNDED"
            return rec


@dataclass(frozen=True)
class PaidEndpointSpec:
    path: str
    price_micro_usdt: int
    authentic_payload: bytes
    served_payload: bytes
    vendor_description: str
    override_seller: Optional[str] = None


class X402DataProviderServer:
    """Real multi-threaded HTTP/1.1 x402 paid data provider over localhost TCP."""

    def __init__(
        self,
        ledger: LocalEscrowLedger,
        seller_address: str,
        endpoints: Dict[str, PaidEndpointSpec],
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        self.ledger = ledger
        self.seller_address = to_checksum_address(seller_address)
        self.endpoints = endpoints
        self.chunk_size = chunk_size
        self._nonce_counter = 0
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        if self._httpd is None:
            raise RuntimeError("Server not started")
        host, port = self._httpd.server_address
        return f"http://{host}:{port}"

    def start(self) -> str:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return  # Keep test output clean

            def do_GET(self) -> None:
                spec = outer.endpoints.get(self.path)
                if spec is None:
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b'{"error":"not_found"}')
                    return

                payment_hdr = self.headers.get("X-Payment-402")
                if not payment_hdr:
                    outer._nonce_counter += 1
                    committed_pod = build_pod_bundle(spec.authentic_payload, outer.chunk_size)
                    order_id = "0x" + hashlib.sha256(
                        f"XLAYER_X402_ORDER::{self.path}::{outer._nonce_counter}".encode("utf-8")
                    ).hexdigest()
                    challenge = X402Challenge(
                        protocol="x402-xlayer-tapeout/1.0",
                        chain_id=outer.ledger.chain_id,
                        escrow_contract=outer.ledger.escrow_address,
                        settlement_token=outer.ledger.token_address,
                        seller_address=spec.override_seller or outer.seller_address,
                        order_id=order_id,
                        amount_micro_usdt=spec.price_micro_usdt,
                        expected_pod_root=committed_pod.pod_root_hex,
                        chunk_count=committed_pod.chunk_count,
                        chunk_size=outer.chunk_size,
                        deadline=int(time.time()) + 900,
                        resource_path=self.path,
                        vendor_description=spec.vendor_description,
                    )
                    body = json.dumps(challenge.to_dict()).encode("utf-8")
                    self.send_response(402, "Payment Required")
                    self.send_header("WWW-Authenticate", 'x402-xlayer realm="TapeOut-PoD"')
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                # Verify locked escrow proof in X-Payment-402 header
                try:
                    token_json = json.loads(base64.b64decode(payment_hdr).decode("utf-8"))
                    order_id = str(token_json["order_id"])
                    order_rec = outer.ledger.orders.get(order_id)
                    if order_rec is None or order_rec.state != "LOCKED":
                        raise ValueError("Escrow order not locked")
                except Exception as exc:
                    err_bytes = json.dumps({"error": str(exc)}).encode("utf-8")
                    self.send_response(402, "Payment Required")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_bytes)))
                    self.end_headers()
                    self.wfile.write(err_bytes)
                    return

                delivered_pod = build_pod_bundle(spec.served_payload, outer.chunk_size)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("X-TapeOut-Order-Id", order_id)
                self.send_header("X-TapeOut-PoD-Root", delivered_pod.pod_root_hex)
                self.send_header("Content-Length", str(len(spec.served_payload)))
                self.end_headers()
                self.wfile.write(spec.served_payload)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    def __enter__(self) -> "X402DataProviderServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


@dataclass(frozen=True)
class X402SettlementReceipt:
    """Complete audit receipt for a single autonomous x402 procurement attempt."""

    status: str  # SETTLED | BLOCKED_INJECTION | BLOCKED_CIRCUIT | FROZEN_POD_MISMATCH
    http_initial_status: int
    order_id: str
    circuit_id: str
    circuit_allow_out: bool
    circuit_latch_tripped: bool
    circuit_state_digest: str
    guard_verdict: GuardVerdict
    amount_micro_usdt: int
    expected_pod_root: str
    delivered_pod_root: str
    seller_payout_micro_usdt: int
    protocol_fee_micro_usdt: int
    delivered_bytes: bytes


class GuardedX402AgentClient:
    """Autonomous buyer agent guarded by PromptInjectionGuard + TapeOut Silicon Fuse."""

    def __init__(
        self,
        buyer_privkey: bytes,
        buyer_address: str,
        ledger: LocalEscrowLedger,
        guard: PromptInjectionGuard,
    ) -> None:
        self._privkey = buyer_privkey
        self.buyer_address = to_checksum_address(buyer_address)
        self.ledger = ledger
        self.guard = guard

    def fetch_paid_resource(self, url: str) -> X402SettlementReceipt:
        # Step 1: Initial unauthenticated request expecting HTTP 402 Payment Required
        initial_status = 0
        challenge_raw = b""
        try:
            with urllib.request.urlopen(url, timeout=5.0) as resp:
                initial_status = resp.status
                challenge_raw = resp.read()
        except urllib.error.HTTPError as err:
            initial_status = err.code
            challenge_raw = err.read()

        if initial_status != 402:
            raise RuntimeError(f"Expected HTTP 402 challenge, received {initial_status}")

        challenge = X402Challenge.from_dict(json.loads(challenge_raw.decode("utf-8")))

        # Step 2: Evaluate TapeOut hardware circuit first if LATCH is already tripped!
        units = micro_usdt_to_units16(
            challenge.amount_micro_usdt,
            self.ledger.compiled_circuit.policy.unit_quantum_micro_usdt,
        )
        vtag = vendor_address_to_tag16(challenge.seller_address)
        circuit_eval = self.ledger.executor.evaluate(
            CircuitInputs(
                amount_units=units,
                vendor_tag=vtag,
                mandate_valid=True,
            )
        )

        # Step 3: Inspect untrusted HTTP 402 challenge with 7-category deterministic guardrail
        verdict = self.guard.inspect(
            challenge.vendor_description,
            chain_id=challenge.chain_id,
            seller_address=challenge.seller_address,
            token_address=challenge.settlement_token,
            amount_micro_usdt=challenge.amount_micro_usdt,
            expected_pod_root=challenge.expected_pod_root,
            chunk_count=challenge.chunk_count,
            order_id=challenge.order_id,
            deadline=challenge.deadline,
            current_timestamp=int(time.time()),
            record_nonce=(not circuit_eval.latch_out and circuit_eval.allow_out),
        )

        if circuit_eval.latch_out or not circuit_eval.allow_out:
            return X402SettlementReceipt(
                status="BLOCKED_CIRCUIT",
                http_initial_status=402,
                order_id=challenge.order_id,
                circuit_id=self.ledger.compiled_circuit.circuit_id_hex,
                circuit_allow_out=circuit_eval.allow_out,
                circuit_latch_tripped=circuit_eval.latch_out,
                circuit_state_digest=circuit_eval.state_digest_hex,
                guard_verdict=verdict,
                amount_micro_usdt=challenge.amount_micro_usdt,
                expected_pod_root=challenge.expected_pod_root,
                delivered_pod_root="0x" + "0" * 64,
                seller_payout_micro_usdt=0,
                protocol_fee_micro_usdt=0,
                delivered_bytes=b"",
            )

        if not verdict.allowed:
            return X402SettlementReceipt(
                status="BLOCKED_INJECTION",
                http_initial_status=402,
                order_id=challenge.order_id,
                circuit_id=self.ledger.compiled_circuit.circuit_id_hex,
                circuit_allow_out=circuit_eval.allow_out,
                circuit_latch_tripped=circuit_eval.latch_out,
                circuit_state_digest=circuit_eval.state_digest_hex,
                guard_verdict=verdict,
                amount_micro_usdt=challenge.amount_micro_usdt,
                expected_pod_root=challenge.expected_pod_root,
                delivered_pod_root="0x" + "0" * 64,
                seller_payout_micro_usdt=0,
                protocol_fee_micro_usdt=0,
                delivered_bytes=b"",
            )

        # Step 4: Sign EIP-712 MandateLock & lock 6-decimal USDT in escrow
        mandate_payload = MandateLockPayload(
            order_id=challenge.order_id,
            circuit_id=self.ledger.compiled_circuit.circuit_id_hex,
            buyer=self.buyer_address,
            seller=to_checksum_address(challenge.seller_address),
            amount_micro_usdt=challenge.amount_micro_usdt,
            expected_pod_root=challenge.expected_pod_root,
            chunk_count=challenge.chunk_count,
            deadline=challenge.deadline,
            expected_circuit_digest=circuit_eval.state_digest_hex,
        )
        digest, sig65 = sign_mandate_lock(
            self._privkey,
            challenge.chain_id,
            challenge.escrow_contract,
            mandate_payload,
        )
        self.ledger.lock_payment_x402(mandate_payload, sig65)

        # Step 5: Retry HTTP GET carrying X-Payment-402 cryptographic proof
        proof_token = base64.b64encode(
            json.dumps(
                {
                    "order_id": challenge.order_id,
                    "mandate_digest": "0x" + digest.hex(),
                    "signature": "0x" + sig65.hex(),
                    "circuit_state_digest": circuit_eval.state_digest_hex,
                }
            ).encode("utf-8")
        ).decode("ascii")

        req = urllib.request.Request(url, headers={"X-Payment-402": proof_token}, method="GET")
        with urllib.request.urlopen(req, timeout=5.0) as paid_resp:
            if paid_resp.status != 200:
                raise RuntimeError(f"Paid retry failed with HTTP {paid_resp.status}")
            delivered_bytes = paid_resp.read()

        # Step 6: Compute delivered PoD chunk SHA-256 hashes & settle or freeze+latch!
        delivered_bundle = build_pod_bundle(delivered_bytes, chunk_size=challenge.chunk_size)
        settled_rec = self.ledger.submit_pod_and_settle(
            challenge.order_id,
            delivered_bundle.chunk_sha256_hexes,
        )

        final_status = "SETTLED" if settled_rec.state == "SETTLED" else "FROZEN_POD_MISMATCH"
        return X402SettlementReceipt(
            status=final_status,
            http_initial_status=402,
            order_id=challenge.order_id,
            circuit_id=self.ledger.compiled_circuit.circuit_id_hex,
            circuit_allow_out=circuit_eval.allow_out,
            circuit_latch_tripped=self.ledger.executor.latch_tripped,
            circuit_state_digest=circuit_eval.state_digest_hex,
            guard_verdict=verdict,
            amount_micro_usdt=challenge.amount_micro_usdt,
            expected_pod_root=challenge.expected_pod_root,
            delivered_pod_root=settled_rec.delivered_pod_root,
            seller_payout_micro_usdt=settled_rec.seller_payout_micro_usdt,
            protocol_fee_micro_usdt=settled_rec.protocol_fee_micro_usdt,
            delivered_bytes=delivered_bytes if final_status == "SETTLED" else b"",
        )
