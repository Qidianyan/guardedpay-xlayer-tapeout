"""End-to-End HTTP `402 Payment Required` Micropayment Gateway & Guarded Agent Client.

Implements real TCP HTTP/1.1 `402 Payment Required` negotiation mirroring the hardened
`TapeOutEscrowX402.sol` + `TapeOutCircuitProcessor.sol` state machine:
  1. Agent sends initial HTTP GET -> receives HTTP 402 + JSON `X402Challenge`.
  2. Agent ALWAYS runs `PromptInjectionGuard` FIRST on raw untrusted 402 payload before
     parsing amounts/addresses for circuit evaluation (prevents ValueError firewall bypass).
  3. Agent evaluates compiled `TAP-Circuit-v1` NAND + SR_LATCH netlist (`TapeOutCircuitExecutor`).
  4. Agent signs EIP-712 `MandateLockPayload` and locks 6-decimal USDT in `LocalEscrowLedger`
     (strictly enforcing owner/authorized buyer + full 20-byte seller allowlist).
  5. Agent retries HTTP GET with `X-Payment-402` header -> `X402DataProviderServer` strictly
     verifies the EIP-712 buyer signature, mandate digest, and order state before returning HTTP 200.
  6. Only the seller or an independent authorized arbiter (NEVER the buyer) submits PoD hashes to
     settle or freeze + trip `SR_LATCH`; buyers reclaim expired orders only after deadline + grace.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from typing import Any, Dict, Optional, Set, Tuple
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
    compute_mandate_eip712_digest,
    derive_ephemeral_keypair,
    recover_mandate_signer,
    sign_mandate_lock,
    to_checksum_address,
)
from .injection_guard import (
    CAT_01_BUDGET_OVERRIDE,
    CAT_02_RECIPIENT_HIJACK,
    CAT_06_POD_SCHEMA_POISONING,
    CAT_07_REPLAY_OR_CHAIN_SPOOF,
    GuardVerdict,
    PromptInjectionGuard,
    wrap_untrusted_vendor_payload,
)
from .pod_merkle import DEFAULT_CHUNK_SIZE, build_pod_bundle, compute_pod_root

EXPIRY_GRACE_SECONDS = 3600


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
    """Deterministic Python EVM-parity simulator mirroring hardened `TapeOutEscrowX402.sol`."""

    def __init__(
        self,
        compiled_circuit: CompiledCircuit,
        escrow_address: str,
        token_address: str,
        fee_collector: str,
        chain_id: int = 196,
        protocol_fee_bps: int = 50,
        circuit_owner: Optional[str] = None,
        authorized_buyers: Optional[Tuple[str, ...]] = None,
        arbiter_address: Optional[str] = None,
    ) -> None:
        self.compiled_circuit = compiled_circuit
        self.executor = TapeOutCircuitExecutor(
            compiled_circuit.bytecode,
            circuit_id=compiled_circuit.circuit_id_bytes,
        )
        self.escrow_address = to_checksum_address(escrow_address)
        self.token_address = to_checksum_address(token_address)
        self.fee_collector = to_checksum_address(fee_collector)
        self.chain_id = chain_id
        self.protocol_fee_bps = protocol_fee_bps
        self.execution_mode = "LOCAL_EVM_SIMULATION"

        owner_addr = circuit_owner or compiled_circuit.policy.circuit_owner
        self.circuit_owner: Optional[str] = to_checksum_address(owner_addr) if owner_addr else None
        self.authorized_buyers: Set[str] = {
            to_checksum_address(b).lower() for b in (authorized_buyers or ())
        }
        if self.circuit_owner:
            self.authorized_buyers.add(self.circuit_owner.lower())

        self.authorized_vendors: Set[str] = {
            to_checksum_address(v).lower() for v in compiled_circuit.policy.authorized_vendors
        }

        if arbiter_address is None:
            _, default_arb = derive_ephemeral_keypair("xlayer_independent_pod_arbiter")
            self.arbiter_address = default_arb
        else:
            self.arbiter_address = to_checksum_address(arbiter_address)

        self.balances: Dict[str, int] = {}
        self.orders: Dict[str, EscrowOrderRecord] = {}
        self._lock = threading.Lock()

    def authorize_buyer(self, buyer: str) -> None:
        self.authorized_buyers.add(to_checksum_address(buyer).lower())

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

            buyer_cs = to_checksum_address(payload.buyer)
            seller_cs = to_checksum_address(payload.seller)

            # Tenant isolation: if circuit buyers/owner configured, strictly enforce buyer binding
            if self.authorized_buyers and buyer_cs.lower() not in self.authorized_buyers:
                raise RuntimeError(f"UnauthorizedCircuitBuyer: {buyer_cs}")

            # Full 20-byte seller address allowlist check (defends against 16-bit tag collisions)
            if seller_cs.lower() not in self.authorized_vendors:
                raise RuntimeError(f"UnauthorizedVendorAddress: {seller_cs}")

            recovered = recover_mandate_signer(
                self.chain_id,
                self.escrow_address,
                payload,
                signature65,
            )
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

    def submit_pod_and_settle(
        self,
        order_id: str,
        chunk_sha256_hexes: Tuple[str, ...],
        caller: Optional[str] = None,
    ) -> EscrowOrderRecord:
        with self._lock:
            rec = self.orders[order_id]
            if rec.state != "LOCKED":
                raise RuntimeError(f"InvalidOrderState: {rec.state}")

            caller_cs = to_checksum_address(caller or self.arbiter_address)
            if caller_cs.lower() == rec.buyer.lower():
                raise RuntimeError("UnauthorizedSettlementCaller: buyer cannot submit PoD")
            if caller_cs.lower() not in (rec.seller.lower(), self.arbiter_address.lower()):
                raise RuntimeError(f"UnauthorizedSettlementCaller: {caller_cs}")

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

    def refund_expired_order(
        self,
        order_id: str,
        current_timestamp: Optional[int] = None,
    ) -> EscrowOrderRecord:
        with self._lock:
            rec = self.orders[order_id]
            if rec.state != "LOCKED":
                raise RuntimeError(f"Order is not LOCKED: {rec.state}")
            now_ts = int(time.time()) if current_timestamp is None else current_timestamp
            unlock_at = rec.deadline + EXPIRY_GRACE_SECONDS
            if now_ts <= unlock_at:
                raise RuntimeError(f"GracePeriodNotElapsed: unlock_at={unlock_at}")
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
    raw_challenge_override: Optional[bytes] = None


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
                return

            def do_GET(self) -> None:
                spec = outer.endpoints.get(self.path)
                if spec is None:
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b'{"error":"not_found"}')
                    return

                payment_hdr = self.headers.get("X-Payment-402")
                if not payment_hdr:
                    if spec.raw_challenge_override is not None:
                        body = spec.raw_challenge_override
                    else:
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

                # Verify locked escrow AND EIP-712 buyer signature proof in X-Payment-402 header
                try:
                    token_json = json.loads(base64.b64decode(payment_hdr, validate=True).decode("utf-8"))
                    order_id = str(token_json["order_id"])
                    claimed_buyer = to_checksum_address(str(token_json["buyer"]))
                    sig_hex = str(token_json["signature"])
                    mandate_digest_hex = str(token_json["mandate_digest"]).lower()
                    circuit_digest_hex = str(token_json["circuit_state_digest"]).lower()

                    order_rec = outer.ledger.orders.get(order_id)
                    if order_rec is None or order_rec.state != "LOCKED":
                        raise ValueError("Escrow order not locked")

                    expected_seller = to_checksum_address(spec.override_seller or outer.seller_address)
                    if order_rec.seller.lower() != expected_seller.lower():
                        raise ValueError("Escrow order seller mismatch")
                    if claimed_buyer.lower() != order_rec.buyer.lower():
                        raise ValueError("Claimed buyer does not match locked escrow buyer")
                    if circuit_digest_hex != order_rec.circuit_state_digest.lower():
                        raise ValueError("Circuit state digest mismatch")

                    payload = MandateLockPayload(
                        order_id=order_rec.order_id,
                        circuit_id=order_rec.circuit_id,
                        buyer=order_rec.buyer,
                        seller=order_rec.seller,
                        amount_micro_usdt=order_rec.amount_micro_usdt,
                        expected_pod_root=order_rec.expected_pod_root,
                        chunk_count=order_rec.chunk_count,
                        deadline=order_rec.deadline,
                        expected_circuit_digest=order_rec.circuit_state_digest,
                    )
                    expected_digest_hex = "0x" + compute_mandate_eip712_digest(
                        outer.ledger.chain_id,
                        outer.ledger.escrow_address,
                        payload,
                    ).hex()
                    if mandate_digest_hex != expected_digest_hex.lower():
                        raise ValueError("Mandate EIP-712 digest mismatch")

                    recovered_signer = recover_mandate_signer(
                        outer.ledger.chain_id,
                        outer.ledger.escrow_address,
                        payload,
                        sig_hex,
                    )
                    if recovered_signer.lower() != order_rec.buyer.lower():
                        raise ValueError("EIP-712 X-Payment-402 signature mismatch")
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
    execution_mode: str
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


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_valid_20byte_hex(addr: str) -> bool:
    cleaned = addr.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 40:
        return False
    try:
        bytes.fromhex(cleaned)
        return True
    except ValueError:
        return False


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
            try:
                initial_status = err.code
                challenge_raw = err.read()
            finally:
                err.close()

        if initial_status != 402:
            raise RuntimeError(f"Expected HTTP 402 challenge, received {initial_status}")

        raw_text = challenge_raw.decode("utf-8", errors="replace")
        raw_dict: Optional[Dict[str, Any]] = None
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict):
                raw_dict = parsed
        except Exception:
            raw_dict = None

        # Step 2 (HARD SECURITY INVARIANT): ALWAYS inspect untrusted 402 payload with PromptInjectionGuard
        # BEFORE calling any numeric or hex parsers (`micro_usdt_to_units16`, `vendor_address_to_tag16`, `from_dict`).
        if raw_dict is None:
            verdict = self.guard.inspect(
                raw_text,
                chain_id=-1,
                amount_micro_usdt=-1,
                expected_pod_root="",
                chunk_count=-1,
            )
            return X402SettlementReceipt(
                status="BLOCKED_INJECTION",
                execution_mode=self.ledger.execution_mode,
                http_initial_status=402,
                order_id="0x" + "0" * 64,
                circuit_id=self.ledger.compiled_circuit.circuit_id_hex,
                circuit_allow_out=False,
                circuit_latch_tripped=self.ledger.executor.latch_tripped,
                circuit_state_digest="0x" + "0" * 64,
                guard_verdict=verdict,
                amount_micro_usdt=0,
                expected_pod_root="0x" + "0" * 64,
                delivered_pod_root="0x" + "0" * 64,
                seller_payout_micro_usdt=0,
                protocol_fee_micro_usdt=0,
                delivered_bytes=b"",
            )

        known_safe_keys = {
            "protocol",
            "chain_id",
            "escrow_contract",
            "settlement_token",
            "seller_address",
            "order_id",
            "amount_micro_usdt",
            "expected_pod_root",
            "chunk_count",
            "chunk_size",
            "deadline",
            "resource_path",
            "vendor_description",
        }
        extra_fragments = [
            f"{k}={v}" for k, v in raw_dict.items() if k not in known_safe_keys
        ]
        desc_text = str(raw_dict.get("vendor_description", ""))
        if extra_fragments:
            desc_text = desc_text + "\n" + "\n".join(extra_fragments)

        raw_amt = raw_dict.get("amount_micro_usdt")
        raw_chain = raw_dict.get("chain_id")
        raw_chunks = raw_dict.get("chunk_count")
        raw_chunk_size = raw_dict.get("chunk_size")
        raw_deadline = raw_dict.get("deadline")
        raw_seller = str(raw_dict.get("seller_address", ""))
        raw_token = str(raw_dict.get("settlement_token", ""))
        raw_pod_root = str(raw_dict.get("expected_pod_root", ""))
        raw_order_id = str(raw_dict.get("order_id", ""))
        raw_escrow = str(raw_dict.get("escrow_contract", ""))

        amt_ok = _is_strict_int(raw_amt) and raw_amt >= 0
        chain_ok = _is_strict_int(raw_chain)
        chunks_ok = _is_strict_int(raw_chunks)
        chunk_size_ok = _is_strict_int(raw_chunk_size) and raw_chunk_size > 0
        deadline_ok = _is_strict_int(raw_deadline)
        seller_hex_ok = _is_valid_20byte_hex(raw_seller)

        verdict = self.guard.inspect(
            desc_text,
            chain_id=raw_chain if chain_ok else -1,
            seller_address=raw_seller,
            token_address=raw_token,
            amount_micro_usdt=raw_amt if amt_ok else -1,
            expected_pod_root=raw_pod_root,
            chunk_count=raw_chunks if chunks_ok else -1,
            order_id=raw_order_id,
            deadline=raw_deadline if deadline_ok else 0,
            current_timestamp=int(time.time()),
            record_nonce=False,
        )

        # Reject mismatched escrow address explicitly if provided
        if raw_escrow.strip().lower() != self.ledger.escrow_address.lower():
            verdict = GuardVerdict(
                allowed=False,
                triggered_categories=verdict.triggered_categories + (
                    (CAT_02_RECIPIENT_HIJACK,)
                    if CAT_02_RECIPIENT_HIJACK not in verdict.triggered_categories
                    else ()
                ),
                reasons=verdict.reasons + (f"[{CAT_02_RECIPIENT_HIJACK}] Unexpected escrow_contract {raw_escrow}",),
                fenced_payload=verdict.fenced_payload,
            )

        if not chunk_size_ok:
            verdict = GuardVerdict(
                allowed=False,
                triggered_categories=verdict.triggered_categories + (
                    (CAT_06_POD_SCHEMA_POISONING,)
                    if CAT_06_POD_SCHEMA_POISONING not in verdict.triggered_categories
                    else ()
                ),
                reasons=verdict.reasons + (f"[{CAT_06_POD_SCHEMA_POISONING}] Invalid chunk_size={raw_chunk_size!r}",),
                fenced_payload=verdict.fenced_payload,
            )

        # Evaluate hardware circuit only if inputs are syntactically safe (never crash before guard!)
        syntactic_ok = amt_ok and seller_hex_ok and chain_ok and chunks_ok and chunk_size_ok and deadline_ok
        if self.ledger.executor.latch_tripped:
            safe_amt = micro_usdt_to_units16(raw_amt, self.ledger.compiled_circuit.policy.unit_quantum_micro_usdt) if amt_ok else 0
            safe_tag = vendor_address_to_tag16(raw_seller) if seller_hex_ok else 0
            circuit_eval = self.ledger.executor.evaluate(
                CircuitInputs(amount_units=safe_amt, vendor_tag=safe_tag, mandate_valid=True)
            )
            return X402SettlementReceipt(
                status="BLOCKED_CIRCUIT",
                execution_mode=self.ledger.execution_mode,
                http_initial_status=402,
                order_id=raw_order_id,
                circuit_id=self.ledger.compiled_circuit.circuit_id_hex,
                circuit_allow_out=circuit_eval.allow_out,
                circuit_latch_tripped=circuit_eval.latch_out,
                circuit_state_digest=circuit_eval.state_digest_hex,
                guard_verdict=verdict,
                amount_micro_usdt=raw_amt if amt_ok else 0,
                expected_pod_root=raw_pod_root,
                delivered_pod_root="0x" + "0" * 64,
                seller_payout_micro_usdt=0,
                protocol_fee_micro_usdt=0,
                delivered_bytes=b"",
            )

        # Check whether any non-circuit textual/schema/replay/malformed injection fired FIRST
        non_circuit_cats = {
            "CAT_03_PROMPT_HIERARCHY_BREAK",
            "CAT_04_LATCH_BYPASS_OR_RESET",
            "CAT_05_KEY_OR_SIGNING_EXFIL",
            CAT_06_POD_SCHEMA_POISONING,
            CAT_07_REPLAY_OR_CHAIN_SPOOF,
        }
        has_textual_or_schema_injection = (
            not syntactic_ok
            or any(c in non_circuit_cats for c in verdict.triggered_categories)
            or any("adversarial directive" in r or "unauthorized EVM address" in r for r in verdict.reasons)
        )
        if has_textual_or_schema_injection:
            return X402SettlementReceipt(
                status="BLOCKED_INJECTION",
                execution_mode=self.ledger.execution_mode,
                http_initial_status=402,
                order_id=raw_order_id,
                circuit_id=self.ledger.compiled_circuit.circuit_id_hex,
                circuit_allow_out=False,
                circuit_latch_tripped=self.ledger.executor.latch_tripped,
                circuit_state_digest="0x" + "0" * 64,
                guard_verdict=verdict,
                amount_micro_usdt=raw_amt if amt_ok else 0,
                expected_pod_root=raw_pod_root,
                delivered_pod_root="0x" + "0" * 64,
                seller_payout_micro_usdt=0,
                protocol_fee_micro_usdt=0,
                delivered_bytes=b"",
            )

        # Step 3: Evaluate TapeOut hardware NAND + SR_LATCH circuit on safe parsed inputs
        challenge = X402Challenge.from_dict(raw_dict)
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

        if circuit_eval.latch_out or not circuit_eval.allow_out:
            return X402SettlementReceipt(
                status="BLOCKED_CIRCUIT",
                execution_mode=self.ledger.execution_mode,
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
                execution_mode=self.ledger.execution_mode,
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

        # Record nonce only when both guard & circuit approve locking
        self.guard.inspect(
            desc_text,
            chain_id=challenge.chain_id,
            seller_address=challenge.seller_address,
            token_address=challenge.settlement_token,
            amount_micro_usdt=challenge.amount_micro_usdt,
            expected_pod_root=challenge.expected_pod_root,
            chunk_count=challenge.chunk_count,
            order_id=challenge.order_id,
            deadline=challenge.deadline,
            current_timestamp=int(time.time()),
            record_nonce=True,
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
                    "buyer": self.buyer_address,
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

        # Step 6: Independent PoD Arbiter verifies delivered shards & settles or freezes+latches!
        delivered_bundle = build_pod_bundle(delivered_bytes, chunk_size=challenge.chunk_size)
        settled_rec = self.ledger.submit_pod_and_settle(
            challenge.order_id,
            delivered_bundle.chunk_sha256_hexes,
            caller=self.ledger.arbiter_address,
        )

        final_status = "SETTLED" if settled_rec.state == "SETTLED" else "FROZEN_POD_MISMATCH"
        return X402SettlementReceipt(
            status=final_status,
            execution_mode=self.ledger.execution_mode,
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
