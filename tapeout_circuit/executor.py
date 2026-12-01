"""Deterministic Gate-Level Bytecode Executor & State Proof Generator.

Executes `TAP-Circuit-v1` packed 32-bit gate bytecode with 100% bit-level parity
against `contracts/TapeOutCircuitProcessor.sol` on X Layer EVM.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from typing import Dict, Optional

from .netlist_compiler import (
    BYTECODE_VERSION,
    MAGIC_HEADER,
    MAX_WIRES,
    OP_NAND,
    OP_SR_LATCH,
    WIRE_AMOUNT_LSB,
    WIRE_GND,
    WIRE_LATCH_IN,
    WIRE_MANDATE_VALID,
    WIRE_VCC,
    WIRE_VENDOR_LSB,
)


@dataclass(frozen=True)
class CircuitInputs:
    """Runtime input signals applied to the 40 input pins of a TapeOut circuit."""

    amount_units: int
    vendor_tag: int
    mandate_valid: bool
    persistent_latch_tripped: bool = False


@dataclass(frozen=True)
class CircuitEvaluationResult:
    """Bit-exact output & SHA-256 wire-plane commitment after executing all gates."""

    circuit_id_hex: str
    allow_out: bool
    latch_out: bool
    wires0: int
    wires1: int
    state_digest_bytes: bytes
    gate_steps_executed: int

    @property
    def state_digest_hex(self) -> str:
        return "0x" + self.state_digest_bytes.hex()

    def get_wire(self, wire_index: int) -> int:
        if not (0 <= wire_index < MAX_WIRES):
            raise IndexError(f"Wire index {wire_index} out of range [0, {MAX_WIRES})")
        if wire_index < 256:
            return (self.wires0 >> wire_index) & 1
        return (self.wires1 >> (wire_index - 256)) & 1

    def inspect_probes(self, probes: Dict[str, int]) -> Dict[str, int]:
        return {name: self.get_wire(w_idx) for name, w_idx in probes.items()}


class TapeOutCircuitExecutor:
    """Stateful/stateless deterministic VM for `TAP-Circuit-v1` silicon netlists."""

    def __init__(
        self,
        bytecode: bytes,
        initial_latch_tripped: bool = False,
        circuit_id: Optional[bytes | str] = None,
    ) -> None:
        if len(bytecode) < 12:
            raise ValueError("Bytecode shorter than 12-byte TAPC header")
        magic, version, gate_count, allow_wire, latch_wire = struct.unpack(">4sHHHH", bytecode[:12])
        if magic != MAGIC_HEADER:
            raise ValueError(f"Invalid magic header {magic!r}, expected {MAGIC_HEADER!r}")
        if version != BYTECODE_VERSION:
            raise ValueError(f"Unsupported bytecode version {version}")
        expected_len = 12 + 4 * gate_count
        if len(bytecode) != expected_len:
            raise ValueError(f"Bytecode length mismatch: got {len(bytecode)}, expected {expected_len}")
        if allow_wire >= MAX_WIRES or latch_wire >= MAX_WIRES:
            raise ValueError("Output wire index exceeds 512-wire bitplane")

        self._bytecode = bytecode
        if circuit_id is None:
            self._circuit_id = hashlib.sha256(bytecode).digest()
        elif isinstance(circuit_id, bytes):
            if len(circuit_id) != 32:
                raise ValueError(f"circuit_id must be 32 bytes, got {len(circuit_id)}")
            self._circuit_id = circuit_id
        else:
            cleaned = circuit_id[2:] if circuit_id.startswith("0x") else circuit_id
            raw_cid = bytes.fromhex(cleaned)
            if len(raw_cid) != 32:
                raise ValueError(f"circuit_id must be 32 bytes, got {len(raw_cid)}")
            self._circuit_id = raw_cid
        self._gate_count = gate_count
        self._allow_wire = allow_wire
        self._latch_wire = latch_wire
        self._packed_gates = [
            struct.unpack(">I", bytecode[12 + 4 * i : 16 + 4 * i])[0]
            for i in range(gate_count)
        ]
        self._latch_tripped = bool(initial_latch_tripped)

    @property
    def circuit_id_bytes(self) -> bytes:
        return self._circuit_id

    @property
    def circuit_id_hex(self) -> str:
        return "0x" + self._circuit_id.hex()

    @property
    def latch_tripped(self) -> bool:
        return self._latch_tripped

    def trip_latch(self) -> None:
        """Hardware trip: locks SR_LATCH into tripped=True state (e.g. on PoD mismatch)."""
        self._latch_tripped = True

    def reset_latch(self) -> None:
        """Authorized owner pulse: clears SR_LATCH back to intact state."""
        self._latch_tripped = False

    def evaluate(self, inputs: CircuitInputs) -> CircuitEvaluationResult:
        """Execute every packed 32-bit gate instruction across the 512-wire bitplane."""
        if not (0 <= inputs.amount_units <= 0xFFFF):
            raise ValueError(f"amount_units out of uint16 range: {inputs.amount_units}")
        if not (0 <= inputs.vendor_tag <= 0xFFFF):
            raise ValueError(f"vendor_tag out of uint16 range: {inputs.vendor_tag}")

        wires0 = 0
        wires1 = 0

        def set_wire(idx: int, val: int) -> None:
            nonlocal wires0, wires1
            mask_bit = val & 1
            if idx < 256:
                if mask_bit:
                    wires0 |= 1 << idx
                else:
                    wires0 &= ~(1 << idx)
            else:
                shift = idx - 256
                if mask_bit:
                    wires1 |= 1 << shift
                else:
                    wires1 &= ~(1 << shift)

        def get_wire(idx: int) -> int:
            if idx < 256:
                return (wires0 >> idx) & 1
            return (wires1 >> (idx - 256)) & 1

        # Initialize constant & primary input pins
        set_wire(WIRE_GND, 0)
        set_wire(WIRE_VCC, 1)
        for bit in range(16):
            set_wire(WIRE_AMOUNT_LSB + bit, (inputs.amount_units >> bit) & 1)
            set_wire(WIRE_VENDOR_LSB + bit, (inputs.vendor_tag >> bit) & 1)
        set_wire(WIRE_MANDATE_VALID, 1 if inputs.mandate_valid else 0)

        effective_latch = self._latch_tripped or bool(inputs.persistent_latch_tripped)
        set_wire(WIRE_LATCH_IN, 1 if effective_latch else 0)

        # Topological gate execution
        for inst in self._packed_gates:
            op = (inst >> 30) & 0x3
            out_w = (inst >> 20) & 0x3FF
            in_a = (inst >> 10) & 0x3FF
            in_b = inst & 0x3FF

            va = get_wire(in_a)
            vb = get_wire(in_b)
            if op == OP_NAND:
                v_out = (~(va & vb)) & 1
            elif op == OP_SR_LATCH:
                latch_bit = 1 if effective_latch else 0
                v_out = ((va | latch_bit) & vb) & 1
            else:
                raise ValueError(f"Unsupported gate opcode: {op}")
            set_wire(out_w, v_out)

        allow_out = bool(get_wire(self._allow_wire))
        latch_out = bool(get_wire(self._latch_wire))

        # Exact 98-byte preimage matching Solidity sha256(abi.encodePacked(...))
        preimage = (
            self._circuit_id
            + wires0.to_bytes(32, "big")
            + wires1.to_bytes(32, "big")
            + bytes([1 if allow_out else 0, 1 if latch_out else 0])
        )
        state_digest = hashlib.sha256(preimage).digest()

        return CircuitEvaluationResult(
            circuit_id_hex=self.circuit_id_hex,
            allow_out=allow_out,
            latch_out=latch_out,
            wires0=wires0,
            wires1=wires1,
            state_digest_bytes=state_digest,
            gate_steps_executed=self._gate_count,
        )
