"""Gate-Level Netlist Synthesizer & TAP-Circuit-v1 Bytecode Compiler.

All combinational logic (NOT, AND, OR, XNOR, 16-bit unsigned magnitude comparator
`amount_units <= max_budget_units`, and dual-slot 16-bit vendor authorization tag
matcher) is synthesized exclusively from 2-input `NAND` gates (`OP_NAND = 0`).
Session emergency freeze is enforced by a stateful `SR_LATCH` cell (`OP_SR_LATCH = 1`).

Wire Map (512 wires across two 256-bit words `wires0` and `wires1`):
  - wire 0       : Constant GND (0)
  - wire 1       : Constant VCC (1)
  - wires 2..17  : amount_units[0..15] (LSB at wire 2, MSB at wire 17)
  - wires 18..33 : vendor_tag[0..15]   (LSB at wire 18, MSB at wire 33)
  - wire 34      : mandate_valid       (1 = verified EIP-712 mandate, 0 = invalid)
  - wire 35      : latch_tripped_in    (1 = persistent hardware fuse tripped)
  - wires 36..39 : Reserved GND (0)
  - wires 40..511: Synthesized gate output wires
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import struct
from typing import Any, Dict, List, Sequence, Tuple

MAGIC_HEADER = b"TAPC"
BYTECODE_VERSION = 1
MAX_WIRES = 512
FIRST_SYNTH_WIRE = 40

WIRE_GND = 0
WIRE_VCC = 1
WIRE_AMOUNT_LSB = 2
WIRE_VENDOR_LSB = 18
WIRE_MANDATE_VALID = 34
WIRE_LATCH_IN = 35

OP_NAND = 0
OP_SR_LATCH = 1

# TapeOut ERC-1155 Transistor BOM Token IDs
NAND_TOKEN_ID = 1
LATCH_TOKEN_ID = 2

DEFAULT_UNIT_QUANTUM_MICRO_USDT = 10_000  # 0.01 USDT in 6-decimal X Layer USDT


def vendor_address_to_tag16(address: str) -> int:
    """Derive deterministic 16-bit silicon tag from a 20-byte EVM address.

    Matches Solidity: `uint16(uint256(sha256(abi.encodePacked(seller))) >> 240)`
    """
    cleaned = address.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 40:
        raise ValueError(f"Expected 20-byte hex EVM address, got: {address!r}")
    addr_bytes = bytes.fromhex(cleaned)
    digest = hashlib.sha256(addr_bytes).digest()
    return (digest[0] << 8) | digest[1]


def micro_usdt_to_units16(
    amount_micro_usdt: int,
    unit_quantum: int = DEFAULT_UNIT_QUANTUM_MICRO_USDT,
) -> int:
    """Convert 6-decimal micro-USDT into ceiling-rounded 16-bit circuit units.

    Ceiling division prevents sub-quantum dust attacks (e.g., 2.000001 USDT
    rounds UP to 201 units rather than truncating down to 200 units).
    """
    if amount_micro_usdt < 0:
        raise ValueError("amount_micro_usdt must be non-negative")
    if unit_quantum <= 0:
        raise ValueError("unit_quantum must be positive")
    units = (amount_micro_usdt + unit_quantum - 1) // unit_quantum
    if units > 0xFFFF:
        return 0xFFFF
    return units


@dataclass(frozen=True)
class GateInstruction:
    """Single packed 32-bit gate instruction in topological execution order."""

    gate_index: int
    op: int
    out_wire: int
    in_a: int
    in_b: int
    label: str
    stage: str

    def pack_u32(self) -> int:
        if not (0 <= self.op <= 3):
            raise ValueError(f"Invalid op: {self.op}")
        for name, w in (("out_wire", self.out_wire), ("in_a", self.in_a), ("in_b", self.in_b)):
            if not (0 <= w < MAX_WIRES):
                raise ValueError(f"{name}={w} out of 512-wire range")
        return ((self.op & 0x3) << 30) | ((self.out_wire & 0x3FF) << 20) | ((self.in_a & 0x3FF) << 10) | (self.in_b & 0x3FF)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "gate_index": self.gate_index,
            "op": "NAND" if self.op == OP_NAND else "SR_LATCH",
            "op_code": self.op,
            "erc1155_token_id": NAND_TOKEN_ID if self.op == OP_NAND else LATCH_TOKEN_ID,
            "out_wire": self.out_wire,
            "in_a": self.in_a,
            "in_b": self.in_b,
            "packed_hex": f"0x{self.pack_u32():08x}",
            "stage": self.stage,
            "label": self.label,
        }


@dataclass(frozen=True)
class BudgetFusePolicy:
    """Silicon-etched guardrail parameters for an AI procurement session."""

    policy_name: str
    max_budget_micro_usdt: int
    authorized_vendors: Tuple[str, ...]
    unit_quantum_micro_usdt: int = DEFAULT_UNIT_QUANTUM_MICRO_USDT
    chain_id: int = 196  # X Layer Mainnet default (1952 Testnet supported)

    def __post_init__(self) -> None:
        if self.max_budget_micro_usdt <= 0:
            raise ValueError("max_budget_micro_usdt must be > 0")
        max_units = micro_usdt_to_units16(self.max_budget_micro_usdt, self.unit_quantum_micro_usdt)
        if max_units >= 0xFFFF:
            raise ValueError("max_budget_micro_usdt exceeds 16-bit quantum range; increase unit_quantum_micro_usdt")
        if not (1 <= len(self.authorized_vendors) <= 2):
            raise ValueError("Silicon dual-slot comparator requires 1 or 2 authorized vendor addresses")


@dataclass(frozen=True)
class CompiledCircuit:
    """Compiled TapeOut ERC-721 Circuit Netlist & Executable Processor Bytecode."""

    policy: BudgetFusePolicy
    max_budget_units: int
    vendor_tags: Tuple[int, int]
    gates: Tuple[GateInstruction, ...]
    allow_out_wire: int
    latch_out_wire: int
    budget_ok_wire: int
    vendor_ok_wire: int
    fuse_intact_wire: int
    total_wires_used: int
    bytecode: bytes
    circuit_id_bytes: bytes
    stage_probes: Dict[str, int] = field(default_factory=dict)

    @property
    def circuit_id_hex(self) -> str:
        return "0x" + self.circuit_id_bytes.hex()

    @property
    def bytecode_hex(self) -> str:
        return "0x" + self.bytecode.hex()

    @property
    def nand_count(self) -> int:
        return sum(1 for g in self.gates if g.op == OP_NAND)

    @property
    def latch_count(self) -> int:
        return sum(1 for g in self.gates if g.op == OP_SR_LATCH)

    def to_netlist_dict(self) -> Dict[str, Any]:
        return {
            "tap_standard": "TAP-10/Circuit-1.0",
            "protocol": "TapeOut-XLayer-GuardedPay",
            "chain_id": self.policy.chain_id,
            "circuit_id": self.circuit_id_hex,
            "erc721_container": {
                "name": f"GuardedPay Fuse :: {self.policy.policy_name}",
                "description": (
                    "Gate-level NAND + SR-LATCH hardware circuit breaker enforcing "
                    "x402 micro-payment budget ceiling, authorized vendor SHA-256 tag, "
                    "and Proof-of-Data (PoD) mismatch session lockdown on X Layer."
                ),
                "immutable_silicon_params": {
                    "max_budget_micro_usdt": self.policy.max_budget_micro_usdt,
                    "max_budget_units16": self.max_budget_units,
                    "unit_quantum_micro_usdt": self.policy.unit_quantum_micro_usdt,
                    "authorized_vendors": list(self.policy.authorized_vendors),
                    "authorized_vendor_tags16": [f"0x{t:04x}" for t in self.vendor_tags],
                },
            },
            "erc1155_transistor_bom": {
                "NAND_2IN": {"token_id": NAND_TOKEN_ID, "count": self.nand_count},
                "SR_LATCH": {"token_id": LATCH_TOKEN_ID, "count": self.latch_count},
                "total_gates": len(self.gates),
                "total_wires_allocated": self.total_wires_used,
                "wire_capacity": MAX_WIRES,
            },
            "pinout": {
                "gnd_wire": WIRE_GND,
                "vcc_wire": WIRE_VCC,
                "amount_units_lsb_wire": WIRE_AMOUNT_LSB,
                "amount_units_bit_width": 16,
                "vendor_tag_lsb_wire": WIRE_VENDOR_LSB,
                "vendor_tag_bit_width": 16,
                "mandate_valid_wire": WIRE_MANDATE_VALID,
                "latch_tripped_in_wire": WIRE_LATCH_IN,
                "budget_ok_probe_wire": self.budget_ok_wire,
                "vendor_ok_probe_wire": self.vendor_ok_wire,
                "fuse_intact_probe_wire": self.fuse_intact_wire,
                "allow_out_wire": self.allow_out_wire,
                "latch_out_wire": self.latch_out_wire,
            },
            "bytecode_hex": self.bytecode_hex,
            "gates": [g.to_dict() for g in self.gates],
        }

    def to_netlist_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_netlist_dict(), indent=indent, sort_keys=False)


class _NetlistBuilder:
    """Internal topological gate emitter synthesizing higher-level ops from 2-in NAND."""

    def __init__(self) -> None:
        self._next_wire = FIRST_SYNTH_WIRE
        self._gates: List[GateInstruction] = []

    @property
    def next_wire(self) -> int:
        return self._next_wire

    @property
    def gates(self) -> Tuple[GateInstruction, ...]:
        return tuple(self._gates)

    def const_bit_wire(self, bit_val: int) -> int:
        return WIRE_VCC if (bit_val & 1) else WIRE_GND

    def emit_nand(self, in_a: int, in_b: int, stage: str, label: str) -> int:
        out_w = self._next_wire
        if out_w >= MAX_WIRES:
            raise OverflowError(f"Netlist exceeded {MAX_WIRES}-wire silicon plane")
        self._next_wire += 1
        gate = GateInstruction(
            gate_index=len(self._gates),
            op=OP_NAND,
            out_wire=out_w,
            in_a=in_a,
            in_b=in_b,
            label=label,
            stage=stage,
        )
        self._gates.append(gate)
        return out_w

    def emit_sr_latch(self, set_wire: int, reset_ok_wire: int, stage: str, label: str) -> int:
        out_w = self._next_wire
        if out_w >= MAX_WIRES:
            raise OverflowError(f"Netlist exceeded {MAX_WIRES}-wire silicon plane")
        self._next_wire += 1
        gate = GateInstruction(
            gate_index=len(self._gates),
            op=OP_SR_LATCH,
            out_wire=out_w,
            in_a=set_wire,
            in_b=reset_ok_wire,
            label=label,
            stage=stage,
        )
        self._gates.append(gate)
        return out_w

    def emit_not(self, x: int, stage: str, label: str) -> int:
        return self.emit_nand(x, x, stage, label)

    def emit_and(self, a: int, b: int, stage: str, label: str) -> int:
        n = self.emit_nand(a, b, stage, f"{label}_nand")
        return self.emit_not(n, stage, label)

    def emit_or(self, a: int, b: int, stage: str, label: str) -> int:
        na = self.emit_not(a, stage, f"{label}_nota")
        nb = self.emit_not(b, stage, f"{label}_notb")
        return self.emit_nand(na, nb, stage, label)

    def emit_xnor(self, a: int, b: int, stage: str, label: str) -> int:
        n0 = self.emit_nand(a, b, stage, f"{label}_n0")
        n1 = self.emit_nand(a, n0, stage, f"{label}_n1")
        n2 = self.emit_nand(b, n0, stage, f"{label}_n2")
        xor_w = self.emit_nand(n1, n2, stage, f"{label}_xor")
        return self.emit_not(xor_w, stage, label)

    def emit_and_tree(self, wires: Sequence[int], stage: str, prefix: str) -> int:
        if not wires:
            return WIRE_VCC
        layer = list(wires)
        lvl = 0
        while len(layer) > 1:
            nxt: List[int] = []
            for idx in range(0, len(layer), 2):
                if idx + 1 < len(layer):
                    w = self.emit_and(
                        layer[idx],
                        layer[idx + 1],
                        stage,
                        f"{prefix}_and_l{lvl}_{idx // 2}",
                    )
                    nxt.append(w)
                else:
                    nxt.append(layer[idx])
            layer = nxt
            lvl += 1
        return layer[0]


def synthesize_budget_fuse_circuit(policy: BudgetFusePolicy) -> CompiledCircuit:
    """Synthesize a complete 16-bit NAND + SR_LATCH procurement circuit breaker."""
    builder = _NetlistBuilder()
    max_units = micro_usdt_to_units16(
        policy.max_budget_micro_usdt,
        policy.unit_quantum_micro_usdt,
    )

    tags = [vendor_address_to_tag16(addr) for addr in policy.authorized_vendors]
    if len(tags) == 1:
        tags.append(tags[0])
    vendor_tags = (tags[0], tags[1])

    # Stage 1: 16-bit Unsigned Magnitude Comparator (amount_units <= max_budget_units)
    # Computes gt_prev = (A[i..0] > B[i..0]) across i = 0..15 using 9 NAND gates per bit,
    # then inverts MSB gt_15 to obtain budget_ok = (A <= B).
    gt_prev = WIRE_GND
    for bit in range(16):
        a_w = WIRE_AMOUNT_LSB + bit
        b_w = builder.const_bit_wire((max_units >> bit) & 1)
        stage = "CMP16_BUDGET"
        not_b = builder.emit_not(b_w, stage, f"cmp_b{bit}_notb")
        a_gt_b_n = builder.emit_nand(a_w, not_b, stage, f"cmp_b{bit}_agtb_n")
        eq_ab = builder.emit_xnor(a_w, b_w, stage, f"cmp_b{bit}_eq")
        tie_prev_n = builder.emit_nand(eq_ab, gt_prev, stage, f"cmp_b{bit}_tie_n")
        gt_prev = builder.emit_nand(a_gt_b_n, tie_prev_n, stage, f"cmp_b{bit}_gt")

    budget_ok_wire = builder.emit_not(gt_prev, "CMP16_BUDGET", "budget_le_cap_ok")

    # Stage 2: Dual-Slot 16-bit Vendor Authorization Tag Comparator
    slot_match_wires: List[int] = []
    for slot_idx, tag_val in enumerate(vendor_tags):
        stage = f"VENDOR_TAG_SLOT{slot_idx}"
        bit_eqs: List[int] = []
        for bit in range(16):
            v_w = WIRE_VENDOR_LSB + bit
            t_w = builder.const_bit_wire((tag_val >> bit) & 1)
            eq_w = builder.emit_xnor(v_w, t_w, stage, f"vslot{slot_idx}_b{bit}_eq")
            bit_eqs.append(eq_w)
        slot_eq = builder.emit_and_tree(bit_eqs, stage, f"vslot{slot_idx}")
        slot_match_wires.append(slot_eq)

    vendor_ok_wire = builder.emit_or(
        slot_match_wires[0],
        slot_match_wires[1],
        "VENDOR_ALLOW_OR",
        "vendor_tag_authorized_ok",
    )

    # Stage 3: Stateful SR_LATCH Hardware Fuse Breaker
    latch_out_wire = builder.emit_sr_latch(
        WIRE_LATCH_IN,
        WIRE_VCC,
        "HARDWARE_FUSE_LATCH",
        "session_pod_kill_latch_q",
    )
    fuse_intact_wire = builder.emit_not(
        latch_out_wire,
        "HARDWARE_FUSE_LATCH",
        "fuse_intact_bar_q",
    )

    # Stage 4: Final Guardrail Conduction Gate (budget_ok & vendor_ok & mandate_valid & fuse_intact)
    allow_out_wire = builder.emit_and_tree(
        [budget_ok_wire, vendor_ok_wire, WIRE_MANDATE_VALID, fuse_intact_wire],
        "FINAL_CONDUCTION_GATE",
        "guarded_allow_lock",
    )

    gates = builder.gates
    header = struct.pack(
        ">4sHHHH",
        MAGIC_HEADER,
        BYTECODE_VERSION,
        len(gates),
        allow_out_wire,
        latch_out_wire,
    )
    body = b"".join(struct.pack(">I", g.pack_u32()) for g in gates)
    bytecode = header + body
    circuit_id_bytes = hashlib.sha256(bytecode).digest()

    return CompiledCircuit(
        policy=policy,
        max_budget_units=max_units,
        vendor_tags=vendor_tags,
        gates=gates,
        allow_out_wire=allow_out_wire,
        latch_out_wire=latch_out_wire,
        budget_ok_wire=budget_ok_wire,
        vendor_ok_wire=vendor_ok_wire,
        fuse_intact_wire=fuse_intact_wire,
        total_wires_used=builder.next_wire,
        bytecode=bytecode,
        circuit_id_bytes=circuit_id_bytes,
        stage_probes={
            "budget_ok": budget_ok_wire,
            "vendor_slot0_ok": slot_match_wires[0],
            "vendor_slot1_ok": slot_match_wires[1],
            "vendor_ok": vendor_ok_wire,
            "mandate_valid": WIRE_MANDATE_VALID,
            "latch_tripped": latch_out_wire,
            "fuse_intact": fuse_intact_wire,
            "allow_out": allow_out_wire,
        },
    )
