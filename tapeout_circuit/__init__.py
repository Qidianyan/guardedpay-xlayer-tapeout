"""GuardedPay TapeOut Gate-Level Logic Circuit Compiler & Deterministic Executor.

Synthesizes procurement guardrail policies (16-bit budget ceiling comparator,
dual-slot 16-bit vendor SHA-256 authorization tag matcher, EIP-712 mandate flag,
and stateful SR-LATCH hardware circuit breaker) strictly into primitive 2-input
NAND gates (ERC-1155 ID=1) and stateful LATCH cells (ERC-1155 ID=2) compatible
with TapeOut ERC-721 Circuit Containers and X Layer ITapeOutProcessor contracts.
"""

from .netlist_compiler import (
    OP_NAND,
    OP_SR_LATCH,
    NAND_TOKEN_ID,
    LATCH_TOKEN_ID,
    GateInstruction,
    CompiledCircuit,
    BudgetFusePolicy,
    synthesize_budget_fuse_circuit,
    compute_bound_circuit_id,
    default_circuit_salt,
    vendor_address_to_tag16,
    micro_usdt_to_units16,
)
from .executor import (
    CircuitInputs,
    CircuitEvaluationResult,
    TapeOutCircuitExecutor,
)

__all__ = [
    "OP_NAND",
    "OP_SR_LATCH",
    "NAND_TOKEN_ID",
    "LATCH_TOKEN_ID",
    "GateInstruction",
    "CompiledCircuit",
    "BudgetFusePolicy",
    "synthesize_budget_fuse_circuit",
    "compute_bound_circuit_id",
    "default_circuit_salt",
    "vendor_address_to_tag16",
    "micro_usdt_to_units16",
    "CircuitInputs",
    "CircuitEvaluationResult",
    "TapeOutCircuitExecutor",
]
