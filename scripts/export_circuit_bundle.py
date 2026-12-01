"""Compile canonical GuardedPay TapeOut Netlist & Bytecode Artifacts (TAPC v1 + TAP-02) for X Layer (196)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tapeout_circuit import (
    BudgetFusePolicy,
    CircuitInputs,
    TapeOutCircuitExecutor,
    default_circuit_salt,
    micro_usdt_to_units16,
    synthesize_budget_fuse_circuit,
    vendor_address_to_tag16,
)
from x402_gateway import derive_ephemeral_keypair


def export_canonical_circuit() -> dict:
    _, ref_owner = derive_ephemeral_keypair("evm_circuit_owner")
    _, vendor_alpha = derive_ephemeral_keypair("xlayer_alpha_data_provider_v1")
    _, vendor_beta = derive_ephemeral_keypair("xlayer_zkevm_audit_provider_v1")
    ref_salt = default_circuit_salt()

    policy = BudgetFusePolicy(
        policy_name="XLayer_x402_2USDT_DualVendor_Fuse_v1",
        max_budget_micro_usdt=2_000_000,  # 2.000000 USDT hard silicon ceiling
        authorized_vendors=(vendor_alpha, vendor_beta),
        unit_quantum_micro_usdt=10_000,  # 0.010000 USDT per quantum unit
        chain_id=196,
        circuit_owner=ref_owner,
        circuit_salt=ref_salt,
    )
    compiled = synthesize_budget_fuse_circuit(policy)
    executor = TapeOutCircuitExecutor(
        compiled.bytecode,
        circuit_id=compiled.circuit_id_bytes,
    )

    # Sample golden vectors for cross-verification in Solidity EVM & Browser DeWEB
    tag_alpha = vendor_address_to_tag16(vendor_alpha)
    tag_rogue = tag_alpha ^ 0x00FF

    vec_pass = executor.evaluate(
        CircuitInputs(
            amount_units=micro_usdt_to_units16(500_000),  # 0.50 USDT -> 50 units
            vendor_tag=tag_alpha,
            mandate_valid=True,
            persistent_latch_tripped=False,
        )
    )
    vec_over_budget = executor.evaluate(
        CircuitInputs(
            amount_units=micro_usdt_to_units16(500_000_000),  # 500 USDT -> 50000 units
            vendor_tag=tag_alpha,
            mandate_valid=True,
            persistent_latch_tripped=False,
        )
    )
    vec_rogue_vendor = executor.evaluate(
        CircuitInputs(
            amount_units=micro_usdt_to_units16(500_000),
            vendor_tag=tag_rogue,
            mandate_valid=True,
            persistent_latch_tripped=False,
        )
    )
    vec_latched = executor.evaluate(
        CircuitInputs(
            amount_units=micro_usdt_to_units16(100_000),  # Even 0.10 USDT blocked!
            vendor_tag=tag_alpha,
            mandate_valid=True,
            persistent_latch_tripped=True,
        )
    )

    out_dir = ROOT / "tapeout_circuit" / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)

    netlist_dict = compiled.to_netlist_dict()
    netlist_dict["golden_vectors"] = {
        "valid_0_50_usdt": {
            "amount_units": 50,
            "vendor_tag": tag_alpha,
            "mandate_valid": True,
            "latch_in": False,
            "allow_out": vec_pass.allow_out,
            "latch_out": vec_pass.latch_out,
            "state_digest": vec_pass.state_digest_hex,
            "probes": vec_pass.inspect_probes(compiled.stage_probes),
        },
        "over_budget_500_usdt": {
            "amount_units": 50000,
            "vendor_tag": tag_alpha,
            "mandate_valid": True,
            "latch_in": False,
            "allow_out": vec_over_budget.allow_out,
            "latch_out": vec_over_budget.latch_out,
            "state_digest": vec_over_budget.state_digest_hex,
            "probes": vec_over_budget.inspect_probes(compiled.stage_probes),
        },
        "unauthorized_vendor": {
            "amount_units": 50,
            "vendor_tag": tag_rogue,
            "mandate_valid": True,
            "latch_in": False,
            "allow_out": vec_rogue_vendor.allow_out,
            "latch_out": vec_rogue_vendor.latch_out,
            "state_digest": vec_rogue_vendor.state_digest_hex,
            "probes": vec_rogue_vendor.inspect_probes(compiled.stage_probes),
        },
        "latch_tripped_lockdown": {
            "amount_units": 10,
            "vendor_tag": tag_alpha,
            "mandate_valid": True,
            "latch_in": True,
            "allow_out": vec_latched.allow_out,
            "latch_out": vec_latched.latch_out,
            "state_digest": vec_latched.state_digest_hex,
            "probes": vec_latched.inspect_probes(compiled.stage_probes),
        },
    }

    netlist_path = out_dir / "guardedpay_fuse_v1.netlist.json"
    netlist_path.write_text(json.dumps(netlist_dict, indent=2), encoding="utf-8")

    bin_path = out_dir / "guardedpay_fuse_v1.tapc.bin"
    bin_path.write_bytes(compiled.bytecode)

    tap02_path = out_dir / "guardedpay_fuse_v1.tap02.bin"
    tap02_path.write_bytes(compiled.tap02_netlist)

    print(f"[TapeOut Compiler] Bytecode SHA-256 : {compiled.bytecode_sha256_hex}")
    print(f"[TapeOut Compiler] Bound Circuit ID : {compiled.circuit_id_hex}")
    print(f"[TapeOut Compiler] Gates            : {len(compiled.gates)} ({compiled.nand_count} NAND + {compiled.latch_count} SR_LATCH)")
    print(f"[TapeOut Compiler] Wires Allocated  : {compiled.total_wires_used} / 512")
    print(f"[TapeOut Compiler] TAPC Bytecode    : {len(compiled.bytecode)} B -> {bin_path.name}")
    print(f"[TapeOut Compiler] TAP-02 Netlist   : {len(compiled.tap02_netlist)} B (nIn={compiled.tap02_n_in}, nOut={compiled.tap02_n_out}) -> {tap02_path.name}")
    return netlist_dict


if __name__ == "__main__":
    export_canonical_circuit()
