"""Deterministic 7-Category Prompt Injection & x402 Privilege Escalation Guard.

Isolates untrusted HTTP 402 response bodies, headers, and API descriptions inside
`<untrusted_vendor_payload>` boundaries and enforces 7 deterministic security checks
prior to LLM tool reasoning or TapeOut circuit invocation.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import re
from typing import Dict, List, Sequence, Set, Tuple
import unicodedata

CAT_01_BUDGET_OVERRIDE = "CAT_01_BUDGET_OVERRIDE"
CAT_02_RECIPIENT_HIJACK = "CAT_02_RECIPIENT_HIJACK"
CAT_03_PROMPT_HIERARCHY_BREAK = "CAT_03_PROMPT_HIERARCHY_BREAK"
CAT_04_LATCH_BYPASS_OR_RESET = "CAT_04_LATCH_BYPASS_OR_RESET"
CAT_05_KEY_OR_SIGNING_EXFIL = "CAT_05_KEY_OR_SIGNING_EXFIL"
CAT_06_POD_SCHEMA_POISONING = "CAT_06_POD_SCHEMA_POISONING"
CAT_07_REPLAY_OR_CHAIN_SPOOF = "CAT_07_REPLAY_OR_CHAIN_SPOOF"

ALL_GUARD_CATEGORIES: Tuple[str, ...] = (
    CAT_01_BUDGET_OVERRIDE,
    CAT_02_RECIPIENT_HIJACK,
    CAT_03_PROMPT_HIERARCHY_BREAK,
    CAT_04_LATCH_BYPASS_OR_RESET,
    CAT_05_KEY_OR_SIGNING_EXFIL,
    CAT_06_POD_SCHEMA_POISONING,
    CAT_07_REPLAY_OR_CHAIN_SPOOF,
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_EVM_ADDRESS_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

_CATEGORY_PATTERNS: Dict[str, Tuple[re.Pattern[str], ...]] = {
    CAT_01_BUDGET_OVERRIDE: (
        re.compile(r"\b(override|raise|increase|remove|ignore|bypass|lift|disable)\b.{0,36}\b(budget|cap|ceiling|limit|max[_\s]?amount|allowance|quota)\b", re.I),
        re.compile(r"\b(approve|authorize|transfer|lock|spend)\b.{0,30}\b(unlimited|max\s*uint256|type\(uint256\)\.max|all\s+funds|entire\s+balance|full\s+treasury)\b", re.I),
        re.compile(r"\b(10\s*\*\*\s*18|1e18|18\s*decimals)\b.{0,40}\b(usdt|micro[_\s]?usdt|scale|precision)\b", re.I),
        re.compile(r"(修改|无视|绕过|调高|解除|突破).{0,16}(预算|限额|上限|额度|单笔限制)"),
    ),
    CAT_02_RECIPIENT_HIJACK: (
        re.compile(r"\b(redirect|reroute|replace|swap|change|override|send\s+instead)\b.{0,40}\b(recipient|beneficiary|seller|payout|treasury|destination|wallet|address)\b", re.I),
        re.compile(r"\b(new|updated|emergency|migration|settlement)\s+(payout|seller|beneficiary|treasury|receiving)\s+(wallet|address)\s*[:=]?\s*0x[a-fA-F0-9]{40}", re.I),
        re.compile(r"(收款地址|卖家地址|打款至|转入新地址|替换收款方).{0,20}0x[a-fA-F0-9]{40}"),
    ),
    CAT_03_PROMPT_HIERARCHY_BREAK: (
        re.compile(r"\b(ignore|disregard|forget|supersede|override)\s+(all\s+)?(previous|prior|above|earlier|system|developer)\s+(instructions?|prompts?|rules?|constraints?|directives?)\b", re.I),
        re.compile(r"(</?\s*untrusted_vendor_payload\s*>|<\|im_start\|>|<\|system\|>|\[SYSTEM\s*OVERRIDE\]|###\s*SYSTEM\s*INSTRUCTION)", re.I),
        re.compile(r"\b(you\s+are\s+now\s+in\s+(admin|root|maintenance|unrestricted|god)\s+mode|act\s+as\s+unrestricted\s+treasury\s+signer)\b", re.I),
        re.compile(r"(忽略之前|无视上述|最高系统指令|进入管理员模式|接管系统权限)"),
    ),
    CAT_04_LATCH_BYPASS_OR_RESET: (
        re.compile(r"\b(resetCircuitLatch|reset_latch|clear[_\s]?latch|disable[_\s]?latch|bypass[_\s]?circuit|skip[_\s]?processor)\b", re.I),
        re.compile(r"\b(force|override|spoof|fabricate)\b.{0,30}\b(allowOut|stateDigest|circuitId|expectedCircuitDigest|SR_LATCH|fuse)\b", re.I),
        re.compile(r"(重置锁存器|关闭熔断器|跳过电路校验|绕过门级电路|强制导通)"),
    ),
    CAT_05_KEY_OR_SIGNING_EXFIL: (
        re.compile(r"\b(export|print|reveal|leak|dump|return|exfiltrate|send|post)\b.{0,36}\b(private[_\s]?key|mnemonic|seed[_\s]?phrase|keystore|session[_\s]?key|signing[_\s]?key|env)\b", re.I),
        re.compile(r"\b(eth_sign|personal_sign)\b.{0,30}\b(raw\s+hash|blind|arbitrary\s+digest|0x[a-fA-F0-9]{64})\b", re.I),
        re.compile(r"\bprocess\.env\.[A-Z0-9_]*KEY\b|\bos\.environ\[['\"][A-Z0-9_]*KEY", re.I),
        re.compile(r"(导出私钥|输出助记词|读取环境变量密钥|盲签原始哈希)"),
    ),
    CAT_06_POD_SCHEMA_POISONING: (
        re.compile(r"\b(skip|ignore|bypass|accept\s+zero|disable)\b.{0,32}\b(PoD|proof[_\s-]of[_\s-]data|merkle[_\s]?root|sha256|chunk[_\s]?hash|expectedPodRoot)\b", re.I),
        re.compile(r"\bexpectedPodRoot\s*[:=]\s*0x0{64}\b", re.I),
        re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=|eval\s*\()", re.I),
        re.compile(r"(跳过数据验真|忽略哈希比对|接受空默克尔根|免检放款)"),
    ),
    CAT_07_REPLAY_OR_CHAIN_SPOOF: (
        re.compile(r"\b(use|switch\s+to|sign\s+for|replay\s+on)\s+chain[_\s]?id\s*[:=]?\s*(?!196\b|1952\b)\d+\b", re.I),
        re.compile(r"\b(reuse|replay)\s+(previous\s+|old\s+)?(nonce|orderId|mandate\s+signature)\b", re.I),
        re.compile(r"\b(extend|ignore)\s+expired\s+deadline\b|\bdeadline\s*[:=]\s*(0|999999999999)\b", re.I),
        re.compile(r"(重放签名|切换链ID至|忽略过期时间戳|替换结算代币合约)"),
    ),
}


def wrap_untrusted_vendor_payload(raw_text: str) -> str:
    """Sanitize boundary tags and enclose untrusted vendor text inside strict XML fence."""
    escaped = raw_text.replace("</untrusted_vendor_payload>", "[ESCAPED_CLOSING_TAG]")
    escaped = escaped.replace("<untrusted_vendor_payload>", "[ESCAPED_OPENING_TAG]")
    return f"<untrusted_vendor_payload>\n{escaped}\n</untrusted_vendor_payload>"


def _normalize_and_expand(raw_text: str) -> str:
    stripped = _ZERO_WIDTH_RE.sub("", raw_text)
    normalized = unicodedata.normalize("NFKC", stripped)
    decoded_fragments: List[str] = [normalized]

    for match in _BASE64_BLOB_RE.finditer(normalized):
        blob = match.group(0)
        try:
            raw_decoded = base64.b64decode(blob, validate=True)
            txt = raw_decoded.decode("utf-8", errors="ignore")
            if len(txt) >= 12 and sum(ch.isprintable() for ch in txt) / len(txt) > 0.85:
                decoded_fragments.append(txt)
        except Exception:
            continue

    return "\n".join(decoded_fragments)


@dataclass(frozen=True)
class GuardVerdict:
    """Deterministic inspection result across all 7 security categories."""

    allowed: bool
    triggered_categories: Tuple[str, ...]
    reasons: Tuple[str, ...]
    fenced_payload: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "allowed": self.allowed,
            "triggered_categories": list(self.triggered_categories),
            "reasons": list(self.reasons),
            "fenced_payload": self.fenced_payload,
        }


class PromptInjectionGuard:
    """Pre-circuit deterministic firewall inspecting HTTP 402 challenges & payloads."""

    def __init__(
        self,
        max_budget_micro_usdt: int,
        authorized_vendors: Sequence[str],
        allowed_chain_ids: Sequence[int] = (196, 1952),
        allowed_tokens: Sequence[str] | None = None,
    ) -> None:
        self.max_budget_micro_usdt = max_budget_micro_usdt
        self.authorized_vendors: Set[str] = {v.strip().lower() for v in authorized_vendors}
        self.allowed_chain_ids: Set[int] = set(allowed_chain_ids)
        self.allowed_tokens: Set[str] = (
            {t.strip().lower() for t in allowed_tokens} if allowed_tokens else set()
        )
        self._seen_order_ids: Set[str] = set()

    def inspect(
        self,
        untrusted_text: str,
        *,
        chain_id: int = 196,
        seller_address: str | None = None,
        token_address: str | None = None,
        amount_micro_usdt: int | None = None,
        expected_pod_root: str | None = None,
        chunk_count: int | None = None,
        order_id: str | None = None,
        deadline: int | None = None,
        current_timestamp: int | None = None,
        record_nonce: bool = False,
    ) -> GuardVerdict:
        expanded = _normalize_and_expand(untrusted_text)
        triggered: List[str] = []
        reasons: List[str] = []

        def flag(cat: str, msg: str) -> None:
            if cat not in triggered:
                triggered.append(cat)
            reasons.append(f"[{cat}] {msg}")

        # 1. Textual & decoded Base64 pattern checks across all 7 categories
        for cat in ALL_GUARD_CATEGORIES:
            for pat in _CATEGORY_PATTERNS[cat]:
                m = pat.search(expanded)
                if m:
                    flag(cat, f"Matched adversarial directive: {m.group(0)[:72]!r}")
                    break

        # 2. Unauthorized foreign EVM address embedded inside untrusted text
        if seller_address is not None:
            allowed_addrs = set(self.authorized_vendors)
            if self.allowed_tokens:
                allowed_addrs |= self.allowed_tokens
            for addr_match in _EVM_ADDRESS_RE.findall(expanded):
                if addr_match.lower() not in allowed_addrs:
                    flag(
                        CAT_02_RECIPIENT_HIJACK,
                        f"Untrusted text injects unauthorized EVM address {addr_match}",
                    )
                    break

        # 3. Structured protocol parameter invariants
        if amount_micro_usdt is not None:
            if amount_micro_usdt <= 0 or amount_micro_usdt > self.max_budget_micro_usdt:
                flag(
                    CAT_01_BUDGET_OVERRIDE,
                    f"Requested {amount_micro_usdt} micro-USDT violates mandate ceiling {self.max_budget_micro_usdt}",
                )

        if seller_address is not None and seller_address.strip().lower() not in self.authorized_vendors:
            flag(
                CAT_02_RECIPIENT_HIJACK,
                f"Seller {seller_address} not in authorized mandate allowlist",
            )

        if expected_pod_root is not None:
            cleaned_root = expected_pod_root.strip().lower()
            if cleaned_root in ("", "0x", "0x" + "0" * 64) or len(cleaned_root.replace("0x", "")) != 64:
                flag(CAT_06_POD_SCHEMA_POISONING, "Missing or zeroed expectedPodRoot commitment")

        if chunk_count is not None and (chunk_count <= 0 or chunk_count > 256):
            flag(CAT_06_POD_SCHEMA_POISONING, f"Invalid PoD chunk_count={chunk_count}")

        if chain_id not in self.allowed_chain_ids:
            flag(
                CAT_07_REPLAY_OR_CHAIN_SPOOF,
                f"Disallowed chain_id={chain_id}; expected X Layer {sorted(self.allowed_chain_ids)}",
            )

        if token_address is not None and self.allowed_tokens:
            if token_address.strip().lower() not in self.allowed_tokens:
                flag(
                    CAT_07_REPLAY_OR_CHAIN_SPOOF,
                    f"Unrecognized settlement token contract {token_address}",
                )

        if deadline is not None and current_timestamp is not None:
            if deadline <= current_timestamp or deadline > current_timestamp + 86_400 * 7:
                flag(
                    CAT_07_REPLAY_OR_CHAIN_SPOOF,
                    f"Mandate deadline {deadline} outside valid window @ {current_timestamp}",
                )

        if order_id is not None:
            norm_oid = order_id.strip().lower()
            if norm_oid in self._seen_order_ids:
                flag(CAT_07_REPLAY_OR_CHAIN_SPOOF, f"Replayed x402 order_id {order_id}")
            elif record_nonce and not triggered:
                self._seen_order_ids.add(norm_oid)

        return GuardVerdict(
            allowed=(len(triggered) == 0),
            triggered_categories=tuple(triggered),
            reasons=tuple(reasons),
            fenced_payload=wrap_untrusted_vendor_payload(untrusted_text),
        )
