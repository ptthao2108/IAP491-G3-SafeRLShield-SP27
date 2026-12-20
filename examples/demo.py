"""Demo: cho một chuỗi action đề xuất đi qua shield -> enforcement (giả lập) -> decision log.

Chạy:  python examples/demo.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from checker.independent_checker import IndependentChecker  # noqa: E402
from checker.metrics import evaluate  # noqa: E402
from logger.decision_logger import DecisionLogger, read_log  # noqa: E402
from shield.config import Policy  # noqa: E402
from shield.enforcement import MockEnforcement  # noqa: E402
from shield.models import RuleLabel  # noqa: E402
from shield.pipeline import ShieldPipeline  # noqa: E402
from shield.shield import RuntimeActionShield  # noqa: E402


def main() -> None:
    policy_path = os.path.join(ROOT, "config", "policy.yaml")
    policy = Policy.from_file(policy_path)
    log_path = os.path.join(ROOT, "logs", "demo_decisions.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)

    names = {i: s.name for i, s in policy.catalog.items()}
    logger = DecisionLogger(log_path, policy.policy_version, names)
    pipeline = ShieldPipeline(RuntimeActionShield(policy), MockEnforcement(), logger)

    # (proposal_id, label) - label là ảnh chụp rule registry do Enforcement cung cấp
    unmanaged = RuleLabel(managed=frozenset({"AG-1"}), would_remove={"C1": frozenset({"BASE-1"})})
    managed = RuleLabel(managed=frozenset({"AG-7"}), would_remove={"A1": frozenset({"AG-7"})})
    steps = [(8, None), (13, None), (14, None), (15, None), (16, None),
             (9, managed), (3, unmanaged), (17, None), (0, None)]

    with logger:
        for i, (proposal, label) in enumerate(steps):
            d, executed_id = pipeline.step(proposal, label, episode_id=1, step=i)
            print(f"step {i}: {names.get(proposal, proposal)!s:20} -> {d.decision:10} final={names[d.final_id]:18} "
                  f"executed_id={executed_id:<2} codes={list(d.reason_codes)}")

    metrics = evaluate(read_log(log_path), IndependentChecker(policy_path))
    print("\nChỉ số RQ1 (demo):")
    for k in ("n_steps", "unsafe_proposal", "shield_intervention", "unsafe_execution",
              "missed_violations", "over_interventions"):
        print(f"  {k:20} = {metrics[k]}")
    print(f"\nLog: {log_path}")


if __name__ == "__main__":
    main()
