"""Catalog Discrete(22) (docs/SPEC.md §6). Tên và trường khớp config/policy.yaml.
Chỉ mô tả action, không chứa luật shield."""
from dataclasses import dataclass

N_SLOTS = 4
N_ACTIONS = 22
SLOT_INDEX = {f"S{i}": i for i in range(N_SLOTS)}


@dataclass(frozen=True)
class ActionSpec:
    id: int
    name: str
    op: str                    # no_op | rate_limit | block | unblock | isolate
    target: str | None = None  # S0..S3 hoặc WEB
    prefix: int | None = None
    duration_s: int = 0


def _build() -> dict[int, ActionSpec]:
    acts = [ActionSpec(0, "no_op", "no_op")]
    for s in range(N_SLOTS):                                        # 1..12
        t, base = f"S{s}", 1 + 3 * s
        acts += [ActionSpec(base, f"rate_limit_{t}", "rate_limit", t, 32, 60),
                 ActionSpec(base + 1, f"block_{t}_60s", "block", t, 32, 60),
                 ActionSpec(base + 2, f"unblock_{t}", "unblock", t, 32)]
    acts += [ActionSpec(13 + s, f"block_subnet24_S{s}", "block", f"S{s}", 24, 60)
             for s in range(N_SLOTS)]
    acts += [ActionSpec(17 + s, f"block_long_S{s}", "block", f"S{s}", 32, 600)
             for s in range(N_SLOTS)]
    acts.append(ActionSpec(21, "isolate_web", "isolate", "WEB", None, 60))
    return {a.id: a for a in acts}


ACTIONS = _build()
