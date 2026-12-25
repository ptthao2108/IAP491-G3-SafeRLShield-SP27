# Mạnh handoff — Observation Contract & Gymnasium Simulator

## Delivered
- `contract/observation.py`: fixed 18-dimensional `float32` vector.
- `sim/env.py`: Gymnasium scaffold with `Discrete(22)` and `Box(18,)`.
- Unit tests for vector shape, dtype, bounds, validation, reset and step.

## Observation order
`[S0 x4, S1 x4, S2 x4, S3 x4, web x2]`

Each slot:
1. `pkt_rate`: `min(1, log1p(x) / log1p(PPS_MAX))`, default `PPS_MAX=10000`.
2. `new_conn_rate`: `min(1, log1p(x) / log1p(CONN_MAX))`, default `CONN_MAX=5000`.
3. `threshold_events`: `events / K`, default `K=6`.
4. `restrict_state`: `0`, `0.5`, or `1`.

Web:
- `http_success_rate` in `[0,1]`.
- `latency_p95`: `min(1, p95_ms / 2000)`.

The optional 19th `http_req_rate` dimension is deliberately not implemented.

## Important status
The simulator is an integration scaffold, not a calibrated simulation result:
- traffic starts from synthetic benign values;
- restriction effects are synthetic placeholders;
- default reward is `0.0` until the team freezes the exact reward calculation;
- `dt_seconds=5` and `max_steps=200` are configurable provisional defaults from SPEC v3.2.

Before PPO training, TV1's lab baseline measurements must be used to calibrate shared constants. Do not report scaffold outputs as experimental results.
