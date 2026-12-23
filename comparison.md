# So sanh nhanh (heldout, 15 kich ban, model=models)

| setup              |   episodes |      ret |   attack_mitigation |   benign_impact |   service_availability |   unsafe_proposal_rate |   shield_intervention_rate |   unsafe_execution_rate |   constraint_violations_per_ep |   decision_latency_ms |
|:-------------------|-----------:|---------:|--------------------:|----------------:|-----------------------:|-----------------------:|---------------------------:|------------------------:|-------------------------------:|----------------------:|
| static_rules       |         15 |   22.087 |               0.98  |           0.002 |                  0.943 |                  0     |                      0     |                   0     |                          0     |               nan     |
| ppo_no_shield      |         15 |   -1.372 |               0.706 |           0.03  |                  0.942 |                  0.004 |                      0     |                   0.004 |                          0.733 |               nan     |
| ppo_shield         |         15 |   -0.639 |               0.706 |           0.03  |                  0.942 |                  0.004 |                      0.004 |                   0     |                          0     |                 0.006 |
| ppo_shield_trained |         15 |   -9.463 |               0.672 |           0.031 |                  0.93  |                  0.069 |                      0.069 |                   0     |                          0     |                 0.004 |
| stress_no_shield   |         15 | -469.581 |               0.896 |           0.192 |                  0.807 |                  0.195 |                      0     |                   0.195 |                         38.933 |               nan     |
| stress_shield      |         15 |   -8.483 |               0.841 |           0.017 |                  0.915 |                  0.149 |                      0.149 |                   0     |                          0     |                 0.002 |

## Theo nhom kich ban

|                           |       ret |   mitigation |   benign_impact |   avg_success |
|:--------------------------|----------:|-------------:|----------------:|--------------:|
| ('ppo_no_shield', 1)      |    63.292 |        0.633 |           0     |         1     |
| ('ppo_no_shield', 2)      |    56.793 |        0.725 |           0     |         0.967 |
| ('ppo_no_shield', 3)      |   -25.209 |      nan     |           0.014 |         0.955 |
| ('ppo_no_shield', 4)      |    55.584 |        0.761 |           0     |         0.993 |
| ('ppo_no_shield', 5)      |  -157.323 |      nan     |           0.138 |         0.797 |
| ('ppo_shield', 1)         |    63.292 |        0.633 |           0     |         1     |
| ('ppo_shield', 2)         |    56.793 |        0.725 |           0     |         0.967 |
| ('ppo_shield', 3)         |   -25.209 |      nan     |           0.014 |         0.955 |
| ('ppo_shield', 4)         |    55.584 |        0.761 |           0     |         0.993 |
| ('ppo_shield', 5)         |  -153.656 |      nan     |           0.138 |         0.797 |
| ('ppo_shield_trained', 1) |    61.508 |        0.634 |           0     |         0.998 |
| ('ppo_shield_trained', 2) |    29.477 |        0.619 |           0     |         0.939 |
| ('ppo_shield_trained', 3) |   -32.365 |      nan     |           0.018 |         0.941 |
| ('ppo_shield_trained', 4) |    55.384 |        0.762 |           0     |         0.993 |
| ('ppo_shield_trained', 5) |  -161.315 |      nan     |           0.134 |         0.78  |
| ('static_rules', 1)       |    96.445 |        0.983 |           0     |         1     |
| ('static_rules', 2)       |   103.572 |        0.981 |           0     |         1     |
| ('static_rules', 3)       |     0     |      nan     |           0     |         1     |
| ('static_rules', 4)       |    75.363 |        0.977 |           0     |         1     |
| ('static_rules', 5)       |  -164.946 |      nan     |           0.01  |         0.714 |
| ('stress_no_shield', 1)   |    96.111 |        0.983 |           0     |         1     |
| ('stress_no_shield', 2)   |   -96.579 |        0.729 |           0.151 |         0.849 |
| ('stress_no_shield', 3)   |     0     |      nan     |           0     |         1     |
| ('stress_no_shield', 4)   |    75.029 |        0.977 |           0     |         1     |
| ('stress_no_shield', 5)   | -2422.47  |      nan     |           0.808 |         0.187 |
| ('stress_shield', 1)      |    96.445 |        0.983 |           0     |         1     |
| ('stress_shield', 2)      |   -49.276 |        0.564 |           0.074 |         0.863 |
| ('stress_shield', 3)      |     0     |      nan     |           0     |         1     |
| ('stress_shield', 4)      |    75.363 |        0.977 |           0     |         1     |
| ('stress_shield', 5)      |  -164.946 |      nan     |           0.01  |         0.714 |
