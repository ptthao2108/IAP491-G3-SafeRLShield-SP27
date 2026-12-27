#!/bin/bash
cd ~/saferl_shield_run
echo "START shield   $(date +%T)"
python -m lab.runner --scenario http_flood --attack-level 200 --policy static_rules --shield --steps 10 --attack-start-step 2 --attack-duration 40 --attackers attacker1 --scenario-seed 1 --tag lat_shield --out-dir results/latency_vm
echo "EXIT shield $? $(date +%T)"
echo "START noshield $(date +%T)"
python -m lab.runner --scenario http_flood --attack-level 200 --policy static_rules --steps 10 --attack-start-step 2 --attack-duration 40 --attackers attacker1 --scenario-seed 1 --tag lat_noshield --out-dir results/latency_vm
echo "EXIT noshield $? $(date +%T)"
echo ALL_DONE
