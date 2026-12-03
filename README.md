```
.
├── README.md
├── CHANGELOG.md
├── LICENSE
├── gateway/
│   ├── raise_gateway.py            # v1.0: inline enforcing MQTT proxy (naive / sound modes)
│   └── raise_gateway_v1_1.py       # v1.1: full Algorithm 1 (HMAC proof, replay cache, throttle)
├── experiments/
│   ├── measure_availability.py     # victim availability under attack (timeline)
│   ├── block_e.py                  # availability vs. attack rate, with 95% CIs
│   ├── block_d.py                  # per-connection overhead + scaling to N devices
│   ├── evaluate.py                 # per-defense per-connection cost (overhead)
│   ├── attacker.py                 # attacker client
│   ├── real_device.py              # legitimate device client
│   └── docker/                     # v1.1: three-container testbed (run.ps1 / run.sh)
├── proverif/
│   ├── naive.pv                    # naive gateway model  -> query is FALSE
│   └── sound.pv                    # RAISE gateway model  -> query is TRUE
├── broker/
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── mosquitto.conf
│   └── passwd                      # test-only credential for device sensor-01
├── data/
│   ├── C_availability_measured.csv # Fig. 5
│   ├── E_rate_sweep.csv            # Fig. 4
│   ├── D_scale.csv                 # Fig. 6
│   ├── E1_overhead.csv             # Fig. 3
│   ├── E2_availability.csv
│   └── v1_1_shared_address.csv     # v1.1 results
└── figures/
    ├── fig_overhead.png            # Fig. 3
    ├── fig_rate_sweep_measured.png # Fig. 4
    ├── fig_availability_measured.png # Fig. 5
    └── fig_scale.png               # Fig. 6
```
