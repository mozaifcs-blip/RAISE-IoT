# RAISE: Attribution-Sound Admission Control for IoT Gateways

Research artifact for the paper:

> **RAISE: Attribution-Sound Admission Control Against Identity-Targeted Denial of Service on IoT Gateways**
> Md Ozaif and Suhel Mustajab, Aligarh Muslim University.
> Submitted to *IEEE Internet of Things Journal*, 2025.

This repository contains the gateway implementation, the attack and measurement
scripts, the ProVerif formal models, the broker setup, and the raw result data used
to produce every figure and number in the paper.

---

## What is RAISE?

Defenses added to IoT gateways (per-identity lockout, IP-based banning, reputation
scoring) can be abused to deny service to a *chosen* victim: an attacker who knows
only a device's public name, never its key, drives the defense to penalize the
victim. RAISE is an inline MQTT admission layer that is **attribution-sound** — a
penalty on an identity can only be caused by a party that proves possession of that
identity's key (via a MAC over the request). The property is machine-checked in
ProVerif (false for the naive defense, true for RAISE).

---

## Repository structure

```
.
├── README.md
├── LICENSE
├── gateway/
│   └── raise_gateway.py            # inline enforcing MQTT proxy (naive / sound modes)
├── experiments/
│   ├── measure_availability.py     # victim availability under attack (timeline)
│   ├── block_e.py                  # availability vs. attack rate, with 95% CIs
│   ├── block_d.py                  # per-connection overhead + scaling to N devices
│   ├── evaluate.py                 # per-defense per-connection cost (overhead)
│   ├── attacker.py                 # attacker client
│   └── real_device.py              # legitimate device client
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
│   └── E2_availability.csv
└── figures/
    ├── fig_overhead.png            # Fig. 3
    ├── fig_rate_sweep_measured.png # Fig. 4
    ├── fig_availability_measured.png # Fig. 5
    └── fig_scale.png               # Fig. 6
```

---

## Requirements

- Python 3.9+ (`pip install paho-mqtt`)
- An MQTT broker — experiments use **Eclipse Mosquitto 2.0.x**; the `broker/` folder
  contains a ready-to-run Docker setup with a test device `sensor-01`
- [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.0+ (for the formal models)

---

## Reproducing the results

> Each script has a comment block at the top listing its exact arguments and the
> broker/gateway ports it expects. Start the broker and gateway first, then run the
> experiment script.

**1. Formal verification (no broker needed)**
```
proverif proverif/naive.pv      # expect: query ... is false
proverif proverif/sound.pv      # expect: query ... is true
```

**2. Start the broker**
```
cd broker
docker compose up -d
```

**3. Victim availability under attack (Fig. 5)** — start `gateway/raise_gateway.py` in
`sound` / `naive` mode, then run `experiments/measure_availability.py`
→ `data/C_availability_measured.csv`.

**4. Availability vs. attack rate (Fig. 4)** — `experiments/block_e.py` sweeps the
attack rate and reports mean ± 95% CI → `data/E_rate_sweep.csv`.

**5. Overhead and scale (Fig. 6)** — `experiments/block_d.py` measures per-connection
latency (direct vs. through the gateway) and latency as devices scale
→ `data/D_scale.csv`.

**6. Per-defense per-connection cost (Fig. 3)** — `experiments/evaluate.py`
→ `data/E1_overhead.csv`.

All experiments were run on a single commodity machine; because clients share one
host address, this reproduces the common NAT case discussed in the paper.

---

## Data files

| File | Produced by | Used in |
|------|-------------|---------|
| `data/C_availability_measured.csv` | `measure_availability.py` | Fig. 5 |
| `data/E_rate_sweep.csv` | `block_e.py` | Fig. 4 |
| `data/D_scale.csv` | `block_d.py` | Fig. 6 |
| `data/E1_overhead.csv` | `evaluate.py` | Fig. 3 |

---

## Citation

```bibtex
@article{ozaif2025raise,
  title   = {RAISE: Attribution-Sound Admission Control Against Identity-Targeted
             Denial of Service on IoT Gateways},
  author  = {Ozaif, Md and Mustajab, Suhel},
  journal = {IEEE Internet of Things Journal},
  year    = {2025},
  note    = {Under review}
}
```

---

## License

Released under the MIT License (see `LICENSE`).

## Contact

Md Ozaif — mozaif.cs@myamu.ac.in
