# Changelog

## v1.1 (December 2026)

The RAISE gateway now implements Algorithm 1 of the paper in full.

**Added**
- `gateway/raise_gateway_v1_1.py`: the RAISE gateway as specified in the paper.
  - The device presents `(id, n, tau)` with `tau = HMAC-SHA256(k_id, id | n)`, carried in the
    MQTT password field as `<timestamp>.<nonce>:<tag>`.
  - The gateway verifies `tau` with the device key and rejects stale or replayed nonces.
  - A failure is charged to the raw source address only. After `L` failures the source is
    throttled, and further invalid attempts from it are dropped without a reply.
  - A valid proof is admitted even from a throttled source (NAT resilience).
  - An identity's standing is never changed by a failure.
  - Unauthenticated attempts never reach the broker.
  - The same file also contains the baseline policies used for comparison
    (`none`, `naive`, `ipban`, `reputation`), so all policies share one code path.
- `experiments/docker/`: a three-container testbed (broker, gateway, attacker and device in
  one container to model a shared NAT address), with one-command runners for Windows
  (`run.ps1`) and Linux/macOS (`run.sh`).
- `data/v1_1_shared_address.csv`: results of that experiment.

**Why**
In v1.0, `gateway/raise_gateway.py` passed credentials to the broker for checking and
recorded the source throttle without enforcing it. The attribution rule (failures are
charged only to the source, never to the identity) was already correct, so the
availability results in the paper are unchanged. v1.1 adds the parts of Algorithm 1 that
v1.0 did not exercise: gateway-side proof verification, replay rejection, and enforced
source throttling.

**Results with v1.1** (attacker and device behind one address, 10 forged attempts per second
for 60 s, `L = 5`):

| Policy     | Device availability | Attacker attempts reaching the broker |
|------------|---------------------|---------------------------------------|
| none       | 100% (30/30)        | 600 of 600                            |
| naive      | 3.3% (1/30)         | 5                                     |
| ipban      | 3.3% (1/30)         | 5                                     |
| reputation | 3.3% (1/30)         | 4                                     |
| RAISE      | 100% (30/30)        | 0                                     |

**Unchanged**
- `gateway/raise_gateway.py` (v1.0) is kept as it was, for traceability.
- ProVerif models, v1.0 scripts and v1.0 data are unchanged.

## v1.0 (November 2026)

Initial release accompanying the IEEE Internet of Things Journal submission.
