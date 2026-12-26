# Cluster test, 26 December 2026

Single-node minikube cluster (4 vCPUs, 6 GB) on the development PC. Versions are in
`00_environment.txt`. The response engine ran in dry-run mode throughout.

| File | Content |
|---|---|
| `01_deployed_model.txt` | Deployed ML service compared with the saved seed 42 predictions, and latency |
| `02_monitoring_state.txt`, `08_monitoring_state_end.txt` | Scrape targets and alert rules, before and after the tests |
| `03`, `05`, `06_outage_test*.txt` | Three runs of `tests/e2e/observability_outage.sh` |
| `04_scenarios.txt`, `07_scenarios_run2.txt` | Two runs of `tests/e2e/record_scenarios.sh` |

## Outage alerts (seconds after the component was stopped, polled every 5 s)

| Alert | Run 1 | Run 2 | Run 3 | Mean |
|---|---|---|---|---|
| Falco, Prometheus | 102 | 77 | 77 | 85 |
| Falco, Grafana | 113 | 102 | 87 | 101 |
| Falcosidekick, Prometheus | 83 | 92 | 77 | 84 |
| Falcosidekick, Grafana | 129 | 118 | 123 | 123 |

All alerts cleared after the restart (Grafana: 56 to 62 s after the start command).
Run 1 was made before the logging stack was installed, runs 2 and 3 with it running.

## Scenarios (identical in both runs)

| # | Falco alerts | Engine decision |
|---|---|---|
| 1 | 1 Warning, "Read sensitive file untrusted" | LOG (no matching policy rule, default action) |
| 2 | 3 Critical, "Drop and execute new binary in container" | ISOLATE, 3 times |
| 3 | none | none |
| 4 | none (payload posted by the script) | KILL |
| 5 | ML: dos, 0.999996 | ISOLATE |
| 6 | ML: probe, 0.99994 | LOG |
| 7 | ML: r2l, 0.99961 | KILL |
| 8 | ML: u2r, 0.99996 | KILL |

Each run adds 5 Falco alerts, 4 ML alerts, 9 actions and 0 errors to the counters.
From system call to receipt by the engine: 1.2 to 58.1 ms (8 alerts from scenarios 1 and 2).

## Observations

- Falco raised 3 false alarms ("Clear Log Activities", Warning) while the logging
  images were unpacked by containerd. They are the 3 alerts counted before run 1.
- All 9 engine decisions of run 2 were found in Elasticsearch. Run 1 was not, because
  Fluent Bit was started afterwards and does not read existing logs.
- Fluent Bit uses the Docker JSON parser, but the cluster runs containerd. The log lines
  arrive as one unparsed text field, so fields such as `action` cannot be filtered.
- `fluent/fluent-bit:3.2` must be loaded by hand (`imagePullPolicy: Never`).
- On first start, Logstash's API on port 9600 gave empty replies, so the pod never became
  ready. A restart fixed it. The cause is unknown.

## Not tested

The alerts for a blind Falco, the ML service, the response engine and high alert rates;
real (non-dry-run) responses; `scripts/setup.sh` as a whole; more than one node.
