# Experiments

Scripts, raw data and generated tables for the comparison of the variants.

| Path | Content |
|---|---|
| `run_benchmarks.py` | runs the JMH benchmarks from `auth-benchmarks` and keeps the raw results |
| `summarize.py`, `charts.py` | turn the raw results into `summary.csv`, `summary.md` and the charts |
| `structure.py` | size, complexity (PMD) and dependencies (jdeps) of every variant |
| `m2/` | results for milestone 2: `raw/`, `environment.json` and the generated files |

## Reproduce

Requires JDK 17+, Maven and Python 3.9+. The charts also need matplotlib (`pip install -r experiments/requirements.txt`).

```bash
mvn -q install
python3 experiments/run_benchmarks.py --out experiments/my-run   # about 75 minutes
java -jar auth-benchmarks/target/benchmarks.jar PartsBenchmark -rf json -rff experiments/my-run/parts.json
python3 experiments/summarize.py experiments/my-run
python3 experiments/structure.py experiments/my-run
```

Keep the laptop on external power, close other programs and do not use it during the run. For a quick check that everything works, add `--rounds 2 --warmup 1 --iterations 1`; those numbers are not usable.

## What is measured

Four operations from `AuthService`, on in-memory storage with 1,000 users:

| Operation | Work |
|---|---|
| `verify` | check the signature, the expiry and the revocation of an access token |
| `refresh` | exchange a refresh token for a new session |
| `login` | from credentials to a session |
| `loginWrongPassword` | a login rejected because of the password |

Each one is measured in three ways: mean latency with one client, latency percentiles with one client, and throughput with four clients.

`PartsBenchmark` measures pieces of these operations on their own: checking and issuing a token and checking a password, which are the same in every variant, and publishing one event, which the god class does not do. It shows how much of an operation does not depend on the architecture.

`login` compares only variants with the same MFA support, because the second step is extra work (`NOT_COMPARABLE` in `run_benchmarks.py`). In the M2 results Layered is missing there: it was the only variant with MFA.

## How the comparison is kept fair

- All variants use the same algorithms, lifetimes, data structures and reaction to registration (`Variant.java`), and pass the same contract tests.
- Each measurement runs in a new JVM that loads a single variant: 4 warm-up iterations and 5 measured iterations of one second, 2 GB heap, default garbage collector.
- There are 10 rounds. A round measures everything once, in a random order, so a slow drift of the machine does not affect only one variant.
- The services never remove old sessions and revoked tokens. The service is rebuilt before every iteration, so the maps cannot grow during the whole run.

## How the results are computed

One round gives one observation per configuration. The difference from the god class is computed inside each round. The tables show the median over the rounds: when another program wakes up during the run it spoils a round, and the mean would follow it. The 95% confidence interval goes between two of the sorted observations (the second and the ninth, for ten rounds). An interval that contains zero means that the experiment does not show a difference.

Latency percentiles are also medians over the rounds. The clock of the test machine has a resolution of about 42 ns, so smaller differences between percentiles mean nothing.

`environment.json` records the machine, the JDK and the commit that was measured.
