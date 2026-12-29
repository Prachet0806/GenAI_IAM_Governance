# Floci tests

[Floci](https://floci.io/floci/configuration/docker-images/) 2.5.0 is a local AWS emulator. It tests the AWS SDK path before real AWS. It does **not** prove IAM semantics, effective access, least privilege, throttling or readiness for real AWS.

Use a disposable emulator and Docker Desktop. All commands run from the repository root. These settings apply to every test:

```powershell
$env:LIVE_AWS = 'false'; $env:SEEDED_IAM = 'false'
$env:FLOCI_ACCOUNT_ID = '111111111111'; $env:AWS_ACCOUNT_ID = '111111111111'
```

The two account settings must match.

## Smoke test

```powershell
docker compose -f docker-compose.floci.yml up -d
$env:FLOCI_INTEGRATION = '1'; $env:FLOCI_ENDPOINT_URL = 'http://127.0.0.1:4566'
python -m pytest -q tests/test_floci_integration.py
docker compose -f docker-compose.floci.yml down
```

It creates a user, policy and role, scans them, and checks the evidence in a temporary database. It does not clean the emulator.

## Remediation in the emulator

This still needs a real review decision and an independent approval on a `FLOCI` snapshot. In a disposable stack, set `APP_ENV=emulator`, `DRY_RUN=false`, `ENABLE_REMEDIATION=true`, `ALLOW_EMULATOR_MUTATION=true` and a narrow `REMEDIATION_ALLOWLIST`. Keep `ALLOW_LIVE_REMEDIATION=false`. Recreate the API container, then run:

```powershell
docker compose run --rm api python lambdas/remediation/handler.py
```

Floci evidence can never authorize a change in real AWS.

## 100-user benchmark

The fixture (seed 42) has 100 users, four groups, six shared policies and **357 grant paths**. The runner checks every path, its evidence, its assessment and that it has one review. It is a correctness baseline, not a capacity claim.

Use a fresh emulator and a fresh database for each run. The seeder refuses an account that holds anything else.

```powershell
docker compose -f docker-compose.floci-benchmark.yml up -d
python scripts/seed_floci_scale.py --profile baseline --seed 42 --output benchmarks/results/baseline-manifest.json --metrics-output benchmarks/results/baseline-seed.json
python benchmarks/run_floci_benchmark.py --manifest benchmarks/results/baseline-manifest.json --db-url sqlite:///benchmarks/results/sqlite-1.db --output benchmarks/results/sqlite-1.json
python benchmarks/create_pg_db.py --admin-url postgresql://iam_bench:iam_bench@127.0.0.1:55432/iam_bench --name iam_bench_1
python benchmarks/run_floci_benchmark.py --manifest benchmarks/results/baseline-manifest.json --db-url postgresql://iam_bench:iam_bench@127.0.0.1:55432/iam_bench_1 --output benchmarks/results/postgres-1.json
```

Run it three times per database with new names, then summarize with `benchmarks/report.py <six result files> --output-prefix benchmarks/results/baseline-summary`. Results are ignored by Git.

To profile SQL, start the emulator with `-f docker-compose.floci-benchmark.yml -f docker-compose.floci-profile.yml` and add `--profile-risk` to the runner. Client times include the driver and transport. Compare the assessments before and after an optimization, not only the times.

## Crash and fault tests

Seed the benchmark fixture first, then set the database and the flags you want:

```powershell
$env:POSTGRES_TEST_URL = 'postgresql://iam_bench:iam_bench@127.0.0.1:55432/iam_bench'
$env:FLOCI_LIFECYCLE = '1'; $env:FLOCI_CRASH = '1'; $env:FLOCI_FAULTS = '1'
python -m pytest -q tests/test_floci_lifecycle.py
```

| Flag | What it covers |
| --- | --- |
| `FLOCI_LIFECYCLE` | Collection, publication, overlapping scans and old reviews |
| `FLOCI_CRASH` | The process is killed before, during and after publication. A killed scan can stay `RUNNING`; nothing cleans it up |
| `FLOCI_FAULTS` | Throttling, timeouts, broken XML and cut-off paging keep the old publication, and a later scan recovers. A server that falsely claims a page is complete is not detected |

CI runs all three on SQLite and PostgreSQL.

Not covered: policies that change during a scan, scale for roles and Identity Center, and more than 100 users.
