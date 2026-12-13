# SDK test suites

The emulator is verified with the official Azure SDKs, unmodified, against a
freshly started emulator. CI (`.github/workflows/ci.yml`) runs every suite on
Linux, Windows and macOS for every push and pull request.

| Folder | What it covers |
| --- | --- |
| `sdk-python/` | Key Vault, Blob, Queue, Table, App Configuration, Cosmos DB, Service Bus, Event Grid, and ARM scenarios (ARM, Cosmos DB, Service Bus), through proxy mode, the compatibility ports and AMQP |
| `sdk-dotnet/` | Service Bus over AMQP and Cosmos DB in gateway mode, with the .NET SDKs |

## Running

Build the emulator and install the Python packages:

```bash
cargo build --release
```

```bash
python -m pip install -r tests/sdk-python/requirements.txt
```

Run everything (the .NET suite needs the .NET 8 SDK):

```bash
python tests/sdk-python/run.py --binary target/release/azure-emulator --dotnet tests/sdk-dotnet
```

Or a few suites by name:

```bash
python tests/sdk-python/run.py --binary target/release/azure-emulator sb_test eg_test
```

`run.py` starts the emulator on port 9298 (`--port` to change it) in a temporary
home, with the compatibility ports and authentication on, resets it before each
suite, and exits non-zero if any check fails. Ports 9298, 10000–10002, 8081,
5671 and 5672 must be free.

To run one suite by hand against an emulator you started yourself, set
`EMULATOR_PORT` and `EMULATOR_HOME` to match it and run the script from
`tests/sdk-python/`.

## Writing a check

Each suite prints one `PASS <name>` or `FAIL <name> <detail>` line per check and
ends with `FAILS <n>`, exiting non-zero when `n` is not 0. Use the SDK the way an
application would; expected values come from Microsoft's documentation, or from
the SDK's own code where the documentation is silent.
