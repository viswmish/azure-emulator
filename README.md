# Azure Emulator

A local emulator for Azure, written in Rust. A single binary serves the Azure
Resource Manager control plane for every resource provider and realistic data
planes for the most-used services. Unmodified Azure SDKs, the Azure CLI and ARM
templates can then run against your machine instead of the cloud.

> **Status:** early development. The services in the table below pass their
> Python SDK test suites; embedded mode and CI are still to come.
> See [Known gaps](#known-gaps).

New here? The [tutorial](docs/TUTORIAL.md) walks through every service step by step.

## What it emulates

| Area | What you get |
|---|---|
| **Entra ID** | OAuth 2.0 token endpoints (client credentials, v1 and v2), OpenID configuration and JWKS, managed identity (IMDS `/metadata/identity/oauth2/token` and App Service `IDENTITY_ENDPOINT`). `DefaultAzureCredential` works unchanged. |
| **Azure Resource Manager** | The generic ARM semantics (create-or-update, get, patch, delete, list, child and extension resources, resource groups, tags, long-running operations) for **5,000+ resource types across 300+ providers**, generated from [azure-rest-api-specs](https://github.com/Azure/azure-rest-api-specs). Unknown types and API versions are rejected the way ARM rejects them. **ARM template deployments**: expressions, parameters, variables, copy loops, `dependsOn`, nested resources and deployments, `reference()` / `list*()`, outputs, Complete mode. |
| **Blob Storage** | Containers and blobs (block, append, page), leases, snapshots, metadata, tags, copy, SAS (account, service, user delegation), shared-key and Entra auth. |
| **Queue Storage** | Queues and messages: visibility timeouts, pop receipts, TTL, peek, update, clear. |
| **Table Storage** | Tables and entities, OData filters, paging, batch transactions, ETags. |
| **Key Vault** | Secrets; keys with real cryptography (RSA, EC, oct: encrypt/decrypt, wrap/unwrap, sign/verify, rotation); certificates (self-signed issuance, CSR and merge, PEM/PFX import, policies, contacts, issuers); soft delete, recover, purge, backup and restore. |
| **App Configuration** | Key-values with labels, filters, paging, `$select`, ETags, locks, revisions, point-in-time reads, snapshots, sync tokens, HMAC and Entra auth. |
| **Cosmos DB (NoSQL)** | Databases, containers and items; a full NoSQL query engine (joins, subqueries, aggregates, `GROUP BY`, `ORDER BY`, `OFFSET`/`LIMIT`, built-in functions); patch, transactional batch, change feed, TTL, unique keys, hierarchical partition keys, throughput (manual and autoscale), users and permissions. |
| **Event Grid** | Custom topics and domains taking the Event Grid schema, CloudEvents 1.0 or a custom schema; event subscriptions with event-type, subject and advanced filters; push delivery to webhooks (with the validation handshake), Storage queues and Service Bus queues and topics, with Azure's retry rules and dead-lettering to blobs; system topics for Blob Storage events (`BlobCreated`, `BlobDeleted`); namespace topics with pull delivery (receive, acknowledge, release, reject, renew lock). |
| **Service Bus** | Over **AMQP 1.0**, as the SDKs use it: queues, topics and subscriptions with SQL and correlation rules and rule actions, peek-lock and receive-and-delete, complete / abandon / defer / dead-letter, lock renewal and expiry, sessions with state, scheduling, duplicate detection, forwarding, TTL dead-lettering. The ATOM management API (`ServiceBusAdministrationClient`) and REST messaging are also served. |

Provider hooks make ARM resources real: a storage account, vault, App Configuration
store, Cosmos DB account, Service Bus namespace or Event Grid topic created through ARM (SDK, CLI or
template) gets endpoints that lead back to the emulator, plus working keys,
`listKeys`, `regenerateKey` and `checkNameAvailability`. Its child resources
(containers, secrets, key-values, databases, queues, rules) exist in the data plane.

## Quick start

```bash
cargo build --release
```

```bash
./target/release/azure-emulator
```

On start, the emulator prints its endpoint, the CA certificate to trust, and the path
of a credentials file. Load that file into your environment, and
`DefaultAzureCredential` authenticates against the emulator:

```bash
set -a; . ~/.azure/emulator/9298/emulator_credentials; set +a
```

The file sets `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
`AZURE_AUTHORITY_HOST`, `AZURE_SUBSCRIPTION_ID`, and `REQUESTS_CA_BUNDLE` /
`SSL_CERT_FILE` (pointing at the emulator's CA). The client secret changes on every
run.

`GET /__admin/info` returns the endpoints, credentials and ready-made connection
strings for every service.

### Windows installer

`AzureEmulatorSetup-<version>.exe` installs the emulator for the current user, with no
administrator rights. Every push builds it in the **Windows installer** workflow (download
it from the run's artifacts), and a `v*` tag attaches it to a GitHub release.

The installer adds Start menu shortcuts to start the emulator, open the request
console, and trust the emulator's certificate. It can also add a desktop shortcut,
and add the emulator to your `PATH`. Uninstall it from **Settings > Apps**; the
uninstaller asks before deleting the data folder (`%USERPROFILE%\.azure\emulator`).

Silent install and uninstall:

```bat
AzureEmulatorSetup-0.1.0.exe /S
"%LOCALAPPDATA%\Programs\Azure Emulator\uninstall.exe" /S
```

To build it yourself, from Linux or Windows, with [NSIS](https://nsis.sourceforge.io):

```bash
rustup target add x86_64-pc-windows-gnu    # Linux only; also needs mingw-w64
cargo build --release --target x86_64-pc-windows-gnu
makensis -DVERSION=0.1.0 -DEXE=../../target/x86_64-pc-windows-gnu/release/azure-emulator.exe installer/windows/azure-emulator.nsi
```

## Request console

Open <http://127.0.0.1:9298/__admin/console> in a browser for a Postman-style
console. It comes with a collection of over 150 sample requests for every
service, from creating the demo resources through ARM to publishing Event Grid
events. It also has:

- **Auth set to Auto:** the console adds the credential each service expects (an
  Entra token with the right audience, Cosmos DB's `type=aad` header), plus
  `x-ms-version` and `x-ms-date`. Choose None or a custom header to test auth itself.
- **Environment variables:** use `{{storage}}`, `{{vault}}`, `{{sub}}` and the
  rest in URLs, headers and bodies. A request's Extract tab saves values from its
  response, such as a pop receipt, a lock URL or a signature, for the next request.
- **Save, history, import and export:** all kept in your browser. Copy as curl
  writes a command in the style of the curl testing guide.

Requests run inside the emulator, through `POST /__admin/console/send`. URLs use
the real Azure host names (`https://demostore.blob.core.windows.net/...`), and
nothing is sent over the network: any other host is refused.

## Ways to connect

### 1. Proxy mode (no code changes)

The main port is also an HTTPS proxy. Point `HTTPS_PROXY` at it and trust the
emulator's CA. Requests to real Azure host names (`management.azure.com`,
`login.microsoftonline.com`, `*.blob.core.windows.net`, `*.vault.azure.net`,
`*.documents.azure.com`, `*.servicebus.windows.net`, ...) are then served by the
emulator. Tunnels to any non-Azure host are refused, so nothing reaches the real
cloud through the emulator.

```bash
export HTTPS_PROXY=http://127.0.0.1:9298
export NO_PROXY=127.0.0.1,localhost
```

This is the most faithful mode: resources created through ARM report their real-looking
endpoints (`https://myvault.vault.azure.net/`), and those endpoints work.

### 2. Connection strings and endpoints

Each service also answers on the main endpoint (`https://127.0.0.1:9298`), routed by
host name, path and headers. With compatibility ports on (the default), the
well-known emulator ports are served too:

| Port | Service | Notes |
|---|---|---|
| 9298 | everything | HTTPS and HTTP; also the proxy, plain AMQP and AMQP over WebSocket |
| 10000 / 10001 / 10002 | Blob / Queue / Table | Azurite-compatible, account `devstoreaccount1` with the well-known key |
| 8081 | Cosmos DB | Cosmos DB emulator-compatible, with the well-known key |
| 5672 / 5671 | Service Bus (AMQP) | plain / TLS |

Examples:

```python
# Storage (Azurite-style connection string)
"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;QueueEndpoint=http://127.0.0.1:10001/devstoreaccount1;TableEndpoint=http://127.0.0.1:10002/devstoreaccount1;"

# Cosmos DB
CosmosClient("https://localhost:8081/", credential="C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw==")

# Event Grid: a topic created through ARM reports its endpoint, e.g.
# https://127.0.0.1:9298/eventgrid/mytopic/api/events (or, in proxy mode,
# https://mytopic.eastus-1.eventgrid.azure.net/api/events); use it with a key from listKeys
EventGridPublisherClient("https://127.0.0.1:9298/eventgrid/mytopic/api/events", AzureKeyCredential(key))

# Service Bus: the same connection string Microsoft's Service Bus emulator uses
"Endpoint=sb://localhost;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;"
# or, for both ServiceBusClient and ServiceBusAdministrationClient, the main port:
"Endpoint=sb://localhost:9298;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;"
```

These keys are the publicly documented development keys of the Azurite, Cosmos DB and
Service Bus emulators. They are not secrets.

## Command line

```
azure-emulator [OPTIONS]

  -b, --bind <ip>            Address to bind. Default: 127.0.0.1 (EMULATOR_BIND_ADDRESS)
  -p, --port <port>          Main endpoint port; 0 picks a free one. Default: 9298 (EMULATOR_DATA_PORT)
  -a, --auth on|off          Verify every request's credential. Default: on
      --compat on|off        Azurite, Cosmos DB and AMQP compatibility ports. Default: on (EMULATOR_COMPAT_PORTS)
  -t, --telemetry on|off     Local usage statistics (never sent anywhere). Default: on (EMULATOR_TELEMETRY)
      --idle-timeout <secs>  Exit after this long without an API call
  -h, --help / -v, --version
```

Settings can also come from `~/.azure/emulator/config.toml` (or the file named by
`EMULATOR_CONFIG`). `EMULATOR_HOME` moves the emulator's home folder, which holds the
CA, credentials and usage stats.

```toml
[server]
port = 9298
bind = "127.0.0.1"
auth = true
compat_ports = true

[telemetry]
enabled = false
```

### Admin endpoints

| Route | Purpose |
|---|---|
| `GET /__admin/health` | 200 when the emulator is serving |
| `GET /__admin/info` | endpoints, credentials, connection strings, CA path |
| `GET /__admin/ca.pem` | the certificate authority to trust |
| `GET /__admin/stats` | local per-service usage counts |
| `POST /__admin/reset` | drop every emulated resource |
| `GET /__admin/console` | the request console (open it in a browser) |
| `POST /__admin/console/send` | the console's relay: runs one request in process |

### Browser and certificate safety

- **Host names.** The emulator only answers requests whose `Host` is an IP address,
  `localhost` (and its subdomains), `host.docker.internal` or an Azure host name. This
  stops a web page from reaching it through DNS rebinding. Other names get
  `421 HostNotAllowed`. If you map your own domain to the emulator in `/etc/hosts`, list
  it in `EMULATOR_ALLOWED_HOSTS` (comma-separated; `*.example.test` allows subdomains).
- **Admin posts.** `POST /__admin/reset` refuses requests that carry another site's
  `Origin` (or `Origin: null`), so a form on a web page cannot wipe your data.
- **Certificate authority.** The CA is valid for five years and carries name constraints:
  it can only vouch for Azure's domains, `localhost`, `host.docker.internal`, loopback and
  private IP addresses. If `ca-key.pem` ever leaked, it could not be used against any
  other web site. A CA made by an earlier version (without the constraints) is replaced
  on start, with a warning: trust the new `ca.pem`, and remove the old
  "Azure Emulator Local CA" from your trust stores. On Windows, the Start menu's
  *Trust the emulator certificate* does both. HTTPS to a custom domain from
  `EMULATOR_ALLOWED_HOSTS` is not covered by the CA; use plain HTTP for those.

## Authentication

Authentication is on by default and checked the way Azure checks it: Entra ID bearer
tokens (issued by the emulator's own identity endpoint, with audiences per service),
storage shared keys and SAS, Cosmos DB master keys (read-write and read-only), App
Configuration HMAC, and Service Bus SAS tokens (including through AMQP claims-based
authorization). Turn it off with `--auth off` to accept any credential.

## Architecture

```
core/router            the azure-emulator binary; mounts every service
core/embedded          (planned) run the emulator inside a test process
framework/engine       shared in-memory state
framework/server       HTTPS/HTTP server, proxy mode, TLS and CA, routing, auth, CLI, config, admin
framework/storage      code shared by the storage services
framework/amqp         AMQP 1.0 server engine: codec, framing, SASL, links, WebSocket
services/service-*     one crate per service (identity, arm, blob, queue, table,
                       keyvault, appconfig, cosmos, servicebus, eventgrid)
tools/spec-catalog     generates the ARM resource-type catalog from azure-rest-api-specs
tools/render-router.py regenerates the router's service list from services/*
```

Every service implements the `EmulatedService` trait. A service that owns Azure
resource types also registers a `ResourceProviderHook`, which the generic ARM layer
calls on create, read, delete and actions. Adding a service is a new crate under
`services/` followed by `python3 tools/render-router.py`.

All state is in memory and lasts until the process exits (or `POST /__admin/reset`).

## Development

```bash
cargo build
```

```bash
cargo test
```

```bash
cargo clippy
```

## Known gaps

Not yet implemented, or emulated only in part:

- **Event Grid**: Event Hubs, Azure Functions and Relay destinations, push delivery from namespace topics, MQTT, partner topics, and the manual (validation URL) webhook handshake; system events come from Blob Storage only. Unlike Azure, webhooks may use `http://` and self-signed certificates, so local test servers work
- **Embedded mode** (running the emulator in-process from tests) and a CI workflow
- **RBAC**: role assignments are stored, but data-plane access is not checked against them; Key Vault access policies likewise
- **Blob Storage**: versioning, soft delete, and copying from external URLs; Data Lake (hierarchical namespace) and Azure Files
- **Cosmos DB**: executing stored procedures, triggers and UDFs (they can be created and listed), resource tokens, attachments
- **Key Vault**: secure key release
- **App Configuration**: regex key filters
- **Service Bus**: auto-delete on idle, partitioned entities, and transactions
- **ARM templates**: `templateLink.uri`, and Key Vault references in parameter files
- Actions that no provider hook implements return `501 NotImplemented` rather than an invented result

## License

[CC0-1.0](https://creativecommons.org/publicdomain/zero/1.0/)
