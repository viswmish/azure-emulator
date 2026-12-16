# Azure Emulator tutorial

This tutorial walks you through the Azure Emulator from first start to a working
multi-service setup. You will create infrastructure through Azure Resource Manager,
store files and messages, keep secrets in Key Vault, read configuration, query a
Cosmos DB database, pass messages through Service Bus, route events with Event
Grid, and deploy an ARM template.
Everything runs on your machine, and nothing reaches the real Azure cloud.

Every chapter uses the official Azure SDKs for Python, unmodified. The same code
would run against real Azure; only the environment variables you set in chapter 2
point it at the emulator.

**Time:** about 50 minutes for the whole tutorial. Each chapter after chapter 3
stands on its own, so you can skip to the services you care about.

## Contents

1. [Install and start the emulator](#1-install-and-start-the-emulator)
2. [Connect your shell](#2-connect-your-shell)
3. [Your first calls with curl](#3-your-first-calls-with-curl)
4. [Set up Python](#4-set-up-python)
5. [Create infrastructure with ARM](#5-create-infrastructure-with-arm)
6. [Use a storage account through its real URL](#6-use-a-storage-account-through-its-real-url)
7. [Blobs, queues and tables with a connection string](#7-blobs-queues-and-tables-with-a-connection-string)
8. [Key Vault: secrets, keys and certificates](#8-key-vault-secrets-keys-and-certificates)
9. [App Configuration](#9-app-configuration)
10. [Cosmos DB](#10-cosmos-db)
11. [Service Bus](#11-service-bus)
12. [Event Grid](#12-event-grid)
13. [Deploy an ARM template](#13-deploy-an-arm-template)
14. [Reset, configure and control the emulator](#14-reset-configure-and-control-the-emulator)
15. [Troubleshooting](#15-troubleshooting)
16. [Where to go next](#16-where-to-go-next)

## Before you start

You need:

- **Rust** (stable, 1.80 or later) to build the emulator: <https://rustup.rs>
- **Python 3.9 or later** for the SDK examples
- **curl** for chapter 3
- A terminal on Linux or macOS. On Windows, use WSL, or adapt the shell commands to PowerShell.

The examples use the default port, **9298**. If you start the emulator on another
port, change `9298` everywhere it appears below.

## 1. Install and start the emulator

Clone the repository and build a release binary:

```bash
git clone https://github.com/viswmish/azure-emulator
```

```bash
cd azure-emulator
```

```bash
cargo build --release
```

Start it, and leave this terminal open for the rest of the tutorial:

```bash
./target/release/azure-emulator
```

The emulator prints a banner like this:

```text
Azure Emulator is ready.
  Endpoint:        https://127.0.0.1:9298 (also plain http)
  Proxy mode:      HTTPS_PROXY=http://127.0.0.1:9298
  Trust this CA:   /home/you/.azure/emulator/ca.pem
  Authentication:  on
  Credentials:     /home/you/.azure/emulator/9298/emulator_credentials (source it, then use DefaultAzureCredential)
  Blob             port 10000 (compatibility)
  Queue            port 10001 (compatibility)
  Table            port 10002 (compatibility)
  Cosmos DB        port 8081 (compatibility)
  AMQP             port 5672 (compatibility)
  AMQP (TLS)       port 5671 (compatibility)
  Services:        appconfig, arm, blob, cosmos, eventgrid, identity, keyvault, queue, servicebus, table
  Usage stats:     on (kept locally, never transmitted; -t off to disable)
  Admin:           GET /__admin/health, /__admin/info
```

What these lines mean:

- **Endpoint**: one port serves every service, over both HTTPS and HTTP.
- **Proxy mode**: the same port is also an HTTPS proxy. Programs that use it as their
  proxy reach the emulator when they call real Azure host names such as
  `management.azure.com`.
- **Trust this CA**: the emulator issues its own TLS certificates. Your tools must
  trust this certificate authority, which chapter 2 sets up.
- **Credentials**: a file of environment variables. With them, the SDKs'
  `DefaultAzureCredential` signs in to the emulator's own Entra ID.
- **Compatibility ports**: the ports that Azurite, the Cosmos DB emulator and the
  Service Bus emulator use, so existing connection strings keep working.

> **Note:** If a compatibility port is already taken (for example, Azurite is
> running), the emulator skips it and logs a warning. The main port must be free.

## 2. Connect your shell

Open a **second terminal** for the rest of the tutorial. Load the credentials file
into it:

```bash
set -a; . ~/.azure/emulator/9298/emulator_credentials; set +a
```

This sets:

| Variable | Purpose |
|---|---|
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | A service principal in the emulator's Entra ID |
| `AZURE_AUTHORITY_HOST` | Sends sign-ins to the emulator instead of `login.microsoftonline.com` |
| `AZURE_SUBSCRIPTION_ID` | The emulator's subscription |
| `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE` | Makes Python trust the emulator's CA |

Now turn on proxy mode, so calls to Azure host names go to the emulator. Local
addresses are excluded, so connections to the compatibility ports stay direct:

```bash
export HTTPS_PROXY=http://127.0.0.1:9298
```

```bash
export NO_PROXY=127.0.0.1,localhost
```

> **Important:** The client secret changes every time the emulator starts. After a
> restart, load the credentials file again.

Check that the emulator answers:

```bash
curl -s --cacert "$REQUESTS_CA_BUNDLE" https://127.0.0.1:9298/__admin/health
```

Expected:

```json
{"status":"healthy","services":["appconfig","arm","blob","cosmos","eventgrid","identity","keyvault","queue","servicebus","table"]}
```

## 3. Your first calls with curl

This chapter shows what the SDKs do under the hood: get a token, then call ARM.

Set two shortcuts:

```bash
E=https://127.0.0.1:9298; CA=$REQUESTS_CA_BUNDLE
```

### 3.1 Get a token

Request a token for ARM from the emulator's Entra ID, using the client credentials
flow:

```bash
TOKEN=$(curl -s --cacert $CA -X POST "$E/$AZURE_TENANT_ID/oauth2/v2.0/token" \
  -d "grant_type=client_credentials&client_id=$AZURE_CLIENT_ID&client_secret=$AZURE_CLIENT_SECRET&scope=https://management.azure.com/.default" \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['access_token'])")
```

`$TOKEN` now holds a signed JWT. To see what Entra ID returns for a wrong secret,
run the same request with `client_secret=wrong`: you get HTTP 401 with error
`invalid_client` (`AADSTS7000215`), exactly as Azure answers.

### 3.2 Create a resource group

```bash
curl -s --cacert $CA -X PUT \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  "$E/subscriptions/$AZURE_SUBSCRIPTION_ID/resourcegroups/curl-rg?api-version=2021-04-01" \
  -d '{"location":"eastus"}'
```

The response is the resource group's JSON, with status 201. Run the command again,
and the status is 200, because PUT creates or updates.

### 3.3 See ARM validation at work

The emulator knows every resource type and API version that Azure publishes. Ask for
an API version that doesn't exist:

```bash
curl -s --cacert $CA -H "Authorization: Bearer $TOKEN" \
  "$E/subscriptions/$AZURE_SUBSCRIPTION_ID/resourceGroups/curl-rg/providers/Microsoft.Storage/storageAccounts/x?api-version=1999-01-01"
```

You get `NoRegisteredProviderFound`, listing the API versions that do exist. Leave
out the `Authorization` header, and you get 401.

### 3.4 Go through the proxy

The same call, addressed to the real ARM host name and sent through the proxy:

```bash
curl -s --cacert $CA -x http://127.0.0.1:9298 -H "Authorization: Bearer $TOKEN" \
  "https://management.azure.com/subscriptions/$AZURE_SUBSCRIPTION_ID/resourcegroups?api-version=2021-04-01"
```

The resource group list comes back from the emulator. The proxy only serves Azure
host names. Try a host that isn't Azure:

```bash
curl -v -x http://127.0.0.1:9298 https://example.com/
```

curl reports `CONNECT tunnel failed, response 403`: nothing leaves your machine
through the emulator.

## 4. Set up Python

Create a virtual environment and install the SDKs used in this tutorial:

```bash
python3 -m venv .venv
```

```bash
. .venv/bin/activate
```

```bash
pip install azure-identity azure-mgmt-resource azure-mgmt-resource-deployments azure-mgmt-storage \
  azure-mgmt-keyvault azure-mgmt-appconfiguration azure-mgmt-eventgrid azure-storage-blob \
  azure-storage-queue azure-data-tables azure-keyvault-secrets azure-keyvault-keys \
  azure-keyvault-certificates azure-appconfiguration azure-cosmos azure-servicebus azure-eventgrid
```

Create a folder for the scripts. Run every script from the terminal where you loaded
the credentials and set `HTTPS_PROXY` (chapter 2):

```bash
mkdir tutorial && cd tutorial
```

## 5. Create infrastructure with ARM

Here you create a resource group and a storage account with the Azure management
SDK, then read the account's keys.

Save as `01_arm.py`:

```python
import os
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.storage import StorageManagementClient

cred = DefaultAzureCredential()
sub = os.environ["AZURE_SUBSCRIPTION_ID"]

resources = ResourceManagementClient(cred, sub)
rg = resources.resource_groups.create_or_update("tutorial-rg", {"location": "eastus"})
print("Resource group:", rg.name, rg.location)

storage = StorageManagementClient(cred, sub)
account = storage.storage_accounts.begin_create(
    "tutorial-rg", "tutorialstore",
    {"location": "eastus", "sku": {"name": "Standard_LRS"}, "kind": "StorageV2"},
).result()
print("Storage account:", account.name, account.provisioning_state)
print("Blob endpoint:", account.primary_endpoints.blob)

keys = storage.storage_accounts.list_keys("tutorial-rg", "tutorialstore")["keys"]
print("Key names:", [k["keyName"] for k in keys])

print("Resources in the group:", [r.name for r in resources.resources.list_by_resource_group("tutorial-rg")])
```

Run it:

```bash
python 01_arm.py
```

Expected output:

```text
Resource group: tutorial-rg eastus
Storage account: tutorialstore ProvisioningState.SUCCEEDED
Blob endpoint: https://tutorialstore.blob.core.windows.net/
Key names: ['key1', 'key2']
Resources in the group: ['tutorialstore']
```

What happened:

- `DefaultAzureCredential` read the environment variables and signed in to the
  emulator's Entra ID.
- The management clients called `https://management.azure.com`. Proxy mode sent
  those calls to the emulator.
- The storage account was created with a real-looking blob endpoint. In the next
  chapter that endpoint works.

> **Note:** `list_keys(...)["keys"]` is how recent versions of `azure-mgmt-storage`
> expose the keys. In older versions, use `.keys`.

## 6. Use a storage account through its real URL

Because proxy mode routes Azure host names to the emulator, the account you just
created is reachable at `https://tutorialstore.blob.core.windows.net`. This chapter
uses it with an Entra ID token, the way production code usually does.

Save as `02_blob_proxy.py`:

```python
from azure.identity import DefaultAzureCredential
from azure.storage.blob import BlobServiceClient

# The same URL you would use against real Azure.
service = BlobServiceClient("https://tutorialstore.blob.core.windows.net", credential=DefaultAzureCredential())
container = service.create_container("docs")
container.upload_blob("hello.txt", b"Hello from the Azure Emulator!")
print(container.download_blob("hello.txt").readall().decode())
print("Blobs:", [b.name for b in container.list_blobs()])
```

```bash
python 02_blob_proxy.py
```

Expected output:

```text
Hello from the Azure Emulator!
Blobs: ['hello.txt']
```

This is the most faithful way to test: your code uses the same URLs and credentials
it would in Azure.

## 7. Blobs, queues and tables with a connection string

Many projects use the Azurite development connection string. The emulator serves it
on Azurite's ports (10000 to 10002) with the well-known `devstoreaccount1` account.
These keys are public development keys, not secrets.

Save as `03_storage.py`:

```python
import time
from azure.storage.blob import BlobServiceClient
from azure.storage.queue import QueueClient
from azure.data.tables import TableServiceClient

CS = ("DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
      "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;"
      "BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;"
      "QueueEndpoint=http://127.0.0.1:10001/devstoreaccount1;"
      "TableEndpoint=http://127.0.0.1:10002/devstoreaccount1;")

# Blobs
blobs = BlobServiceClient.from_connection_string(CS)
photos = blobs.create_container("photos")
photos.upload_blob("cat.txt", b"meow", metadata={"owner": "alice"})
props = photos.get_blob_client("cat.txt").get_blob_properties()
print("Blob size:", props.size, "metadata:", props.metadata)

# Queues
queue = QueueClient.from_connection_string(CS, "orders")
queue.create_queue()
queue.send_message("order-1")
msg = next(queue.receive_messages(visibility_timeout=2))
print("Received:", msg.content)
print("Visible again right away?", list(queue.peek_messages()) != [])
time.sleep(2.5)
print("Visible after the timeout?", list(queue.peek_messages()) != [])
queue.delete_message(next(queue.receive_messages()))

# Tables
tables = TableServiceClient.from_connection_string(CS)
people = tables.create_table("people")
for i, (name, age) in enumerate([("Ana", 31), ("Ben", 19), ("Chloe", 45)]):
    people.create_entity({"PartitionKey": "staff", "RowKey": str(i), "Name": name, "Age": age})
adults = people.query_entities("PartitionKey eq 'staff' and Age gt 20")
print("Over 20:", sorted(e["Name"] for e in adults))
```

```bash
python 03_storage.py
```

Expected output:

```text
Blob size: 4 metadata: {'owner': 'alice'}
Received: order-1
Visible again right away? False
Visible after the timeout? True
Over 20: ['Ana', 'Chloe']
```

Things to notice:

- A received queue message stays hidden for its **visibility timeout** (2 seconds
  here), then reappears if nobody deletes it.
- The table query uses the OData filter language, evaluated by the emulator.

Try it yourself:

- Change `AccountKey` to a different value and run the script again. The first call
  fails with `AuthenticationFailed` (HTTP 403).
- Take a lease on a blob with `get_blob_client(...).acquire_lease()`, then try to
  delete the blob without the lease ID. The delete is refused (`LeaseIdMissing`).

## 8. Key Vault: secrets, keys and certificates

The emulator's Key Vault does real cryptography, so signatures and ciphertexts are
genuine. You create the vault through ARM, then use the URI that ARM returns.

Save as `04_keyvault.py`:

```python
import os, hashlib
from azure.identity import DefaultAzureCredential
from azure.mgmt.keyvault import KeyVaultManagementClient
from azure.keyvault.secrets import SecretClient
from azure.keyvault.keys import KeyClient
from azure.keyvault.keys.crypto import CryptographyClient, SignatureAlgorithm, EncryptionAlgorithm
from azure.keyvault.certificates import CertificateClient, CertificatePolicy

cred = DefaultAzureCredential()
sub = os.environ["AZURE_SUBSCRIPTION_ID"]

vault = KeyVaultManagementClient(cred, sub).vaults.begin_create_or_update(
    "tutorial-rg", "tutorial-vault",
    {"location": "eastus", "properties": {"tenant_id": os.environ["AZURE_TENANT_ID"],
                                          "sku": {"family": "A", "name": "standard"}, "access_policies": []}},
).result()
url = vault.properties.vault_uri
print("Vault URI:", url)

secrets = SecretClient(url, cred)
secrets.set_secret("db-password", "first")
secrets.set_secret("db-password", "second")
print("Current value:", secrets.get_secret("db-password").value)
print("Versions:", len(list(secrets.list_properties_of_secret_versions("db-password"))))
secrets.begin_delete_secret("db-password").wait()
secrets.begin_recover_deleted_secret("db-password").wait()
print("Recovered:", secrets.get_secret("db-password").value)

key = KeyClient(url, cred).create_rsa_key("signing-key", size=2048)
crypto = CryptographyClient(key, cred)
digest = hashlib.sha256(b"important document").digest()
signature = crypto.sign(SignatureAlgorithm.rs256, digest).signature
print("Signature valid:", crypto.verify(SignatureAlgorithm.rs256, digest, signature).is_valid)
encrypted = crypto.encrypt(EncryptionAlgorithm.rsa_oaep, b"secret message").ciphertext
print("Decrypted:", crypto.decrypt(EncryptionAlgorithm.rsa_oaep, encrypted).plaintext.decode())

cert = CertificateClient(url, cred).begin_create_certificate("web-cert", CertificatePolicy.get_default()).result()
print("Certificate:", cert.name, "thumbprint:", cert.properties.x509_thumbprint.hex()[:16], "...")
```

```bash
python 04_keyvault.py
```

Expected output (the thumbprint differs):

```text
Vault URI: https://tutorial-vault.vault.azure.net/
Current value: second
Versions: 2
Recovered: second
Signature valid: True
Decrypted: secret message
Certificate: web-cert thumbprint: c3e3fadda1363765 ...
```

The script covers:

- **Versions:** each `set_secret` adds a version, and `get_secret` returns the latest.
- **Soft delete:** a deleted secret can be recovered until it is purged.
- **Cryptography:** the RSA key signs and verifies with RS256, and encrypts and
  decrypts with RSA-OAEP.
- **Certificates:** creating a certificate with the default (self-signed) policy also
  creates a key and a secret of the same name, as in Azure.

## 9. App Configuration

Create a configuration store through ARM, take its connection string from
`list_keys`, and work with keys and labels.

Save as `05_appconfig.py`:

```python
import os
from azure.identity import DefaultAzureCredential
from azure.mgmt.appconfiguration import AppConfigurationManagementClient
from azure.appconfiguration import AzureAppConfigurationClient, ConfigurationSetting

cred = DefaultAzureCredential()
sub = os.environ["AZURE_SUBSCRIPTION_ID"]
mgmt = AppConfigurationManagementClient(cred, sub)
store = mgmt.configuration_stores.begin_create(
    "tutorial-rg", "tutorial-config", {"location": "eastus", "sku": {"name": "standard"}}).result()
print("Endpoint:", store.endpoint)

keys = list(mgmt.configuration_stores.list_keys("tutorial-rg", "tutorial-config"))
client = AzureAppConfigurationClient.from_connection_string(keys[0].connection_string)

client.set_configuration_setting(ConfigurationSetting(key="app:color", value="red"))
client.set_configuration_setting(ConfigurationSetting(key="app:color", label="prod", value="blue"))
client.set_configuration_setting(ConfigurationSetting(key="app:size", value="large"))
print("Default color:", client.get_configuration_setting("app:color").value)
print("Prod color:", client.get_configuration_setting("app:color", label="prod").value)
print("All app:* keys:", sorted((s.key, s.label or "(no label)") for s in client.list_configuration_settings(key_filter="app:*")))

setting = client.get_configuration_setting("app:size")
client.set_read_only(setting)
try:
    client.set_configuration_setting(ConfigurationSetting(key="app:size", value="small"))
except Exception as e:
    print("Read-only setting refused:", type(e).__name__)
```

```bash
python 05_appconfig.py
```

Expected output:

```text
Endpoint: https://tutorial-config.azconfig.io
Default color: red
Prod color: blue
All app:* keys: [('app:color', '(no label)'), ('app:color', 'prod'), ('app:size', '(no label)')]
Read-only setting refused: ResourceReadOnlyError
```

The same key can hold different values under different **labels**, such as one
per environment. A read-only (locked) setting refuses changes until it is unlocked
with `set_read_only(setting, False)`.

## 10. Cosmos DB

The emulator serves Cosmos DB for NoSQL on port 8081, with the same well-known key as
Microsoft's Cosmos DB emulator.

Save as `06_cosmos.py`:

```python
from azure.cosmos import CosmosClient, PartitionKey, exceptions

KEY = "C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw=="
client = CosmosClient("https://localhost:8081/", credential=KEY)

db = client.create_database_if_not_exists("shop")
products = db.create_container_if_not_exists("products", PartitionKey("/category"))
for i, (name, cat, price) in enumerate([("Pen", "office", 2), ("Desk", "furniture", 150),
                                        ("Stapler", "office", 12), ("Chair", "furniture", 90)]):
    products.upsert_item({"id": str(i), "name": name, "category": cat, "price": price})

print("Pen:", products.read_item("0", partition_key="office")["name"])
try:
    products.read_item("0", partition_key="furniture")
except exceptions.CosmosResourceNotFoundError:
    print("Wrong partition key -> not found")

q = "SELECT c.category, COUNT(1) AS items, AVG(c.price) AS avgPrice FROM c GROUP BY c.category"
for row in products.query_items(q, enable_cross_partition_query=True):
    print("Group:", row)

cheap = products.query_items("SELECT VALUE c.name FROM c WHERE c.price < @max ORDER BY c.price",
                             parameters=[{"name": "@max", "value": 20}], enable_cross_partition_query=True)
print("Under 20:", list(cheap))

products.patch_item("1", "furniture", [{"op": "incr", "path": "/price", "value": 10}])
print("Desk price after patch:", products.read_item("1", "furniture")["price"])
```

```bash
python 06_cosmos.py
```

Expected output:

```text
Pen: Pen
Wrong partition key -> not found
Group: {'category': 'office', 'items': 2, 'avgPrice': 7}
Group: {'category': 'furniture', 'items': 2, 'avgPrice': 120}
Under 20: ['Pen', 'Stapler']
Desk price after patch: 160
```

Things to notice:

- Items live in **partitions**. Reading an item with the wrong partition key returns
  404, even though the id exists.
- Queries run on the emulator's full NoSQL query engine: `GROUP BY`, aggregates,
  parameters and `ORDER BY` all work.
- **Patch** changes a field in place (`incr` adds to a number).

Try it yourself: create a container with `default_ttl=5`, add an item, and read it
again after 6 seconds. The item has expired.

## 11. Service Bus

Service Bus clients send and receive over AMQP. The emulator speaks AMQP on its main
port (and on 5672, like Microsoft's Service Bus emulator). The connection string below
works for both the administration client and the messaging client.

Save as `07_servicebus.py`:

```python
from azure.servicebus import ServiceBusClient, ServiceBusMessage, ServiceBusSubQueue
from azure.servicebus.management import ServiceBusAdministrationClient, SqlRuleFilter

CS = ("Endpoint=sb://localhost:9298;SharedAccessKeyName=RootManageSharedAccessKey;"
      "SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;")

admin = ServiceBusAdministrationClient.from_connection_string(CS)
admin.create_queue("tasks", max_delivery_count=3)
admin.create_topic("events")
admin.create_subscription("events", "everything")
admin.create_subscription("events", "errors-only")
admin.delete_rule("events", "errors-only", "$Default")
admin.create_rule("events", "errors-only", "errors", filter=SqlRuleFilter("level = 'error'"))

client = ServiceBusClient.from_connection_string(CS)

with client.get_queue_sender("tasks") as sender:
    sender.send_messages([ServiceBusMessage("resize image"), ServiceBusMessage("send email")])

with client.get_queue_receiver("tasks", max_wait_time=2) as receiver:
    first, second = receiver.receive_messages(max_message_count=2, max_wait_time=5)
    print("Got:", str(first), "|", str(second))
    receiver.complete_message(first)
    receiver.dead_letter_message(second, reason="NoSmtpServer", error_description="Email is not configured")

with client.get_queue_receiver("tasks", sub_queue=ServiceBusSubQueue.DEAD_LETTER, max_wait_time=2) as dlq:
    for m in dlq.receive_messages(max_wait_time=3):
        print("Dead-lettered:", str(m), "reason:", m.dead_letter_reason)
        dlq.complete_message(m)

with client.get_topic_sender("events") as sender:
    sender.send_messages([ServiceBusMessage("disk almost full", application_properties={"level": "warning"}),
                          ServiceBusMessage("disk full", application_properties={"level": "error"})])

for sub in ["everything", "errors-only"]:
    with client.get_subscription_receiver("events", sub, max_wait_time=2) as receiver:
        got = receiver.receive_messages(max_message_count=10, max_wait_time=3)
        print(f"{sub}:", sorted(str(m) for m in got))
        for m in got:
            receiver.complete_message(m)
```

```bash
python 07_servicebus.py
```

Expected output:

```text
Got: resize image | send email
Dead-lettered: send email reason: NoSmtpServer
everything: ['disk almost full', 'disk full']
errors-only: ['disk full']
```

What happened:

- The administration client created a queue, a topic, and two subscriptions. The
  `errors-only` subscription replaces its default rule with an SQL filter on the
  `level` property.
- From the queue, one message was **completed** (removed) and one was
  **dead-lettered** with a reason. The dead-letter queue then delivered it with that
  reason.
- Every subscription of a topic gets its own copy of each message its rules accept.

Try it yourself:

- **Abandon:** call `receiver.abandon_message(m)` instead of completing. The message
  comes back with `delivery_count` one higher. After `max_delivery_count` (3 here)
  attempts, it moves to the dead-letter queue with reason `MaxDeliveryCountExceeded`.
- **Sessions:** create a queue with `requires_session=True`, send messages with
  `session_id="a"` and `"b"`, and receive with `session_id="b"`. Only `b` messages
  arrive, and `receiver.session.set_state(...)` stores state for that session.
- **Scheduling:** `sender.schedule_messages(msg, when)` holds a message until `when`.

## 12. Event Grid

Event Grid routes events from publishers to subscribers. Here you create a custom topic
whose subscription forwards only large orders to a Storage queue. You also subscribe
to the storage account's own events, so a blob upload lands in a second queue. Both
queues are in the storage account from chapter 5.

Save as `08_eventgrid.py`:

```python
import os, json, time, base64
from azure.identity import DefaultAzureCredential
from azure.core.credentials import AzureKeyCredential
from azure.mgmt.eventgrid import EventGridManagementClient
from azure.mgmt.storage import StorageManagementClient
from azure.eventgrid import EventGridPublisherClient, EventGridEvent
from azure.storage.queue import QueueClient
from azure.storage.blob import BlobServiceClient

cred = DefaultAzureCredential()
sub = os.environ["AZURE_SUBSCRIPTION_ID"]
grid = EventGridManagementClient(cred, sub)
account_id = StorageManagementClient(cred, sub).storage_accounts.get_properties("tutorial-rg", "tutorialstore").id

# Two queues in the storage account from chapter 5 receive the events.
for name in ["orders", "uploads"]:
    QueueClient("https://tutorialstore.queue.core.windows.net", name, credential=cred).create_queue()

# A custom topic, with a subscription that only takes large orders.
topic = grid.topics.begin_create_or_update("tutorial-rg", "tutorial-topic", {"location": "eastus"}).result()
print("Topic endpoint:", topic.endpoint)
grid.event_subscriptions.begin_create_or_update(topic.id, "big-orders", {"properties": {
    "destination": {"endpointType": "StorageQueue",
                    "properties": {"resourceId": account_id, "queueName": "orders"}},
    "filter": {"includedEventTypes": ["Order.Placed"],
               "advancedFilters": [{"operatorType": "NumberGreaterThan", "key": "data.total", "value": 100}]},
}}).result()

key = grid.topics.list_shared_access_keys("tutorial-rg", "tutorial-topic").key1
publisher = EventGridPublisherClient(topic.endpoint, AzureKeyCredential(key))
publisher.send([
    EventGridEvent(subject="/orders/1", event_type="Order.Placed", data={"total": 250}, data_version="1.0"),
    EventGridEvent(subject="/orders/2", event_type="Order.Placed", data={"total": 20}, data_version="1.0"),
    EventGridEvent(subject="/orders/1", event_type="Order.Shipped", data={"total": 250}, data_version="1.0"),
])

# A system topic on the storage account: blob uploads raise events.
grid.system_topics.begin_create_or_update("tutorial-rg", "tutorial-storage-events", {
    "location": "eastus", "properties": {"source": account_id, "topicType": "Microsoft.Storage.StorageAccounts"}}).result()
grid.system_topic_event_subscriptions.begin_create_or_update("tutorial-rg", "tutorial-storage-events", "new-blobs", {"properties": {
    "destination": {"endpointType": "StorageQueue", "properties": {"resourceId": account_id, "queueName": "uploads"}},
    "filter": {"includedEventTypes": ["Microsoft.Storage.BlobCreated"]},
}}).result()
BlobServiceClient("https://tutorialstore.blob.core.windows.net", credential=cred) \
    .get_container_client("docs").upload_blob("report.txt", b"quarterly numbers", overwrite=True)

time.sleep(2)  # delivery is asynchronous
for name in ["orders", "uploads"]:
    queue = QueueClient("https://tutorialstore.queue.core.windows.net", name, credential=cred)
    for msg in queue.receive_messages():
        event = json.loads(base64.b64decode(msg.content))
        print(f"{name}: {event['eventType']} {event['subject']}")
        queue.delete_message(msg)
```

```bash
python 08_eventgrid.py
```

Expected output:

```text
Topic endpoint: https://tutorial-topic.eastus-1.eventgrid.azure.net/api/events
orders: Order.Placed /orders/1
uploads: Microsoft.Storage.BlobCreated /blobServices/default/containers/docs/blobs/report.txt
```

What happened:

- Of the three events published, only one passed the subscription's filter: an
  `Order.Placed` event with `data.total` above 100.
- Event Grid delivered it into the `orders` queue as base64-encoded JSON, one event
  per message.
- Uploading `report.txt` made Blob Storage raise `Microsoft.Storage.BlobCreated`,
  which the system topic's subscription routed to the `uploads` queue.
- Delivery happens in the background, so the script waits briefly before reading.

Try it yourself:

- **Webhooks:** subscribe a local HTTP server with
  `"destination": {"endpointType": "WebHook", "properties": {"endpointUrl": "http://127.0.0.1:8000/events"}}`.
  When you create the subscription, Event Grid posts a `SubscriptionValidationEvent`.
  Your server must answer with `{"validationResponse": "<the validationCode>"}`, or
  the subscription is refused.
- **Retries and dead-lettering:** add `"retryPolicy": {"maxDeliveryAttempts": 1}` and a
  `deadLetterDestination` (a storage account and container), then make your webhook
  return 400. The event is written to the container as a JSON blob, with
  `deadLetterReason` and `lastDeliveryOutcome`. To shorten Event Grid's retry delays
  in tests, start the emulator with `EMULATOR_EVENTGRID_RETRY_SECONDS=1`.
- **Service Bus:** use `"endpointType": "ServiceBusQueue"` with the resource id of a
  queue in a namespace created through ARM.
- **Pull delivery:** create an Event Grid namespace, a namespace topic and a `Queue`
  subscription. Publish with `EventGridPublisherClient(endpoint, key, namespace_topic=...)`,
  then `receive`, `acknowledge`, `release` and `reject` with `EventGridConsumerClient`.

## 13. Deploy an ARM template

The emulator evaluates ARM templates: parameters, variables, functions, copy loops,
`dependsOn` and outputs. Bicep files work too, once compiled to JSON with
`az bicep build`.

Save the template as `09_template.json`:

```json
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "prefix": { "type": "string", "defaultValue": "logs" },
    "count": { "type": "int", "defaultValue": 2 }
  },
  "variables": {
    "suffix": "[uniqueString(resourceGroup().id)]"
  },
  "resources": [
    {
      "type": "Microsoft.Storage/storageAccounts",
      "apiVersion": "2023-01-01",
      "name": "[concat(parameters('prefix'), copyIndex(), variables('suffix'))]",
      "location": "[resourceGroup().location]",
      "sku": { "name": "Standard_LRS" },
      "kind": "StorageV2",
      "copy": { "name": "accounts", "count": "[parameters('count')]" }
    },
    {
      "type": "Microsoft.Network/virtualNetworks",
      "apiVersion": "2023-04-01",
      "name": "tutorial-vnet",
      "location": "[resourceGroup().location]",
      "dependsOn": [ "accounts" ],
      "properties": { "addressSpace": { "addressPrefixes": [ "10.10.0.0/16" ] } }
    }
  ],
  "outputs": {
    "firstAccount": { "type": "string", "value": "[concat(parameters('prefix'), '0', variables('suffix'))]" },
    "vnetPrefixes": { "type": "array", "value": "[reference('tutorial-vnet').addressSpace.addressPrefixes]" }
  }
}
```

Save the deployment script as `09_deploy.py`:

```python
import os, json
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.resource.deployments import DeploymentsMgmtClient

cred = DefaultAzureCredential()
sub = os.environ["AZURE_SUBSCRIPTION_ID"]
template = json.load(open("09_template.json"))

deployment = DeploymentsMgmtClient(cred, sub).deployments.begin_create_or_update(
    "tutorial-rg", "tutorial-deployment",
    {"properties": {"mode": "Incremental", "template": template, "parameters": {"count": {"value": 3}}}},
).result()
print("State:", deployment.properties.provisioning_state)
print("Outputs:", {k: v["value"] for k, v in deployment.properties.outputs.items()})

names = sorted(r.name for r in ResourceManagementClient(cred, sub).resources.list_by_resource_group("tutorial-rg"))
print("Resources now:", names)
```

```bash
python 09_deploy.py
```

Expected output (the generated suffix differs):

```text
State: ProvisioningState.SUCCEEDED
Outputs: {'firstAccount': 'logs0dsafs56o3d4ny', 'vnetPrefixes': ['10.10.0.0/16']}
Resources now: ['logs0dsafs56o3d4ny', 'logs1dsafs56o3d4ny', 'logs2dsafs56o3d4ny', 'tutorial-config', 'tutorial-storage-events', 'tutorial-topic', 'tutorial-vault', 'tutorial-vnet', 'tutorialstore']
```

What happened:

- The `count` parameter (3) overrode the default (2), so the copy loop created three
  storage accounts.
- `uniqueString(resourceGroup().id)` produced a stable suffix, the same way Azure
  does for the same resource group.
- The virtual network waited for the storage accounts (`dependsOn`), and
  `reference()` read its address space back into the outputs.
- The virtual network is a generic ARM resource: the emulator stores and returns it
  like any of the 5,000+ resource types it knows, even though no network is emulated.

## 14. Reset, configure and control the emulator

### Admin endpoints

| Request | What it does |
|---|---|
| `GET /__admin/health` | 200 when the emulator is serving |
| `GET /__admin/info` | Endpoints, credentials, connection strings for every service, and ports |
| `GET /__admin/ca.pem` | The CA certificate, to install in other tools |
| `GET /__admin/stats` | Local usage counts per service |
| `POST /__admin/reset` | Deletes everything, without a restart |
| `GET /__admin/console` | The request console, a Postman-style page for sending requests |

For example, to start the tutorial over:

```bash
curl -s --cacert "$REQUESTS_CA_BUNDLE" -X POST https://127.0.0.1:9298/__admin/reset
```

All state is held in memory, so a restart also clears everything.

### Request console

To send requests without writing code, open
<http://127.0.0.1:9298/__admin/console> in a browser:

1. On the left, open **ARM** and select **Create all demo resources**, then press
   **Run**. The console creates a resource group, a storage account, a key vault, an
   App Configuration store, a Cosmos DB account, a Service Bus namespace and two
   Event Grid resources, and shows the status of each step.
2. Open any other folder, such as **Key Vault**. Select **Set secret** and press
   **Send** (or Ctrl+Enter). The response appears below, with its status, time and
   headers.
3. Edit the method, URL, headers or body, then **Save**, or **Save as** a new request.

With **Auth** set to Auto, the console adds the credential each service expects, so
the requests need no token. **Environment** holds the names the samples use
(`{{storage}}`, `{{vault}}` and so on). Some requests save values for the next one
on their **Extract** tab, for example the pop receipt from a queue message.
**Copy as curl** turns any request into a command for your terminal.

The console sends every request through the emulator itself, so URLs with real
Azure host names work without a proxy. A URL for any other host is refused.

### Command-line options

| Option | Effect |
|---|---|
| `-p, --port <port>` | Main port. `0` picks a free one. Default 9298 |
| `-b, --bind <ip>` | Address to listen on. Default 127.0.0.1 |
| `-a, --auth on\|off` | `off` accepts any credential, which helps when you debug auth problems |
| `--compat on\|off` | The Azurite, Cosmos DB and AMQP ports. Default on |
| `--idle-timeout <seconds>` | Exit after this long without a request, which suits CI |
| `-t, --telemetry on\|off` | Local usage statistics. Never sent anywhere |

The same settings can go in `~/.azure/emulator/config.toml`:

```toml
[server]
port = 9298
bind = "127.0.0.1"
auth = true
compat_ports = true

[telemetry]
enabled = false
```

Environment variables override the file: `EMULATOR_DATA_PORT`,
`EMULATOR_BIND_ADDRESS`, `EMULATOR_COMPAT_PORTS` and `EMULATOR_TELEMETRY`.
`EMULATOR_CONFIG` points at another config file, and `EMULATOR_HOME` moves the whole
home folder (CA, credentials, statistics).

### Running two emulators

Give each one its own port, and keep compatibility ports for one of them at most:

```bash
./target/release/azure-emulator -p 9400 --compat off
```

Its credentials are written to `~/.azure/emulator/9400/emulator_credentials`.

## 15. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `CERTIFICATE_VERIFY_FAILED` or `SSL: certificate verify failed` | The tool doesn't trust the emulator's CA. Load the credentials file (it sets `REQUESTS_CA_BUNDLE` and `SSL_CERT_FILE`), or pass `~/.azure/emulator/ca.pem` to the tool. |
| `ClientAuthenticationError` or `invalid_client` after a restart | The client secret changes on every start. Load the credentials file again. |
| Calls go to real Azure, or fail to resolve `*.azure.net` | `HTTPS_PROXY` isn't set in this shell (chapter 2). |
| Calls to `127.0.0.1` or `localhost` fail with a proxy error | Add them to `NO_PROXY`. |
| `Address already in use` | Another program holds port 9298. Start with `-p <other>` or `-p 0`. |
| A compatibility port is missing from the banner | Something else (often Azurite or a Cosmos DB emulator) holds it. Stop that program, or use the main port. |
| `NoRegisteredProviderFound` | The API version or resource type doesn't exist in Azure either. The error lists the valid versions. |
| `501 NotImplemented` on an ARM action | The emulator stores that resource type but doesn't implement the action. See the README's Known gaps. |
| Hard to tell whether an auth failure is real | Restart with `--auth off`. If the call then works, the problem is the credential. |

## 16. Where to go next

- Point your own application at the emulator: load the credentials file, set
  `HTTPS_PROXY` and `NO_PROXY`, and run it unchanged.
- Read the [README](../README.md) for the full list of emulated features and known
  gaps.
- Call `GET /__admin/info` for ready-made connection strings for every service.
