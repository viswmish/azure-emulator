# SPDX-License-Identifier: CC0-1.0
"""Cosmos DB through ARM: account, keys, database and container, data plane with
the ARM keys, read-only keys, connection strings, key regeneration, delete."""
import os
from _emulator import load_credentials, proxy_on
from _check import check, run, finish
load_credentials()
proxy_on()
import warnings; warnings.filterwarnings("ignore")
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.cosmosdb import CosmosDBManagementClient
from azure.cosmos import CosmosClient

cred = DefaultAzureCredential()
sub = os.environ["AZURE_SUBSCRIPTION_ID"]
ResourceManagementClient(cred, sub).resource_groups.create_or_update("rgc", {"location": "eastus"})
m = CosmosDBManagementClient(cred, sub)


def scenario():
    a = m.database_accounts.begin_create_or_update("rgc", "mycosmos", {"location": "eastus", "properties": {"locations": [{"locationName": "eastus"}], "databaseAccountOfferType": "Standard"}}).result()
    check("account endpoint", a.document_endpoint == "https://mycosmos.documents.azure.com/", a.document_endpoint)
    k = m.database_accounts.list_keys("rgc", "mycosmos")
    check("keys", bool(k.primary_master_key) and bool(k.secondary_master_key))
    m.sql_resources.begin_create_update_sql_database("rgc", "mycosmos", "armdb", {"properties": {"resource": {"id": "armdb"}, "options": {"throughput": 400}}}).result()
    m.sql_resources.begin_create_update_sql_container("rgc", "mycosmos", "armdb", "armc", {"properties": {"resource": {"id": "armc", "partitionKey": {"paths": ["/pk"], "kind": "Hash"}}}}).result()
    check("container through ARM", [x.name for x in m.sql_resources.list_sql_containers("rgc", "mycosmos", "armdb")] == ["armc"])
    co = CosmosClient(a.document_endpoint, credential=k.primary_master_key).get_database_client("armdb").get_container_client("armc")
    check("partition key from ARM", co.read()["partitionKey"]["paths"] == ["/pk"])
    co.create_item({"id": "1", "pk": "a"})
    check("data plane with ARM key", co.read_item("1", "a")["id"] == "1")
    ro = m.database_accounts.list_read_only_keys("rgc", "mycosmos").primary_readonly_master_key
    cr = CosmosClient(a.document_endpoint, credential=ro).get_database_client("armdb").get_container_client("armc")
    check("read-only key reads", cr.read_item("1", "a")["id"] == "1")
    try:
        cr.create_item({"id": "2", "pk": "a"})
        check("read-only key cannot write", False)
    except Exception:
        check("read-only key cannot write", True)
    cs = m.database_accounts.list_connection_strings("rgc", "mycosmos").connection_strings[0].connection_string
    check("connection string", CosmosClient.from_connection_string(cs).get_database_client("armdb").get_container_client("armc").read_item("1", "a")["id"] == "1")
    m.database_accounts.begin_regenerate_key("rgc", "mycosmos", {"keyKind": "primary"}).result()
    try:
        CosmosClient(a.document_endpoint, credential=k.primary_master_key).get_database_client("armdb").read()
        check("old key rejected after regenerate", False)
    except Exception:
        check("old key rejected after regenerate", True)
    m.sql_resources.begin_delete_sql_container("rgc", "mycosmos", "armdb", "armc").result()
    k2 = m.database_accounts.list_keys("rgc", "mycosmos").primary_master_key
    check("container deleted", list(CosmosClient(a.document_endpoint, credential=k2).get_database_client("armdb").list_containers()) == [])
    m.database_accounts.begin_delete("rgc", "mycosmos").result()
    check("account deleted", "mycosmos" not in [x.name for x in m.database_accounts.list()])


run("cosmos arm", scenario)
finish()
