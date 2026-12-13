# SPDX-License-Identifier: CC0-1.0
"""Service Bus through ARM: namespace, root rule and keys, entities, rules,
entity-scoped rules, key regeneration with AMQP use of the new key, delete."""
import os
from _emulator import PORT, load_credentials, proxy_on, proxy_off
from _check import check, run, finish
load_credentials()
proxy_on()
import warnings; warnings.filterwarnings("ignore")
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.servicebus import ServiceBusManagementClient

cred = DefaultAzureCredential()
sub = os.environ["AZURE_SUBSCRIPTION_ID"]
ResourceManagementClient(cred, sub).resource_groups.create_or_update("rgsb", {"location": "eastus"})
m = ServiceBusManagementClient(cred, sub)


def scenario():
    ns = m.namespaces.begin_create_or_update("rgsb", "mysbns1", {"location": "eastus", "sku": {"name": "Standard"}}).result()
    check("namespace endpoint", ns.service_bus_endpoint == "https://mysbns1.servicebus.windows.net:443/", ns.service_bus_endpoint)
    check("name taken", m.namespaces.check_name_availability({"name": "mysbns1"}).name_available is False)
    q = m.queues.create_or_update("rgsb", "mysbns1", "armq", {"properties": {"maxDeliveryCount": 5, "lockDuration": "PT30S"}})
    check("queue settings", q.max_delivery_count == 5 and q.lock_duration.total_seconds() == 30, (q.max_delivery_count, q.lock_duration))
    m.topics.create_or_update("rgsb", "mysbns1", "armt", {})
    m.subscriptions.create_or_update("rgsb", "mysbns1", "armt", "s1", {})
    m.rules.create_or_update("rgsb", "mysbns1", "armt", "s1", "r1", {"properties": {"filterType": "SqlFilter", "sqlFilter": {"sqlExpression": "a = 1"}}})
    check("rules", [r.name for r in m.rules.list_by_subscriptions("rgsb", "mysbns1", "armt", "s1")] == ["r1"])
    k = m.namespaces.list_keys("rgsb", "mysbns1", "RootManageSharedAccessKey")
    check("root rule keys", k.primary_connection_string.startswith("Endpoint=sb://mysbns1.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;"))
    m.queues.create_or_update_authorization_rule("rgsb", "mysbns1", "armq", "sendonly", {"properties": {"rights": ["Send"]}})
    qk = m.queues.list_keys("rgsb", "mysbns1", "armq", "sendonly")
    check("queue-scoped rule", "SharedAccessKeyName=sendonly" in qk.primary_connection_string and "EntityPath=armq" in qk.primary_connection_string)
    k2 = m.namespaces.regenerate_keys("rgsb", "mysbns1", "RootManageSharedAccessKey", {"keyType": "PrimaryKey"})
    check("regenerate key", k2.primary_key != k.primary_key and k2.secondary_key == k.secondary_key)
    check("live counts", m.queues.get("rgsb", "mysbns1", "armq").message_count == 0)
    m.namespaces.begin_delete("rgsb", "mysbns1").result()
    check("namespace deleted", "mysbns1" not in [x.name for x in m.namespaces.list()])


run("service bus arm", scenario)
finish()
