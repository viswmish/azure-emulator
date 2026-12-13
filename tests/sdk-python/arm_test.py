# SPDX-License-Identifier: CC0-1.0
"""ARM: resource groups, a storage account, a template deployment (copy loop,
dependsOn, nested child, outputs), a failing deployment, cascade delete."""
import json
import os
from _emulator import load_credentials, proxy_on
from _check import check, run, finish
load_credentials()
proxy_on()
import warnings; warnings.filterwarnings("ignore")
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.resource.deployments import DeploymentsMgmtClient

cred = DefaultAzureCredential()
sub = os.environ["AZURE_SUBSCRIPTION_ID"]
rm = ResourceManagementClient(cred, sub)
st = StorageManagementClient(cred, sub)
dm = DeploymentsMgmtClient(cred, sub)

TEMPLATE = {
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "parameters": {"prefix": {"type": "string", "defaultValue": "st"}, "count": {"type": "int", "defaultValue": 2}},
    "variables": {"loc": "[resourceGroup().location]", "uniq": "[uniqueString(resourceGroup().id)]"},
    "resources": [
        {"type": "Microsoft.Storage/storageAccounts", "apiVersion": "2023-01-01", "name": "[concat(parameters('prefix'), copyIndex(), variables('uniq'))]",
         "location": "[variables('loc')]", "sku": {"name": "Standard_LRS"}, "kind": "StorageV2", "copy": {"name": "stloop", "count": "[parameters('count')]"}},
        {"type": "Microsoft.Network/virtualNetworks", "apiVersion": "2023-04-01", "name": "vnet1", "location": "[variables('loc')]",
         "properties": {"addressSpace": {"addressPrefixes": ["10.0.0.0/16"]}}, "dependsOn": ["stloop"],
         "resources": [{"type": "subnets", "apiVersion": "2023-04-01", "name": "sub1", "properties": {"addressPrefix": "10.0.0.0/24"}, "dependsOn": ["vnet1"]}]},
    ],
    "outputs": {"uniq": {"type": "string", "value": "[variables('uniq')]"},
                "prefixes": {"type": "array", "value": "[reference('vnet1').addressSpace.addressPrefixes]"}},
}


def resources():
    rg = rm.resource_groups.create_or_update("rg1", {"location": "eastus", "tags": {"a": "b"}})
    check("resource group", rg.name == "rg1" and rg.location == "eastus" and rg.tags == {"a": "b"}, rg)
    check("list groups", "rg1" in [r.name for r in rm.resource_groups.list()])
    a = st.storage_accounts.begin_create("rg1", "acct1", {"location": "eastus", "sku": {"name": "Standard_LRS"}, "kind": "StorageV2"}).result()
    check("storage account", a.provisioning_state == "Succeeded" and a.primary_endpoints.blob == "https://acct1.blob.core.windows.net/", a.primary_endpoints)
    check("list accounts", [x.name for x in st.storage_accounts.list_by_resource_group("rg1")] == ["acct1"])
    c = st.blob_containers.create("rg1", "acct1", "cont1", {})
    check("container child", c.id.endswith("/storageAccounts/acct1/blobServices/default/containers/cont1"), c.id)


def deployment():
    d = dm.deployments.begin_create_or_update("rg1", "dep1", {"properties": {"mode": "Incremental", "template": TEMPLATE, "parameters": {"count": {"value": 3}}}}).result()
    out = d.properties.outputs
    check("deployment succeeded", d.properties.provisioning_state == "Succeeded", d.properties.error)
    check("outputs", out["prefixes"]["value"] == ["10.0.0.0/16"] and len(out["uniq"]["value"]) == 13, json.dumps(out))
    names = sorted(r.name for r in rm.resources.list_by_resource_group("rg1"))
    u = out["uniq"]["value"]
    check("copy loop + dependsOn", names == sorted(["acct1", f"st0{u}", f"st1{u}", f"st2{u}", "vnet1"]), names)
    check("operations recorded", len(list(dm.deployment_operations.list("rg1", "dep1"))) >= 4)
    bad = dm.deployments.begin_create_or_update("rg1", "dep2", {"properties": {"mode": "Incremental", "template": {
        "$schema": "x", "contentVersion": "1.0.0.0",
        "resources": [{"type": "Microsoft.Storage/storageAccounts", "apiVersion": "1999-01-01", "name": "x", "location": "eastus"}]}}})
    try:
        state = bad.result().properties.provisioning_state
    except Exception:
        state = "Failed"
    check("invalid API version fails the deployment", state == "Failed", state)


def cascade():
    rm.resource_groups.begin_delete("rg1").result()
    check("cascade delete", "rg1" not in [r.name for r in rm.resource_groups.list()])
    try:
        st.storage_accounts.get_properties("rg1", "acct1")
        check("children gone", False)
    except Exception:
        check("children gone", True)


run("resources", resources)
run("deployment", deployment)
run("cascade", cascade)
finish()
