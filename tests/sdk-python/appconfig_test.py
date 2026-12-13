import sys
import os, time, datetime, traceback
from _emulator import PORT, MAIN, HOME, load_credentials, proxy_on, proxy_off
load_credentials()
from azure.appconfiguration import (AzureAppConfigurationClient, ConfigurationSetting, FeatureFlagConfigurationSetting,
    SecretReferenceConfigurationSetting, ConfigurationSettingsFilter, SnapshotComposition, SnapshotStatus)
from azure.core.exceptions import ResourceNotFoundError, ResourceModifiedError, ResourceExistsError, HttpResponseError
from azure.core import MatchConditions
fails=0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ")+name, "" if cond else extra)
    if not cond: fails+=1
def run(name, fn):
    global fails
    try: fn()
    except Exception as e:
        fails+=1; print("FAIL", name, type(e).__name__, str(e)[:400]); traceback.print_exc(limit=4)

CS=f"Endpoint=https://127.0.0.1:{PORT};Id=emulator-key;Secret=ZW11bGF0b3Itc2VjcmV0LWZvci1hcHAtY29uZmlndXJhdGlvbg=="

def kv(c):
    s=c.add_configuration_setting(ConfigurationSetting(key="app/color", value="red", label="prod", tags={"t":"1"}, content_type="text/plain"))
    check("add", s.value=="red" and s.label=="prod" and s.etag)
    try: c.add_configuration_setting(ConfigurationSetting(key="app/color", value="x", label="prod")); check("add dup", False)
    except ResourceExistsError: check("add dup", True)
    c.set_configuration_setting(ConfigurationSetting(key="app/color", value="blue"))
    check("get null label", c.get_configuration_setting("app/color").value=="blue")
    check("get label", c.get_configuration_setting("app/color", label="prod").value=="red")
    got=c.get_configuration_setting("app/color", label="prod")
    check("if-none-match", c.get_configuration_setting("app/color", label="prod", etag=got.etag, match_condition=MatchConditions.IfModified) is None)
    got.value="green"
    c.set_configuration_setting(got, match_condition=MatchConditions.IfNotModified)
    try: c.set_configuration_setting(got, match_condition=MatchConditions.IfNotModified); check("stale etag", False)
    except ResourceModifiedError: check("stale etag", True)
    for i in range(150): c.set_configuration_setting(ConfigurationSetting(key=f"bulk/{i:03}", value=str(i)))
    check("paging", len(list(c.list_configuration_settings(key_filter="bulk/*")))==150)
    check("label filter", [x.key for x in c.list_configuration_settings(label_filter="prod")]==["app/color"])
    check("null label filter", len(list(c.list_configuration_settings(key_filter="app/*", label_filter="\0")))==1)
    check("tag filter", [x.key for x in c.list_configuration_settings(tags_filter=["t=1"])]==["app/color"])
    check("select", all(x.value is None for x in c.list_configuration_settings(key_filter="app/*", fields=["key","label"])))
    check("labels", sorted(str(l.name) for l in c.list_labels())==["None","prod"])
    c.set_read_only(c.get_configuration_setting("app/color"))
    try: c.set_configuration_setting(ConfigurationSetting(key="app/color", value="x")); check("locked", False)
    except HttpResponseError as e: check("locked", e.status_code==409)
    c.set_read_only(c.get_configuration_setting("app/color"), False)
    t=datetime.datetime.now(datetime.timezone.utc); time.sleep(1.1)
    c.set_configuration_setting(ConfigurationSetting(key="app/color", value="later"))
    old=list(c.list_configuration_settings(key_filter="app/color", label_filter="\0", accept_datetime=t))
    check("accept-datetime", old and old[0].value=="blue", [o.value for o in old])
    revs=list(c.list_revisions(key_filter="app/color", label_filter="\0"))
    check("revisions", [r.value for r in revs][:2]==["later","blue"] and len(revs)>=4, [r.value for r in revs])
    d=c.delete_configuration_setting("app/color", label="prod"); check("delete", d.value=="green")
    check("delete missing", c.delete_configuration_setting("nope") is None)
    try: c.get_configuration_setting("app/color", label="prod"); check("gone", False)
    except ResourceNotFoundError: check("gone", True)
    ff=FeatureFlagConfigurationSetting("beta", enabled=True, filters=[{"name":"Microsoft.Percentage","parameters":{"Value":50}}])
    c.set_configuration_setting(ff)
    back=c.get_configuration_setting(".appconfig.featureflag/beta")
    check("feature flag", isinstance(back, FeatureFlagConfigurationSetting) and back.enabled)
    c.set_configuration_setting(SecretReferenceConfigurationSetting("dbpass", secret_id="https://v.vault.azure.net/secrets/db"))
    check("kv reference", isinstance(c.get_configuration_setting("dbpass"), SecretReferenceConfigurationSetting))

def snapshots(c):
    p=c.begin_create_snapshot("snap1", [ConfigurationSettingsFilter(key="bulk/00*")], composition_type=SnapshotComposition.KEY, retention_period=3600)
    s=p.result(); check("snapshot", s.name=="snap1" and s.status=="ready" and s.items_count==10, s)
    check("snapshot items", len(list(c.list_configuration_settings(snapshot_name="snap1")))==10)
    c.set_configuration_setting(ConfigurationSetting(key="bulk/000", value="changed"))
    check("snapshot immutable", [x.value for x in c.list_configuration_settings(snapshot_name="snap1")][0]=="0")
    a=c.archive_snapshot("snap1"); check("archive", a.status=="archived" and a.expires)
    r=c.recover_snapshot("snap1"); check("recover", r.status=="ready")
    check("list snapshots", [x.name for x in c.list_snapshots()]==["snap1"])
    try: c.begin_create_snapshot("snap1", [ConfigurationSettingsFilter(key="*")]).result(); check("snap dup", False)
    except HttpResponseError as e: check("snap dup", e.status_code==409)

def readonly_and_aad():
    from azure.identity import DefaultAzureCredential
    os.environ["HTTPS_PROXY"]=f"http://127.0.0.1:{PORT}"; os.environ["NO_PROXY"]="127.0.0.1,localhost"
    from azure.mgmt.resource.resources import ResourceManagementClient
    from azure.mgmt.appconfiguration import AppConfigurationManagementClient
    cred=DefaultAzureCredential(); sub=os.environ["AZURE_SUBSCRIPTION_ID"]
    ResourceManagementClient(cred, sub).resource_groups.create_or_update("acrg", {"location":"eastus"})
    m=AppConfigurationManagementClient(cred, sub)
    st=m.configuration_stores.begin_create("acrg","mystore1",{"location":"eastus","sku":{"name":"standard"}}).result()
    check("store endpoint", st.endpoint=="https://mystore1.azconfig.io", st.endpoint)
    keys=list(m.configuration_stores.list_keys("acrg","mystore1"))
    check("keys", len(keys)==4 and sum(k.read_only for k in keys)==2)
    rw=next(k for k in keys if not k.read_only); ro=next(k for k in keys if k.read_only)
    c=AzureAppConfigurationClient.from_connection_string(rw.connection_string)
    c.set_configuration_setting(ConfigurationSetting(key="k", value="v"))
    r=AzureAppConfigurationClient.from_connection_string(ro.connection_string)
    check("ro read", r.get_configuration_setting("k").value=="v")
    try: r.set_configuration_setting(ConfigurationSetting(key="k", value="x")); check("ro write", False)
    except HttpResponseError as e: check("ro write", e.status_code==403)
    a=AzureAppConfigurationClient("https://mystore1.azconfig.io", cred)
    check("aad", a.get_configuration_setting("k").value=="v")
    m.key_values.create_or_update("acrg","mystore1","fromarm$lbl",{"value":"armv"})
    check("arm kv", c.get_configuration_setting("fromarm", label="lbl").value=="armv")
    nk=m.configuration_stores.regenerate_key("acrg","mystore1",{"id":rw.id})
    try: c.get_configuration_setting("k"); check("regenerated key", False)
    except HttpResponseError as e: check("regenerated key", e.status_code==401)
    check("new key", AzureAppConfigurationClient.from_connection_string(nk.connection_string).get_configuration_setting("k").value=="v")

c=AzureAppConfigurationClient.from_connection_string(CS)
run("kv", lambda: kv(c)); run("snapshots", lambda: snapshots(c)); run("rp", readonly_and_aad)
print("FAILS", fails)
sys.exit(1 if fails else 0)
