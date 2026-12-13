import os, sys, time, json, base64, threading, traceback, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from _emulator import PORT, MAIN, HOME, load_credentials, proxy_on, proxy_off
load_credentials()
proxy_on()
import warnings; warnings.filterwarnings("ignore")
from azure.identity import DefaultAzureCredential
from azure.core.credentials import AzureKeyCredential
from azure.core.exceptions import HttpResponseError, ClientAuthenticationError
from azure.core.messaging import CloudEvent
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.eventgrid import EventGridManagementClient
from azure.mgmt.servicebus import ServiceBusManagementClient
from azure.eventgrid import EventGridPublisherClient, EventGridEvent, EventGridConsumerClient
from azure.storage.queue import QueueServiceClient
from azure.storage.blob import BlobServiceClient
from azure.servicebus import ServiceBusClient

fails=0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ")+name, "" if cond else extra, flush=True)
    if not cond: fails+=1
def run(name, fn):
    global fails
    try: fn()
    except Exception as e:
        fails+=1; print("FAIL", name, type(e).__name__, str(e)[:600], flush=True); traceback.print_exc(limit=4)
def wait_for(pred, timeout=8):
    end=time.time()+timeout
    while time.time()<end:
        v=pred()
        if v: return v
        time.sleep(0.2)
    return pred()

# A local webhook receiver: /ok accepts, /bad answers 400, /novalidate fails the handshake.
received={}
class Hook(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_OPTIONS(self):
        self.send_response(200); self.send_header("WebHook-Allowed-Origin", self.headers.get("WebHook-Request-Origin","")); self.end_headers()
    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers.get("content-length",0))) or b"null")
        if self.headers.get("aeg-event-type")=="SubscriptionValidation":
            if self.path.startswith("/novalidate"):
                self.send_response(200); self.end_headers(); return
            self.send_response(200); self.send_header("content-type","application/json"); self.end_headers()
            self.wfile.write(json.dumps({"validationResponse": body[0]["data"]["validationCode"]}).encode()); return
        received.setdefault(self.path, []).append({"body": body, "headers": dict(self.headers)})
        self.send_response(400 if self.path.startswith("/bad") else 200); self.end_headers()
srv=ThreadingHTTPServer(("127.0.0.1",0), Hook); threading.Thread(target=srv.serve_forever, daemon=True).start()
HOOK=f"http://127.0.0.1:{srv.server_address[1]}"

cred=DefaultAzureCredential(); sub=os.environ["AZURE_SUBSCRIPTION_ID"]; RG="egrg"
rm=ResourceManagementClient(cred, sub); rm.resource_groups.create_or_update(RG, {"location":"eastus"})
sm=StorageManagementClient(cred, sub); eg=EventGridManagementClient(cred, sub); sbm=ServiceBusManagementClient(cred, sub)
acct=sm.storage_accounts.begin_create(RG,"egstore1",{"location":"eastus","sku":{"name":"Standard_LRS"},"kind":"StorageV2"}).result()
ACCT_ID=acct.id
qs=QueueServiceClient("https://egstore1.queue.core.windows.net", credential=cred)
for q in ["events","blobevents"]: qs.create_queue(q)
bs=BlobServiceClient("https://egstore1.blob.core.windows.net", credential=cred); bs.create_container("deadletters"); bs.create_container("uploads")
ns=sbm.namespaces.begin_create_or_update(RG,"egsbns01",{"location":"eastus","sku":{"name":"Standard"}}).result()
sbq=sbm.queues.create_or_update(RG,"egsbns01","fromgrid",{})
SBKEY=sbm.namespaces.list_keys(RG,"egsbns01","RootManageSharedAccessKey").primary_key

def sub_put(scope_kind, scope, name, props):
    if scope_kind=="topic": return eg.event_subscriptions.begin_create_or_update(scope, name, {"properties": props} ).result()
def es(scope_id, name, props):
    return eg.event_subscriptions.begin_create_or_update(scope_id, name, {"properties": props}).result()

T={}
def arm():
    t=eg.topics.begin_create_or_update(RG,"topic1",{"location":"eastus"}).result()
    check("topic endpoint", t.endpoint=="https://topic1.eastus-1.eventgrid.azure.net/api/events", t.endpoint)
    T["topic1"]=t; T["key"]=eg.topics.list_shared_access_keys(RG,"topic1").key1
    check("topic keys", bool(T["key"]))
    T["cetopic1"]=eg.topics.begin_create_or_update(RG,"cetopic1",{"location":"eastus","properties":{"inputSchema":"CloudEventSchemaV1_0"}}).result()
    check("ce topic schema", T["cetopic1"].input_schema=="CloudEventSchemaV1_0")
    T["domain1"]=eg.domains.begin_create_or_update(RG,"domain1",{"location":"eastus"}).result()
    eg.domain_topics.begin_create_or_update(RG,"domain1","dtopic1").result()
    old=T["key"]; eg.topics.begin_regenerate_key(RG,"topic1",{"keyName":"key1"}).result(); T["key"]=eg.topics.list_shared_access_keys(RG,"topic1").key1
    check("regenerate key", T["key"]!=old)
run("arm", arm)

def subscriptions():
    t1=T["topic1"].id
    w=es(t1,"webhook1",{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":HOOK+"/ok?secret=1"}},
        "filter":{"includedEventTypes":["Order.Created"],"advancedFilters":[{"operatorType":"NumberGreaterThan","key":"data.total","value":100}]}})
    check("webhook sub", w.provisioning_state=="Succeeded" and w.destination.endpoint_base_url==HOOK+"/ok" and getattr(w.destination,"endpoint_url",None) is None, w.destination)
    check("full url", eg.event_subscriptions.get_full_url(t1,"webhook1").endpoint_url==HOOK+"/ok?secret=1")
    es(t1,"queue1",{"destination":{"endpointType":"StorageQueue","properties":{"resourceId":ACCT_ID,"queueName":"events"}}})
    es(t1,"sbqueue1",{"destination":{"endpointType":"ServiceBusQueue","properties":{"resourceId":sbq.id}}})
    es(t1,"deadlet1",{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":HOOK+"/bad"}},"retryPolicy":{"maxDeliveryAttempts":1,"eventTimeToLiveInMinutes":10},
        "deadLetterDestination":{"endpointType":"StorageBlob","properties":{"resourceId":ACCT_ID,"blobContainerName":"deadletters"}}})
    try: es(t1,"novalid1",{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":HOOK+"/novalidate"}}}); check("handshake enforced", False)
    except HttpResponseError as e: check("handshake enforced", "validation" in str(e).lower(), str(e)[:200])
    try: es(t1,"eventhub1",{"destination":{"endpointType":"EventHub","properties":{"resourceId":"x"}}}); check("unsupported destination", False)
    except HttpResponseError: check("unsupported destination", True)
    es(T["cetopic1"].id,"cewebhook1",{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":HOOK+"/ce"}},"eventDeliverySchema":"CloudEventSchemaV1_0"})
    eg.domain_topic_event_subscriptions.begin_create_or_update(RG,"domain1","dtopic1","domwebhook1",{"properties":{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":HOOK+"/domain"}}}}).result()
    eg.system_topics.begin_create_or_update(RG,"systopic1",{"location":"eastus","properties":{"source":ACCT_ID,"topicType":"Microsoft.Storage.StorageAccounts"}}).result()
    eg.system_topic_event_subscriptions.begin_create_or_update(RG,"systopic1","blobsub1",{"properties":{"destination":{"endpointType":"StorageQueue","properties":{"resourceId":ACCT_ID,"queueName":"blobevents"}},
        "filter":{"includedEventTypes":["Microsoft.Storage.BlobCreated"],"subjectBeginsWith":"/blobServices/default/containers/uploads/"}}}).result()
    check("list subs", sorted(s.name for s in eg.event_subscriptions.list_by_resource(RG,"Microsoft.EventGrid","topics","topic1"))==["deadlet1","queue1","sbqueue1","webhook1"], "listed")
run("subscriptions", subscriptions)

def publish():
    c=EventGridPublisherClient(T["topic1"].endpoint, AzureKeyCredential(T["key"]))
    now=datetime.datetime.now(datetime.timezone.utc)
    c.send([EventGridEvent(subject="/orders/1", event_type="Order.Created", data={"total":150}, data_version="1.0"),
            EventGridEvent(subject="/orders/2", event_type="Order.Created", data={"total":50}, data_version="1.0"),
            EventGridEvent(subject="/orders/1", event_type="Order.Shipped", data={"total":150}, data_version="1.0")])
    got=wait_for(lambda: received.get("/ok?secret=1"))
    check("webhook filtered delivery", got and len(got)==1 and got[0]["body"][0]["data"]["total"]==150 and got[0]["body"][0]["topic"]==T["topic1"].id and got[0]["headers"].get("aeg-subscription-name")=="WEBHOOK1", got)
    q=qs.get_queue_client("events")
    msgs=wait_for(lambda: list(q.peek_messages(max_messages=10)) if len(list(q.peek_messages(max_messages=10)))>=3 else None)
    evs=[json.loads(base64.b64decode(m.content)) for m in (msgs or [])]
    check("storage queue delivery", len(evs)==3 and {e["eventType"] for e in evs}=={"Order.Created","Order.Shipped"}, evs)
    with ServiceBusClient.from_connection_string(f"Endpoint=sb://localhost:{PORT};SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey={SBKEY};UseDevelopmentEmulator=true") as sbc:
        pass
    sbc=ServiceBusClient.from_connection_string(f"Endpoint=sb://egsbns01.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey={SBKEY}", custom_endpoint_address=None)
    def sb_count():
        rp=sbm.queues.get(RG,"egsbns01","fromgrid"); return rp.message_count if rp.message_count>=3 else None
    check("service bus delivery", wait_for(sb_count)==3)
    blob=wait_for(lambda: list(bs.get_container_client("deadletters").list_blobs()))
    if blob:
        content=json.loads(bs.get_container_client("deadletters").download_blob(blob[0].name).readall())
        check("dead-letter blob", blob[0].name.startswith("TOPIC1/DEADLET1/") and content[0]["deadLetterReason"]=="UndeliverableDueToClientError" and content[0]["lastDeliveryOutcome"]=="BadRequest" and content[0]["lastHttpStatusCode"]==400, (blob[0].name, content))
    else: check("dead-letter blob", False, "no blob")
    try: EventGridPublisherClient(T["topic1"].endpoint, AzureKeyCredential("wrong")).send([EventGridEvent(subject="s", event_type="x", data={}, data_version="1")]); check("wrong key", False)
    except (ClientAuthenticationError, HttpResponseError) as e: check("wrong key", getattr(e,"status_code",None)==401, e)
    try: c.send([{"id":"1","subject":"s","eventTime":now.isoformat(),"data":{},"dataVersion":"1"}]); check("validation", False)
    except HttpResponseError as e: check("validation", e.status_code==400 and "eventType" in str(e), str(e)[:200])
run("publish", publish)

def cloudevents_and_domains():
    ck=eg.topics.list_shared_access_keys(RG,"cetopic1").key1
    EventGridPublisherClient(T["cetopic1"].endpoint, AzureKeyCredential(ck)).send([CloudEvent(source="/myapp", type="App.Started", data={"v":1})])
    got=wait_for(lambda: received.get("/ce"))
    check("cloudevents delivery", got and got[0]["body"]["type"]=="App.Started" and got[0]["body"]["specversion"]=="1.0" and "cloudevents" in got[0]["headers"].get("content-type",""), got)
    dk=eg.domains.list_shared_access_keys(RG,"domain1").key1
    EventGridPublisherClient(T["domain1"].endpoint, AzureKeyCredential(dk)).send([EventGridEvent(subject="s", event_type="Dom.Event", data={}, data_version="1", topic="dtopic1"),
                                                                            EventGridEvent(subject="s", event_type="Other", data={}, data_version="1", topic="dtopic2")])
    got=wait_for(lambda: received.get("/domain"))
    check("domain topic delivery", got and len(got)==1 and got[0]["body"][0]["topic"].endswith("/domains/domain1/topics/dtopic1"), got)
run("cloudevents and domains", cloudevents_and_domains)

def blob_events():
    bs.get_container_client("uploads").upload_blob("photo.jpg", b"jpeg", overwrite=True)
    bs.get_container_client("deadletters").upload_blob("ignored.txt", b"x", overwrite=True)
    q=qs.get_queue_client("blobevents")
    msgs=wait_for(lambda: list(q.peek_messages(max_messages=10)))
    evs=[json.loads(base64.b64decode(m.content)) for m in (msgs or [])]
    check("blob created event", len(evs)==1 and evs[0]["eventType"]=="Microsoft.Storage.BlobCreated" and evs[0]["subject"].endswith("/containers/uploads/blobs/photo.jpg")
          and evs[0]["data"]["url"]=="https://egstore1.blob.core.windows.net/uploads/photo.jpg" and evs[0]["topic"].lower()==ACCT_ID.lower(), evs)
run("blob events", blob_events)

def namespaces():
    eg.namespaces.begin_create_or_update(RG,"egns1",{"location":"eastus","sku":{"name":"Standard","capacity":1}}).result()
    eg.namespace_topics.begin_create_or_update(RG,"egns1","ntopic",{}).result()
    eg.namespace_topic_event_subscriptions.begin_create_or_update(RG,"egns1","ntopic","pullsub1",{"properties":{"deliveryConfiguration":{"deliveryMode":"Queue","queue":{"maxDeliveryCount":2}}}}).result()
    nk=eg.namespaces.list_shared_access_keys(RG,"egns1").key1
    ep="https://egns1.eastus-1.eventgrid.azure.net"
    EventGridPublisherClient(ep, AzureKeyCredential(nk), namespace_topic="ntopic").send([CloudEvent(source="/s", type="Pull.Test", data={"n":i}) for i in range(3)])
    cc=EventGridConsumerClient(ep, AzureKeyCredential(nk), namespace_topic="ntopic", subscription="pullsub1")
    got=cc.receive(max_events=10, max_wait_time=5)
    check("pull receive", len(got)==3 and got[0].broker_properties.delivery_count==1 and got[0].event.type=="Pull.Test", [g.event.data for g in got])
    tokens=[g.broker_properties.lock_token for g in got]
    ack=cc.acknowledge(lock_tokens=tokens[:1]); check("acknowledge", ack.succeeded_lock_tokens==tokens[:1] and not ack.failed_lock_tokens)
    cc.release(lock_tokens=tokens[1:2]); cc.reject(lock_tokens=tokens[2:3])
    again=cc.receive(max_events=10, max_wait_time=5)
    check("release redelivers", len(again)==1 and again[0].broker_properties.delivery_count==2, [(g.event.data, g.broker_properties.delivery_count) for g in again])
    bad=cc.acknowledge(lock_tokens=["nope"]); check("unknown token", bad.failed_lock_tokens and bad.failed_lock_tokens[0].lock_token=="nope")
    cc.acknowledge(lock_tokens=[again[0].broker_properties.lock_token])
    check("drained", cc.receive(max_events=10, max_wait_time=1)==[])
run("namespaces", namespaces)

def cleanup():
    eg.event_subscriptions.begin_delete(T["topic1"].id,"webhook1").result()
    before=len(received.get("/ok?secret=1",[]))
    EventGridPublisherClient(T["topic1"].endpoint, AzureKeyCredential(T["key"])).send([EventGridEvent(subject="/orders/9", event_type="Order.Created", data={"total":999}, data_version="1.0")])
    time.sleep(1.5); check("deleted sub stops", len(received.get("/ok?secret=1",[]))==before)
    eg.topics.begin_delete(RG,"topic1").result()
    try: EventGridPublisherClient(T["topic1"].endpoint, AzureKeyCredential(T["key"])).send([EventGridEvent(subject="s", event_type="x", data={}, data_version="1")]); check("deleted topic", False)
    except HttpResponseError as e: check("deleted topic", e.status_code in (401,404), e.status_code)
run("cleanup", cleanup)
print("FAILS", fails)
sys.exit(1 if fails else 0)
