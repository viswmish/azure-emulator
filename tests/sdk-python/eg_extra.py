exec(open("eg_test.py").read().split("cred=DefaultAzureCredential()")[0].replace('received.setdefault','received.setdefault'))
import itertools
calls={"n":0}
class Flaky(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers.get("content-length",0))))
        if self.headers.get("aeg-event-type")=="SubscriptionValidation":
            self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"validationResponse": body[0]["data"]["validationCode"]}).encode()); return
        calls["n"]+=1; calls.setdefault("counts",[]).append(self.headers.get("aeg-delivery-count"))
        self.send_response(500 if calls["n"]==1 else 200); self.end_headers()
fs=ThreadingHTTPServer(("127.0.0.1",0), Flaky); threading.Thread(target=fs.serve_forever, daemon=True).start()
cred=DefaultAzureCredential(); sub=os.environ["AZURE_SUBSCRIPTION_ID"]
ResourceManagementClient(cred, sub).resource_groups.create_or_update("egrg2", {"location":"eastus"})
os.environ.pop("HTTPS_PROXY")  # ARM without the proxy: the main endpoint directly
from azure.mgmt.eventgrid import EventGridManagementClient
eg=EventGridManagementClient(cred, sub, base_url=f"https://127.0.0.1:{PORT}", credential_scopes=["https://management.azure.com/.default"])
t=eg.topics.begin_create_or_update("egrg2","pathtopic",{"location":"eastus"}).result()
check("path-style endpoint", t.endpoint==f"https://127.0.0.1:{PORT}/eventgrid/pathtopic/api/events", t.endpoint)
eg.event_subscriptions.begin_create_or_update(t.id,"flaky1",{"properties":{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":f"http://127.0.0.1:{fs.server_address[1]}/x"}}}}).result()
key=eg.topics.list_shared_access_keys("egrg2","pathtopic").key1
EventGridPublisherClient(t.endpoint, AzureKeyCredential(key)).send([EventGridEvent(subject="s", event_type="Retry.Me", data={}, data_version="1")])
wait_for(lambda: calls["n"]>=2, 10)
check("retried after 500", calls["n"]==2 and calls["counts"]==["1","2"], calls)
print("FAILS", fails)
sys.exit(1 if fails else 0)
