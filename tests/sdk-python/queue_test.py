import sys
import os, time, datetime, traceback
from _emulator import PORT, MAIN, HOME, load_credentials, proxy_on, proxy_off
env = load_credentials()
from azure.storage.queue import QueueServiceClient, QueueClient, generate_queue_sas, QueueSasPermissions
from azure.core.exceptions import ResourceNotFoundError, ResourceExistsError, HttpResponseError
KEY="Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
EP=os.environ.get("QEP","http://127.0.0.1:10001/devstoreaccount1")
CS=f"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey={KEY};QueueEndpoint={EP};"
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
svc=QueueServiceClient.from_connection_string(CS)
def basics():
    q=svc.create_queue("jobs", metadata={"a":"1"})
    check("list", [x.name for x in svc.list_queues(include_metadata=True)]==["jobs"])
    try: svc.create_queue("jobs"); check("dup diff meta", False)
    except ResourceExistsError: check("dup diff meta", True)
    for i in range(5): q.send_message(f"m{i}")
    check("count", q.get_queue_properties().approximate_message_count==5)
    peek=q.peek_messages(max_messages=2); check("peek", [m.content for m in peek]==["m0","m1"])
    msgs=list(q.receive_messages(messages_per_page=3, visibility_timeout=1, max_messages=3))
    check("receive", [m.content for m in msgs]==["m0","m1","m2"] and msgs[0].dequeue_count==1, [m.content for m in msgs])
    q.delete_message(msgs[0])
    upd=q.update_message(msgs[1], content="changed", visibility_timeout=0)
    try: q.delete_message(msgs[1]); check("stale receipt", False)
    except HttpResponseError as e: check("stale receipt", e.error_code=="PopReceiptMismatch", e.error_code)
    time.sleep(1.2)
    rest=[m.content for m in q.receive_messages(max_messages=10)]
    check("visibility", sorted(rest)==sorted(["changed","m2","m3","m4"]), rest)
    q.send_message("later", visibility_timeout=2)
    check("invisible", "later" not in [m.content for m in q.peek_messages(max_messages=32)])
    q.send_message("short", time_to_live=1); time.sleep(1.2)
    check("ttl", "short" not in [m.content for m in q.peek_messages(max_messages=32)])
    q.clear_messages(); check("clear", q.get_queue_properties().approximate_message_count==0)
    sas=generate_queue_sas("devstoreaccount1","jobs",KEY,permission=QueueSasPermissions(add=True),expiry=datetime.datetime.utcnow()+datetime.timedelta(hours=1))
    qs=QueueClient.from_queue_url(q.url+"?"+sas); qs.send_message("via sas")
    try: list(qs.receive_messages()); check("sas perm", False)
    except HttpResponseError as e: check("sas perm", e.status_code==403)
    q.set_queue_metadata({"b":"2"}); check("meta", q.get_queue_properties().metadata=={"b":"2"})
    q.delete_queue()
    try: q.get_queue_properties(); check("deleted", False)
    except ResourceNotFoundError: check("deleted", True)
run("basics", basics)
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
