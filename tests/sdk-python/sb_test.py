import os, sys, time, datetime, traceback, uuid
from _emulator import PORT, MAIN, HOME, load_credentials, proxy_on, proxy_off
load_credentials()
import warnings; warnings.filterwarnings("ignore")
from azure.servicebus import ServiceBusClient, ServiceBusMessage, ServiceBusSubQueue, NEXT_AVAILABLE_SESSION, ServiceBusReceiveMode, TransportType
from azure.servicebus.management import ServiceBusAdministrationClient, SqlRuleFilter, CorrelationRuleFilter, SqlRuleAction
from azure.servicebus.exceptions import *
from azure.core.exceptions import ResourceNotFoundError, ResourceExistsError
PORT=sys.argv[1] if len(sys.argv)>1 else f"{PORT}"
CS=f"Endpoint=sb://localhost:{PORT};SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;"
ADMIN_CS=f"Endpoint=sb://localhost:{PORT};SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=SAS_KEY_VALUE;UseDevelopmentEmulator=true;"
fails=0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ")+name, "" if cond else extra, flush=True)
    if not cond: fails+=1
def run(name, fn):
    global fails
    try: fn()
    except Exception as e:
        fails+=1; print("FAIL", name, type(e).__name__, str(e)[:500], flush=True); traceback.print_exc(limit=6)

adm=ServiceBusAdministrationClient.from_connection_string(ADMIN_CS)
def admin():
    for q in list(adm.list_queues()): adm.delete_queue(q.name)
    for t in list(adm.list_topics()): adm.delete_topic(t.name)
    q=adm.create_queue("q1", max_delivery_count=3, lock_duration=datetime.timedelta(seconds=15))
    check("create queue", q.name=="q1" and q.max_delivery_count==3 and q.lock_duration==datetime.timedelta(seconds=15), q)
    try: adm.create_queue("q1"); check("dup queue", False)
    except ResourceExistsError: check("dup queue", True)
    check("get queue", adm.get_queue("q1").max_delivery_count==3)
    try: adm.get_queue("nope"); check("missing queue", False)
    except ResourceNotFoundError: check("missing queue", True)
    q.max_delivery_count=4; adm.update_queue(q); check("update queue", adm.get_queue("q1").max_delivery_count==4)
    adm.create_queue("sq", requires_session=True)
    adm.create_queue("ttlq", default_message_time_to_live=datetime.timedelta(seconds=1), dead_lettering_on_message_expiration=True)
    adm.create_queue("dupq", requires_duplicate_detection=True)
    adm.create_queue("fwdtarget"); adm.create_queue("fwd", forward_to="fwdtarget")
    check("list queues", sorted(x.name for x in adm.list_queues())==["dupq","fwd","fwdtarget","q1","sq","ttlq"])
    adm.create_topic("t1"); adm.create_subscription("t1","all"); adm.create_subscription("t1","red")
    adm.delete_rule("t1","red","$Default"); adm.create_rule("t1","red","isred", filter=SqlRuleFilter("color = 'red'"), action=SqlRuleAction("SET tagged = 'yes'"))
    adm.create_subscription("t1","corr"); adm.delete_rule("t1","corr","$Default"); adm.create_rule("t1","corr","c", filter=CorrelationRuleFilter(label="special", properties={"k":"v"}))
    check("rules", [r.name for r in adm.list_rules("t1","red")]==["isred"] and adm.get_rule("t1","red","isred").filter.sql_expression=="color = 'red'")
    check("subs", sorted(s.name for s in adm.list_subscriptions("t1"))==["all","corr","red"])
    info=adm.get_namespace_properties(); check("namespace", info.name is not None, info)
run("admin", admin)

c=ServiceBusClient.from_connection_string(CS)
def basic():
    with c.get_queue_sender("q1") as s:
        s.send_messages(ServiceBusMessage("hello", application_properties={"n":1}, subject="greet", message_id="m1"))
        b=s.create_message_batch()
        for i in range(5): b.add_message(ServiceBusMessage(f"b{i}"))
        s.send_messages(b)
    rp=adm.get_queue_runtime_properties("q1"); check("runtime count", rp.active_message_count==6, rp.active_message_count)
    with c.get_queue_receiver("q1", max_wait_time=2) as r:
        peek=r.peek_messages(max_message_count=10); check("peek", len(peek)==6 and str(peek[0])=="hello", [str(x) for x in peek])
        msgs=r.receive_messages(max_message_count=10, max_wait_time=3)
        check("receive", len(msgs)==6 and str(msgs[0])=="hello" and msgs[0].application_properties[b"n"]==1 and msgs[0].subject=="greet" and msgs[0].sequence_number>0, [str(m) for m in msgs])
        check("lock token", msgs[0].lock_token is not None and msgs[0].locked_until_utc is not None)
        r.complete_message(msgs[0]); r.abandon_message(msgs[1]); r.defer_message(msgs[2]); r.dead_letter_message(msgs[3], reason="bad", error_description="very bad")
        r.renew_message_lock(msgs[4]); r.complete_message(msgs[4]); r.complete_message(msgs[5])
        again=r.receive_messages(max_message_count=5, max_wait_time=2)
        check("abandoned redelivered", len(again)==1 and str(again[0])=="b0" and again[0].delivery_count==1, [(str(m), m.delivery_count) for m in again])
        r.complete_message(again[0])
        d=r.receive_deferred_messages([msgs[2].sequence_number]); check("deferred", len(d)==1 and str(d[0])=="b1")
        r.complete_message(d[0])
    with c.get_queue_receiver("q1", sub_queue=ServiceBusSubQueue.DEAD_LETTER, max_wait_time=2) as r:
        dl=r.receive_messages(max_wait_time=2); check("dead letter", len(dl)==1 and dl[0].dead_letter_reason=="bad" and dl[0].dead_letter_error_description=="very bad", [(m.dead_letter_reason) for m in dl])
        r.complete_message(dl[0])
    # Open the receiver first, so connection setup on a slow machine doesn't eat
    # into the scheduling delay; a message only counts as early if it arrives
    # before its scheduled time.
    with c.get_queue_receiver("q1", max_wait_time=1) as r:
        when=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=6)
        with c.get_queue_sender("q1") as s:
            seqs=s.schedule_messages([ServiceBusMessage("later"), ServiceBusMessage("cancel me")], when)
            s.cancel_scheduled_messages(seqs[1])
        early=r.receive_messages(max_wait_time=1)
        seen=datetime.datetime.now(datetime.timezone.utc)
        check("scheduled hidden", early==[] or seen>=when, [(str(m), m.sequence_number, m.enqueued_time_utc, m.scheduled_enqueue_time_utc, seen) for m in early])
        got=list(early)
        deadline=time.time()+15
        while not got and time.time()<deadline:
            got=r.receive_messages(max_wait_time=3)
        check("scheduled arrives", [str(m) for m in got]==["later"], [str(m) for m in got])
        check("scheduled not before its time", all(m.enqueued_time_utc is None or datetime.datetime.now(datetime.timezone.utc)>=when for m in got))
        for m in got: r.complete_message(m)
    with c.get_queue_receiver("q1", receive_mode=ServiceBusReceiveMode.RECEIVE_AND_DELETE, max_wait_time=1) as r:
        with c.get_queue_sender("q1") as s: s.send_messages([ServiceBusMessage("x"), ServiceBusMessage("y")])
        got=r.receive_messages(max_message_count=5, max_wait_time=2); check("receive and delete", sorted(str(m) for m in got)==["x","y"])
    rp=adm.get_queue_runtime_properties("q1"); check("empty after", rp.active_message_count==0, (rp.active_message_count, rp.scheduled_message_count))
run("basic", basic)

def lock_expiry():
    with c.get_queue_sender("q1") as s: s.send_messages(ServiceBusMessage("expiring"))
    with c.get_queue_receiver("q1", max_wait_time=2) as r:
        m=r.receive_messages(max_wait_time=2)[0]
        time.sleep(15.5)
        try: r.complete_message(m); check("lock lost", False)
        except (MessageLockLostError, ServiceBusError) as e: check("lock lost", True)
        m2=r.receive_messages(max_wait_time=2); check("redelivered after expiry", len(m2)==1 and m2[0].delivery_count==1)
        r.complete_message(m2[0])
run("lock expiry", lock_expiry)

def sessions():
    with c.get_queue_sender("sq") as s:
        for sid in ["a","b"]:
            for i in range(3): s.send_messages(ServiceBusMessage(f"{sid}{i}", session_id=sid))
        try: s.send_messages(ServiceBusMessage("nosession")); check("session required", False)
        except Exception as e: check("session required", True)
    with c.get_queue_receiver("sq", session_id="b", max_wait_time=2) as r:
        got=r.receive_messages(max_message_count=10, max_wait_time=2); check("session b", [str(m) for m in got]==["b0","b1","b2"], [str(m) for m in got])
        r.session.set_state(b"state!"); check("session state", r.session.get_state()==b"state!")
        r.session.renew_lock(); check("session lock", r.session.locked_until_utc is not None)
        for m in got: r.complete_message(m)
    with c.get_queue_receiver("sq", session_id=NEXT_AVAILABLE_SESSION, max_wait_time=2) as r:
        check("next session", r.session.session_id=="a", r.session.session_id)
        got=r.receive_messages(max_message_count=10, max_wait_time=2)
        for m in got: r.complete_message(m)
        check("session a", len(got)==3)
    try:
        with c.get_queue_receiver("sq", session_id=NEXT_AVAILABLE_SESSION, max_wait_time=1) as r: r.receive_messages(max_wait_time=1)
        check("no session available", False)
    except OperationTimeoutError: check("no session available", True)
run("sessions", sessions)

def topics():
    with c.get_topic_sender("t1") as s:
        s.send_messages([ServiceBusMessage("r", application_properties={"color":"red"}), ServiceBusMessage("b", application_properties={"color":"blue"}), ServiceBusMessage("c", subject="special", application_properties={"k":"v"})])
    def drain(sub):
        with c.get_subscription_receiver("t1", sub, max_wait_time=2) as r:
            got=r.receive_messages(max_message_count=10, max_wait_time=2)
            for m in got: r.complete_message(m)
            return got
    a=drain("all"); red=drain("red"); corr=drain("corr")
    check("sub all", sorted(str(m) for m in a)==["b","c","r"])
    check("sub red + action", [str(m) for m in red]==["r"] and red[0].application_properties.get(b"tagged")==b"yes", [(str(m), m.application_properties) for m in red])
    check("sub correlation", [str(m) for m in corr]==["c"])
run("topics", topics)

def features():
    with c.get_queue_sender("dupq") as s:
        for _ in range(3): s.send_messages(ServiceBusMessage("d", message_id="same"))
    check("duplicate detection", adm.get_queue_runtime_properties("dupq").active_message_count==1)
    with c.get_queue_sender("fwd") as s: s.send_messages(ServiceBusMessage("f"))
    check("forward", adm.get_queue_runtime_properties("fwdtarget").active_message_count==1 and adm.get_queue_runtime_properties("fwd").active_message_count==0)
    with c.get_queue_sender("ttlq") as s: s.send_messages(ServiceBusMessage("t"))
    time.sleep(1.5)
    with c.get_queue_receiver("ttlq", max_wait_time=1) as r: check("ttl gone", r.receive_messages(max_wait_time=1)==[])
    with c.get_queue_receiver("ttlq", sub_queue=ServiceBusSubQueue.DEAD_LETTER, max_wait_time=1) as r:
        got=r.receive_messages(max_wait_time=2); check("ttl dead-lettered", len(got)==1 and got[0].dead_letter_reason=="TTLExpiredException")
    try:
        with c.get_queue_sender("nosuch") as s: s.send_messages(ServiceBusMessage("x"))
        check("missing entity", False)
    except (MessagingEntityNotFoundError, ServiceBusError): check("missing entity", True)
    big=ServiceBusMessage("x"*200000)
    with c.get_queue_sender("q1") as s: s.send_messages(big)
    with c.get_queue_receiver("q1", max_wait_time=2) as r:
        got=r.receive_messages(max_wait_time=2); check("large message", len(got)==1 and len(str(got[0]))==200000)
        r.complete_message(got[0])
run("features", features)

def websocket():
    wc=ServiceBusClient.from_connection_string(CS.replace(f"localhost:{PORT}",f"localhost:{PORT}").replace("UseDevelopmentEmulator=true;",""), transport_type=TransportType.AmqpOverWebsocket, custom_endpoint_address=f"https://localhost:{PORT}", connection_verify=os.environ["REQUESTS_CA_BUNDLE"])
    with wc.get_queue_sender("q1") as s: s.send_messages(ServiceBusMessage("ws"))
    with wc.get_queue_receiver("q1", max_wait_time=2) as r:
        got=r.receive_messages(max_wait_time=2); check("websocket", [str(m) for m in got]==["ws"]); [r.complete_message(m) for m in got]
run("websocket", websocket)
print("FAILS", fails)
sys.exit(1 if fails else 0)
