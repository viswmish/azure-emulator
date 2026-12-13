import os, sys, time, traceback
from _emulator import PORT, MAIN, HOME, load_credentials, proxy_on, proxy_off
load_credentials()
from azure.cosmos import CosmosClient, PartitionKey, exceptions, ThroughputProperties
from azure.core import MatchConditions
KEY="C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw=="
URL=sys.argv[1] if len(sys.argv)>1 else "https://localhost:8081/"
fails=0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ")+name, "" if cond else extra)
    if not cond: fails+=1
def run(name, fn):
    global fails
    try: fn()
    except Exception as e:
        fails+=1; print("FAIL", name, type(e).__name__, str(e)[:600]); traceback.print_exc(limit=5)

import warnings; warnings.filterwarnings("ignore")
c=CosmosClient(URL, credential=KEY)
def basics():
    db=c.create_database_if_not_exists("db1", offer_throughput=400)
    check("db", db.id=="db1" and [d["id"] for d in c.list_databases()]==["db1"])
    try: c.create_database("db1"); check("dup db", False)
    except exceptions.CosmosResourceExistsError: check("dup db", True)
    co=db.create_container_if_not_exists("people", PartitionKey("/city"), unique_key_policy={"uniqueKeys":[{"paths":["/email"]}]})
    check("container", co.read()["partitionKey"]["paths"]==["/city"])
    people=[{"id":str(i),"city":["Paris","Rome","Oslo"][i%3],"age":20+i,"name":f"n{i}","email":f"e{i}@x","tags":["a"] if i%2 else []} for i in range(30)]
    for p in people: co.create_item(p)
    try: co.create_item(people[0]); check("dup item", False)
    except exceptions.CosmosResourceExistsError: check("dup item", True)
    try: co.create_item({"id":"u","city":"Paris","email":"e0@x"}); check("unique key", False)
    except exceptions.CosmosResourceExistsError: check("unique key", True)
    it=co.read_item("3", partition_key="Paris"); check("read", it["age"]==23 and it["_etag"])
    try: co.read_item("3", partition_key="Rome"); check("wrong pk", False)
    except exceptions.CosmosResourceNotFoundError: check("wrong pk", True)
    it["age"]=99; r=co.replace_item("3", it); check("replace", r["age"]==99)
    try: co.replace_item("3", it, etag=it["_etag"], match_condition=MatchConditions.IfNotModified); check("etag", False)
    except exceptions.CosmosAccessConditionFailedError: check("etag", True)
    co.upsert_item({"id":"new","city":"Oslo","age":1,"email":"new@x"}); check("upsert", co.read_item("new","Oslo")["age"]==1)
    p=co.patch_item("new","Oslo",[{"op":"incr","path":"/age","value":5},{"op":"add","path":"/x","value":[1]}]); check("patch", p["age"]==6 and p["x"]==[1])
    try: co.patch_item("new","Oslo",[{"op":"set","path":"/age","value":0}], filter_predicate="from c where c.age > 100"); check("patch cond", False)
    except exceptions.CosmosAccessConditionFailedError: check("patch cond", True)
    co.delete_item("new","Oslo")
    try: co.read_item("new","Oslo"); check("deleted", False)
    except exceptions.CosmosResourceNotFoundError: check("deleted", True)
    q=lambda s, **kw: list(co.query_items(s, enable_cross_partition_query=True, **kw))
    check("query all", len(q("SELECT * FROM c"))==30)
    check("query filter", [x["id"] for x in q("SELECT * FROM c WHERE c.age > @a ORDER BY c.age DESC", parameters=[{"name":"@a","value":47}])]==["3","29","28"])
    check("query pk", len(list(co.query_items("SELECT * FROM c", partition_key="Rome")))==10)
    check("count", q("SELECT VALUE COUNT(1) FROM c")==[30])
    check("group by", sorted((x["city"],x["n"]) for x in q("SELECT c.city, COUNT(1) AS n FROM c GROUP BY c.city"))==[("Oslo",10),("Paris",10),("Rome",10)])
    check("top/offset", [x for x in q("SELECT VALUE c.id FROM c ORDER BY c.age OFFSET 2 LIMIT 3")]==["2","4","5"])
    check("distinct", sorted(q("SELECT DISTINCT VALUE c.city FROM c"))==["Oslo","Paris","Rome"])
    check("join", len(q("SELECT VALUE t FROM c JOIN t IN c.tags"))==15)
    check("paging", len(list(co.query_items("SELECT * FROM c", enable_cross_partition_query=True, max_item_count=7).by_page().__next__()))==7)
    check("read all", len(list(co.read_all_items(max_item_count=4)))==30)
    try: q("SELECT * FROM c WHERE"); check("syntax error", False)
    except exceptions.CosmosHttpResponseError as e: check("syntax error", e.status_code==400)
    # batch
    ok=co.execute_item_batch([("create",({"id":"b1","city":"Rome","email":"b1@x"},)),("upsert",({"id":"b2","city":"Rome","email":"b2@x"},)),("read",("0",))] if False else [("create",({"id":"b1","city":"Rome","email":"b1@x"},)),("upsert",({"id":"b2","city":"Rome","email":"b2@x"},))], partition_key="Rome")
    check("batch", len(ok)==2 and co.read_item("b2","Rome")["id"]=="b2")
    try:
        co.execute_item_batch([("create",({"id":"b3","city":"Rome"},)),("create",({"id":"b1","city":"Rome"},))], partition_key="Rome"); check("batch atomic", False)
    except exceptions.CosmosBatchOperationError:
        try: co.read_item("b3","Rome"); check("batch atomic", False)
        except exceptions.CosmosResourceNotFoundError: check("batch atomic", True)
    # throughput
    check("db throughput", db.get_throughput().offer_throughput==400)
    t=db.create_container("tp", PartitionKey("/pk"), offer_throughput=ThroughputProperties(auto_scale_max_throughput=4000))
    check("autoscale", t.get_throughput().auto_scale_max_throughput==4000)
    t.replace_throughput(ThroughputProperties(auto_scale_max_throughput=5000)); check("replace throughput", t.get_throughput().auto_scale_max_throughput==5000)
    # change feed
    cf=db.create_container("cf", PartitionKey("/pk"))
    for i in range(5): cf.create_item({"id":str(i),"pk":"a"})
    items=list(cf.query_items_change_feed(start_time="Beginning")); check("change feed", len(items)==5)
    feed=cf.query_items_change_feed(start_time="Beginning"); list(feed); token=feed.continuation_token if hasattr(feed,"continuation_token") else cf.client_connection.last_response_headers.get("etag")
    cf.upsert_item({"id":"1","pk":"a","v":2}); cf.create_item({"id":"9","pk":"a"})
    more=list(cf.query_items_change_feed(continuation=token)) if isinstance(token,str) else []
    check("change feed continuation", sorted(x["id"] for x in more)==["1","9"], more)
    # ttl
    tt=db.create_container("ttl", PartitionKey("/pk"), default_ttl=1)
    tt.create_item({"id":"x","pk":"a"}); tt.create_item({"id":"y","pk":"a","ttl":-1}); time.sleep(2.2)
    check("ttl", [x["id"] for x in tt.read_all_items()]==["y"])
    # hierarchical pk
    h=db.create_container("hpk", PartitionKey(path=["/t","/u"], kind="MultiHash"))
    h.create_item({"id":"1","t":"a","u":"x"}); h.create_item({"id":"2","t":"a","u":"y"}); h.create_item({"id":"3","t":"b","u":"x"})
    check("hpk read", h.read_item("2", partition_key=["a","y"])["id"]=="2")
    check("hpk prefix query", len(list(h.query_items("SELECT * FROM c", partition_key=["a"])))==2)
    # sprocs as resources
    s=co.scripts.create_stored_procedure({"id":"sp1","body":"function(){}"}); check("sproc", [x["id"] for x in co.scripts.list_stored_procedures()]==["sp1"])
    co.replace_item  # noqa
    db.delete_container("cf"); check("delete container", "cf" not in [x["id"] for x in db.list_containers()])
    c.delete_database("db1"); check("delete db", list(c.list_databases())==[])

run("basics", basics)
print("FAILS", fails)
sys.exit(1 if fails else 0)
