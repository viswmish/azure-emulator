import sys
import os, datetime, uuid, traceback
from _emulator import PORT, MAIN, HOME, load_credentials, proxy_on, proxy_off
load_credentials()
from azure.data.tables import TableServiceClient, TableClient, UpdateMode, generate_table_sas, TableSasPermissions, EdmType, EntityProperty
from azure.core.credentials import AzureNamedKeyCredential
from azure.core.exceptions import ResourceNotFoundError, ResourceExistsError, HttpResponseError
from azure.data.tables import TableTransactionError
KEY="Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
EP=os.environ.get("TEP","http://127.0.0.1:10002/devstoreaccount1")
CS=f"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey={KEY};TableEndpoint={EP};"
fails=0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ")+name, "" if cond else extra)
    if not cond: fails+=1
def run(name, fn):
    global fails
    try: fn()
    except Exception as e:
        fails+=1; print("FAIL", name, type(e).__name__, str(e)[:500]); traceback.print_exc(limit=4)
svc=TableServiceClient.from_connection_string(CS)
def basics():
    t=svc.create_table("People")
    try: svc.create_table("people"); check("dup case-insensitive", False)
    except ResourceExistsError: check("dup case-insensitive", True)
    check("list tables", [x.name for x in svc.list_tables()]==["People"])
    check("query tables", [x.name for x in svc.query_tables("TableName eq 'People'")]==["People"])
    g=uuid.uuid4(); when=datetime.datetime(2024,1,2,3,4,5,tzinfo=datetime.timezone.utc)
    e={"PartitionKey":"p1","RowKey":"r1","Name":"Ada","Age":36,"Big":EntityProperty(2**40, EdmType.INT64),"Score":2.5,"Active":True,"When":when,"Id":g,"Bytes":b"\x00\x01"}
    t.create_entity(e)
    try: t.create_entity(e); check("dup entity", False)
    except ResourceExistsError: check("dup entity", True)
    got=t.get_entity("p1","r1")
    check("types", got["Name"]=="Ada" and got["Age"]==36 and got["Big"].value==2**40 and got["Score"]==2.5 and got["Active"] is True and got["When"]==when and got["Id"]==g and got["Bytes"]==b"\x00\x01", dict(got))
    check("metadata", got.metadata["etag"].startswith("W/") and got.metadata["timestamp"] is not None)
    for i in range(2,12): t.create_entity({"PartitionKey":"p1" if i%2 else "p2","RowKey":f"r{i:02d}","Age":i})
    check("filter", sorted(x["RowKey"] for x in t.query_entities("Age gt 5 and PartitionKey eq 'p2'"))==["r06","r08","r10"])
    check("params", len(list(t.query_entities("Age ge @a", parameters={"a":10})))==3)
    check("select", set(next(iter(t.query_entities("RowKey eq 'r1'", select=["Name"])) ).keys())=={"Name"})
    pages=list(t.list_entities(results_per_page=4).by_page()); check("paging", len(pages)==3 and sum(len(list(p)) for p in pages)==11, len(pages))
    t.update_entity({"PartitionKey":"p1","RowKey":"r1","Extra":"x"}, mode=UpdateMode.MERGE)
    m=t.get_entity("p1","r1"); check("merge", m["Extra"]=="x" and m["Name"]=="Ada")
    t.update_entity({"PartitionKey":"p1","RowKey":"r1","Only":"y"}, mode=UpdateMode.REPLACE)
    r=t.get_entity("p1","r1"); check("replace", "Name" not in r and r["Only"]=="y")
    from azure.core import MatchConditions
    try: t.update_entity({"PartitionKey":"p1","RowKey":"r1","Z":1}, etag=got.metadata["etag"], match_condition=MatchConditions.IfNotModified); check("etag", False)
    except HttpResponseError as ex: check("etag", ex.status_code==412)
    t.upsert_entity({"PartitionKey":"p9","RowKey":"new","V":1}); check("upsert insert", t.get_entity("p9","new")["V"]==1)
    t.delete_entity("p9","new")
    try: t.get_entity("p9","new"); check("delete", False)
    except ResourceNotFoundError: check("delete", True)
    ops=[("create",{"PartitionKey":"b","RowKey":str(i),"v":i}) for i in range(5)]
    res=t.submit_transaction(ops); check("batch", len(res)==5 and len(list(t.query_entities("PartitionKey eq 'b'")))==5)
    try:
        t.submit_transaction([("create",{"PartitionKey":"b","RowKey":"x"}),("create",{"PartitionKey":"b","RowKey":"0"})]); check("batch atomic", False)
    except TableTransactionError as ex:
        check("batch atomic", len(list(t.query_entities("RowKey eq 'x'")))==0, str(ex)[:200])
    try:
        t.submit_transaction([("upsert",{"PartitionKey":"b","RowKey":"y"}),("upsert",{"PartitionKey":"c","RowKey":"y"})]); check("batch partitions", False)
    except (TableTransactionError, ValueError) as ex: check("batch partitions", True)
    sas=generate_table_sas(AzureNamedKeyCredential("devstoreaccount1",KEY),"People",permission=TableSasPermissions(read=True),expiry=datetime.datetime.utcnow()+datetime.timedelta(hours=1),start_pk="p1",end_pk="p1")
    from azure.core.credentials import AzureSasCredential
    st=TableClient(EP,"People",credential=AzureSasCredential(sas))
    rows=list(st.list_entities()); check("sas range", rows and all(x["PartitionKey"]=="p1" for x in rows), len(rows))
    try: st.create_entity({"PartitionKey":"p1","RowKey":"zz"}); check("sas perm", False)
    except HttpResponseError as ex: check("sas perm", ex.status_code==403)
    svc.delete_table("People"); check("table deleted", list(svc.list_tables())==[])
run("basics", basics)
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
