import os, sys, datetime, traceback
from _emulator import PORT, MAIN, HOME, load_credentials, proxy_on, proxy_off
env = load_credentials()
from azure.storage.blob import (BlobServiceClient, generate_container_sas, generate_blob_sas, generate_account_sas,
    ContainerSasPermissions, BlobSasPermissions, ResourceTypes, AccountSasPermissions, BlobBlock, StandardBlobTier)
from azure.core.exceptions import ResourceNotFoundError, ResourceExistsError, HttpResponseError
KEY="Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
CS=f"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey={KEY};BlobEndpoint=http://127.0.0.1:{PORT}/devstoreaccount1;"
fails=0
def check(name, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ")+name, extra if not cond else "")
    if not cond: fails+=1
def run(name, fn):
    global fails
    try: fn()
    except Exception as e:
        fails+=1; print("FAIL", name, type(e).__name__, str(e)[:300]); traceback.print_exc(limit=3)

svc=BlobServiceClient.from_connection_string(CS)
def basics():
    c=svc.create_container("cont1", metadata={"a":"1"})
    try: svc.create_container("cont1"); check("dup container", False)
    except ResourceExistsError: check("dup container", True)
    check("list containers", [x.name for x in svc.list_containers(include_metadata=True)]==["cont1"])
    p=c.get_container_properties(); check("container meta", p.metadata=={"a":"1"})
    b=c.get_blob_client("dir/a.txt")
    b.upload_blob(b"hello world", metadata={"m":"v"}, content_settings=None)
    check("download", b.download_blob().readall()==b"hello world")
    check("range", b.download_blob(offset=6, length=5).readall()==b"world")
    pr=b.get_blob_properties(); check("props", pr.size==11 and pr.metadata=={"m":"v"} and pr.blob_type=="BlockBlob", pr)
    try: b.upload_blob(b"x"); check("overwrite refused", False)
    except ResourceExistsError: check("overwrite refused", True)
    big=BlobServiceClient.from_connection_string(CS, max_single_put_size=4*1024*1024, max_block_size=4*1024*1024).get_blob_client("cont1","dir/a.txt"); big.upload_blob(b"x"*10_000_000, overwrite=True)
    check("chunked upload", b.download_blob(max_concurrency=4).readall()==b"x"*10_000_000)
    check("block list", len(b.get_block_list("committed")[0])==3)
    for n in ["dir/b.txt","dir/sub/c.txt","top.txt"]: c.upload_blob(n, n.encode())
    check("flat list", [x.name for x in c.list_blobs()]==["dir/a.txt","dir/b.txt","dir/sub/c.txt","top.txt"])
    check("walk", [x.name for x in c.walk_blobs()]==["dir/","top.txt"])
    check("walk prefix", [x.name for x in c.walk_blobs(name_starts_with="dir/")]==["dir/sub/","dir/a.txt","dir/b.txt"])
    pages=list(c.list_blobs(results_per_page=2).by_page()); check("paging", sum(len(list(p)) for p in pages)==4 and len(pages)==2)
    # staged blocks
    s=c.get_blob_client("staged")
    s.stage_block("YQ==", b"aaa"); s.stage_block("Yg==", b"bbb")
    try: s.download_blob(); check("uncommitted invisible", False)
    except ResourceNotFoundError: check("uncommitted invisible", True)
    s.commit_block_list([BlobBlock("Yg=="), BlobBlock("YQ==")])
    check("commit order", s.download_blob().readall()==b"bbbaaa")
    # snapshots
    snap=s.create_snapshot()
    s.upload_blob(b"new", overwrite=True)
    check("snapshot read", c.get_blob_client("staged", snapshot=snap["snapshot"]).download_blob().readall()==b"bbbaaa")
    try: s.delete_blob(); check("snapshots present", False)
    except HttpResponseError as e: check("snapshots present", e.error_code=="SnapshotsPresent")
    s.delete_blob(delete_snapshots="include")
    # lease
    lb=c.get_blob_client("top.txt"); lease=lb.acquire_lease(15)
    try: lb.upload_blob(b"z", overwrite=True); check("lease blocks write", False)
    except HttpResponseError as e: check("lease blocks write", e.status_code==412)
    lb.upload_blob(b"z", overwrite=True, lease=lease); lease.release()
    # tags
    lb.set_blob_tags({"env":"prod","n":"5"})
    check("get tags", lb.get_blob_tags()=={"env":"prod","n":"5"})
    found=list(svc.find_blobs_by_tags("\"env\"='prod'")); check("find by tags", [f.name for f in found]==["top.txt"])
    # append & page
    ab=c.get_blob_client("log"); ab.create_append_blob(); ab.append_block(b"one\n"); ab.append_block(b"two\n")
    check("append", ab.download_blob().readall()==b"one\ntwo\n")
    pb=c.get_blob_client("disk"); pb.create_page_blob(4096); pb.upload_page(b"\x01"*512, offset=1024, length=512)
    rngs,_=pb.get_page_ranges(); check("page ranges", [(r["start"],r["end"]) for r in rngs]==[(1024,1535)], rngs)
    check("page read", pb.download_blob(offset=1024,length=512).readall()==b"\x01"*512)
    # conditional
    etag=lb.get_blob_properties().etag
    from azure.core import MatchConditions
    try: lb.upload_blob(b"q", overwrite=True, etag='"0x1"', match_condition=MatchConditions.IfNotModified); check("if-match", False)
    except HttpResponseError as e: check("if-match", e.status_code==412)
    # copy
    dst=c.get_blob_client("copy-of-top"); r=dst.start_copy_from_url(lb.url); check("copy", r["copy_status"]=="success" and dst.download_blob().readall()==b"z")
    # tier
    lb.set_standard_blob_tier("Cool"); check("tier", lb.get_blob_properties().blob_tier=="Cool")
    # batch delete
    c.delete_blobs("dir/a.txt","dir/b.txt")
    check("batch delete", [x.name for x in c.list_blobs(name_starts_with="dir/")]==["dir/sub/c.txt"])
    # SAS
    sas=generate_blob_sas("devstoreaccount1","cont1","top.txt",account_key=KEY,permission=BlobSasPermissions(read=True),expiry=datetime.datetime.utcnow()+datetime.timedelta(hours=1))
    from azure.storage.blob import BlobClient
    check("blob sas read", BlobClient.from_blob_url(lb.url+"?"+sas).download_blob().readall()==b"z")
    try: BlobClient.from_blob_url(c.get_blob_client("log").url+"?"+sas).download_blob(); check("sas scope", False)
    except HttpResponseError as e: check("sas scope", e.status_code==403, e.status_code)
    try: BlobClient.from_blob_url(lb.url+"?"+sas).upload_blob(b"no", overwrite=True); check("sas perm", False)
    except HttpResponseError as e: check("sas perm", e.status_code==403)
    asas=generate_account_sas("devstoreaccount1",KEY,ResourceTypes(container=True,object=True),AccountSasPermissions(read=True,list=True),datetime.datetime.utcnow()+datetime.timedelta(hours=1))
    s2=BlobServiceClient(f"http://127.0.0.1:{PORT}/devstoreaccount1", credential=asas)
    check("account sas list", len(list(s2.get_container_client("cont1").list_blobs()))>0)
    # public access
    c.set_container_access_policy({}, public_access="blob")
    anon=BlobClient.from_blob_url(lb.url); check("anon public read", anon.download_blob().readall()==b"z")
    try: list(svc.get_container_client("cont1").__class__.from_container_url(c.url).list_blobs()); check("anon list denied", False)
    except HttpResponseError as e: check("anon list denied", e.status_code in (403,404), e.status_code)
    # service props
    from azure.storage.blob import CorsRule
    svc.set_service_properties(cors=[CorsRule(["https://x.example"],["GET"])])
    check("service props", len(svc.get_service_properties()["cors"])==1)
    check("account info", svc.get_account_information()["account_kind"]=="StorageV2")
    c.delete_container()
    check("container deleted", [x.name for x in svc.list_containers()]==[])
run("basics", basics)

def token_and_arm():
    from azure.identity import ClientSecretCredential
    from azure.mgmt.storage import StorageManagementClient
    os.environ["HTTPS_PROXY"]=f"http://127.0.0.1:{PORT}"; os.environ["NO_PROXY"]="127.0.0.1,localhost"
    os.environ["REQUESTS_CA_BUNDLE"]=str(HOME / "ca.pem")
    cred=ClientSecretCredential(env["AZURE_TENANT_ID"],env["AZURE_CLIENT_ID"],env["AZURE_CLIENT_SECRET"])
    from azure.mgmt.resource.resources import ResourceManagementClient
    ResourceManagementClient(cred, env["AZURE_SUBSCRIPTION_ID"]).resource_groups.create_or_update("rgs",{"location":"eastus"})
    st=StorageManagementClient(cred, env["AZURE_SUBSCRIPTION_ID"])
    a=st.storage_accounts.begin_create("rgs","myacct",{"location":"eastus","sku":{"name":"Standard_RAGRS"},"kind":"StorageV2"}).result()
    check("endpoint", a.primary_endpoints.blob=="https://myacct.blob.core.windows.net/", a.primary_endpoints.blob)
    keys=st.storage_accounts.list_keys("rgs","myacct").as_dict()["keys"]; check("keys", len(keys)==2)
    check("name taken", not st.storage_accounts.check_name_availability({"name":"myacct","type":"Microsoft.Storage/storageAccounts"}).name_available)
    st.blob_containers.create("rgs","myacct","armc",{"public_access":"None"})
    bs=BlobServiceClient(a.primary_endpoints.blob, credential=cred)
    check("arm container visible", [x.name for x in bs.list_containers()]==["armc"])
    bs.get_blob_client("armc","t.txt").upload_blob(b"tok")
    bk=BlobServiceClient(a.primary_endpoints.blob, credential=keys[0]["value"])
    check("shared key", bk.get_blob_client("armc","t.txt").download_blob().readall()==b"tok")
    try: BlobServiceClient(a.primary_endpoints.blob, credential=KEY).get_blob_client("armc","t.txt").download_blob(); check("wrong key", False)
    except HttpResponseError as e: check("wrong key", e.status_code==403)
    udk=bs.get_user_delegation_key(datetime.datetime.utcnow(), datetime.datetime.utcnow()+datetime.timedelta(hours=1))
    sas=generate_blob_sas("myacct","armc","t.txt",user_delegation_key=udk,permission=BlobSasPermissions(read=True),expiry=datetime.datetime.utcnow()+datetime.timedelta(hours=1))
    from azure.storage.blob import BlobClient
    check("user delegation sas", BlobClient.from_blob_url(bs.get_blob_client("armc","t.txt").url+"?"+sas).download_blob().readall()==b"tok")
    st.storage_accounts.delete("rgs","myacct")
    check("account gone", st.storage_accounts.check_name_availability({"name":"myacct","type":"Microsoft.Storage/storageAccounts"}).name_available)
run("token_and_arm", token_and_arm)
print("FAILURES:", fails)
sys.exit(1 if fails else 0)
