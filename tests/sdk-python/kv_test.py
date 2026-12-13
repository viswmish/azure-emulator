import sys
import os, base64, hashlib, traceback
from _emulator import PORT, MAIN, HOME, load_credentials, proxy_on, proxy_off
load_credentials()
proxy_on()
from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.keyvault import KeyVaultManagementClient
from azure.keyvault.secrets import SecretClient
from azure.keyvault.keys import KeyClient, KeyType, KeyCurveName, KeyRotationPolicy, KeyRotationLifetimeAction, KeyRotationPolicyAction
from azure.keyvault.keys.crypto import CryptographyClient, EncryptionAlgorithm, SignatureAlgorithm, KeyWrapAlgorithm
from azure.keyvault.certificates import CertificateClient, CertificatePolicy, CertificateContentType, WellKnownIssuerNames
from azure.core.exceptions import ResourceNotFoundError, ResourceExistsError, HttpResponseError
from cryptography.hazmat.primitives.serialization import pkcs12, Encoding, PrivateFormat, NoEncryption, BestAvailableEncryption
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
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

cred=DefaultAzureCredential()
sub=os.environ["AZURE_SUBSCRIPTION_ID"]
ResourceManagementClient(cred, sub).resource_groups.create_or_update("kvrg", {"location":"eastus"})
km=KeyVaultManagementClient(cred, sub)
v=km.vaults.begin_create_or_update("kvrg","myvault1",{"location":"eastus","properties":{"tenantId":os.environ["AZURE_TENANT_ID"],"sku":{"family":"A","name":"standard"},"accessPolicies":[]}}).result()
URL=v.properties.vault_uri
check("vault uri", URL=="https://myvault1.vault.azure.net/", URL)
check("name taken", km.vaults.check_name_availability({"name":"myvault1","type":"Microsoft.KeyVault/vaults"}).name_available is False)

def secrets():
    sc=SecretClient(URL, cred)
    s=sc.set_secret("s1","v1", content_type="text/plain", tags={"t":"1"})
    check("set", s.value=="v1" and s.properties.content_type=="text/plain" and s.properties.version)
    s2=sc.set_secret("s1","v2")
    check("get latest", sc.get_secret("s1").value=="v2")
    check("get version", sc.get_secret("s1", s.properties.version).value=="v1")
    check("versions", len(list(sc.list_properties_of_secret_versions("s1")))==2)
    for i in range(30): sc.set_secret(f"bulk{i}", "x")
    check("list paging", len(list(sc.list_properties_of_secrets()))==31)
    p=sc.update_secret_properties("s1", enabled=False)
    try: sc.get_secret("s1"); check("disabled 403", False)
    except HttpResponseError as e: check("disabled 403", e.status_code==403)
    sc.update_secret_properties("s1", enabled=True)
    b=sc.backup_secret("s1")
    sc.begin_delete_secret("s1").wait()
    try: sc.get_secret("s1"); check("deleted gone", False)
    except ResourceNotFoundError: check("deleted gone", True)
    check("deleted listed", [d.name for d in sc.list_deleted_secrets()]==["s1"])
    try: sc.set_secret("s1","x"); check("deleted conflict", False)
    except ResourceExistsError: check("deleted conflict", True)
    sc.begin_recover_deleted_secret("s1").wait()
    check("recovered", sc.get_secret("s1").value=="v2")
    sc.begin_delete_secret("s1").wait(); sc.purge_deleted_secret("s1")
    r=sc.restore_secret_backup(b); check("restore", r.name=="s1" and sc.get_secret("s1").value=="v2")

def keys():
    kc=KeyClient(URL, cred)
    k=kc.create_rsa_key("rsa1", size=2048)
    check("rsa", k.key_type=="RSA" and len(k.key.n)==256)
    cc=CryptographyClient(k, cred)
    r=cc.encrypt(EncryptionAlgorithm.rsa_oaep_256, b"plain")
    check("decrypt", cc.decrypt(EncryptionAlgorithm.rsa_oaep_256, r.ciphertext).plaintext==b"plain")
    d=hashlib.sha256(b"data").digest()
    sig=cc.sign(SignatureAlgorithm.rs256, d).signature
    check("verify", cc.verify(SignatureAlgorithm.rs256, d, sig).is_valid)
    pub=rsa.RSAPublicNumbers(int.from_bytes(k.key.e,"big"), int.from_bytes(k.key.n,"big")).public_key()
    pub.verify(sig, b"data", padding.PKCS1v15(), hashes.SHA256()); check("local verify rsa", True)
    w=cc.wrap_key(KeyWrapAlgorithm.rsa_oaep, b"k"*32)
    check("unwrap", cc.unwrap_key(KeyWrapAlgorithm.rsa_oaep, w.encrypted_key).key==b"k"*32)
    # remote-only path (by id, no local ops)
    rc=CryptographyClient(k.id, cred)
    check("remote encrypt", rc.decrypt(EncryptionAlgorithm.rsa_oaep, rc.encrypt(EncryptionAlgorithm.rsa_oaep, b"x").ciphertext).plaintext==b"x")
    e=kc.create_ec_key("ec1", curve=KeyCurveName.p_256)
    ecc=CryptographyClient(e.id, cred)
    sig=ecc.sign(SignatureAlgorithm.es256, d).signature
    pubk=ec.EllipticCurvePublicNumbers(int.from_bytes(e.key.x,"big"), int.from_bytes(e.key.y,"big"), ec.SECP256R1()).public_key()
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    pubk.verify(encode_dss_signature(int.from_bytes(sig[:32],"big"), int.from_bytes(sig[32:],"big")), b"data", ec.ECDSA(hashes.SHA256())); check("local verify ec", True)
    o=kc.create_oct_key("aes1", size=256, hardware_protected=True)
    oc=CryptographyClient(o.id, cred)
    r=oc.encrypt(EncryptionAlgorithm.a256_gcm, b"hello", additional_authenticated_data=b"aad")
    check("aes gcm", oc.decrypt(EncryptionAlgorithm.a256_gcm, r.ciphertext, iv=r.iv, authentication_tag=r.tag, additional_authenticated_data=b"aad").plaintext==b"hello")
    k2=kc.rotate_key("rsa1"); check("rotate", k2.properties.version!=k.properties.version)
    pol=kc.get_key_rotation_policy("rsa1"); check("default rotation policy", pol.lifetime_actions is not None)
    kc.update_key_rotation_policy("rsa1", KeyRotationPolicy(expires_in="P90D", lifetime_actions=[KeyRotationLifetimeAction(KeyRotationPolicyAction.rotate, time_after_create="P30D")]))
    check("rotation policy", kc.get_key_rotation_policy("rsa1").expires_in=="P90D")
    check("random bytes", len(kc.get_random_bytes(16))==16)
    kc.update_key_properties("ec1", key_operations=["verify"])
    try: ecc.sign(SignatureAlgorithm.es256, d); check("op forbidden", False)
    except HttpResponseError as e: check("op forbidden", e.status_code==403)
    # import
    priv=ec.generate_private_key(ec.SECP384R1())
    from azure.keyvault.keys import JsonWebKey
    n=priv.private_numbers()
    jwk=JsonWebKey(kty="EC", crv="P-384", x=n.public_numbers.x.to_bytes(48,"big"), y=n.public_numbers.y.to_bytes(48,"big"), d=n.private_value.to_bytes(48,"big"), key_ops=["sign","verify"])
    imp=kc.import_key("imported", jwk); check("import", imp.key.crv=="P-384")
    b=kc.backup_key("rsa1"); kc.begin_delete_key("rsa1").wait(); kc.purge_deleted_key("rsa1")
    check("restore key", len(list(kc.list_properties_of_key_versions(kc.restore_key_backup(b).name)))==2)
    check("list keys", sorted(x.name for x in kc.list_properties_of_keys())==["aes1","ec1","imported","rsa1"])

def certs():
    cc=CertificateClient(URL, cred)
    pol=CertificatePolicy(issuer_name=WellKnownIssuerNames.self, subject="CN=example.com", san_dns_names=["example.com","www.example.com"], validity_in_months=6)
    c=cc.begin_create_certificate("cert1", pol).result()
    check("cert created", c.name=="cert1" and c.cer and c.policy.subject=="CN=example.com", c)
    x=x509.load_der_x509_certificate(bytes(c.cer))
    check("cert subject", x.subject.rfc4514_string()=="CN=example.com")
    sc=SecretClient(URL, cred)
    sec=sc.get_secret("cert1")
    check("secret content type", sec.properties.content_type=="application/x-pkcs12")
    key, leaf, extra=pkcs12.load_key_and_certificates(base64.b64decode(sec.value), None)
    check("pfx loads", key is not None and leaf.fingerprint(hashes.SHA256())==x.fingerprint(hashes.SHA256()))
    kc=KeyClient(URL, cred)
    k=kc.get_key("cert1"); check("cert key managed", k.properties.managed is True)
    check("versions match", k.properties.version==c.properties.version==sec.properties.version)
    # pem
    pem_pol=CertificatePolicy(issuer_name="Self", subject="CN=pem", content_type=CertificateContentType.pem, key_type="EC", key_curve_name="P-256")
    cc.begin_create_certificate("cert2", pem_pol).result()
    s2=sc.get_secret("cert2").value
    check("pem secret", "BEGIN PRIVATE KEY" in s2 and "BEGIN CERTIFICATE" in s2)
    serialization.load_pem_private_key(s2.encode(), None)
    # import pfx made by cryptography (AES/PBES2)
    pk=rsa.generate_private_key(public_exponent=65537, key_size=2048)
    import datetime
    name=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "imported")])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pk.public_key()).serial_number(1).not_valid_before(now).not_valid_after(now+datetime.timedelta(days=30)).sign(pk, hashes.SHA256())
    pfx=pkcs12.serialize_key_and_certificates(b"x", pk, cert, None, BestAvailableEncryption(b"pw"))
    ic=cc.import_certificate("imp1", pfx, password="pw")
    check("import pfx", ic.policy.subject=="CN=imported", ic.policy.subject)
    pfx2=pkcs12.serialize_key_and_certificates(b"x", pk, cert, None, NoEncryption())
    check("import pfx noenc", cc.import_certificate("imp2", pfx2).name=="imp2")
    pem=pk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())+cert.public_bytes(Encoding.PEM)
    check("import pem", cc.import_certificate("imp3", pem, policy=CertificatePolicy.get_default()).name=="imp3" if False else cc.import_certificate("imp3", pem, policy=CertificatePolicy(issuer_name="Self", subject="CN=imported", content_type=CertificateContentType.pem)).name=="imp3")
    # unknown issuer + merge
    up=CertificatePolicy(issuer_name=WellKnownIssuerNames.unknown, subject="CN=merge")
    poller=cc.begin_create_certificate("merge1", up)
    op=cc.get_certificate_operation("merge1"); check("pending", op.status=="inProgress" and op.csr)
    csr=x509.load_der_x509_csr(bytes(op.csr))
    ca_key=rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "ca")])
    signed=x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_name).public_key(csr.public_key()).serial_number(5).not_valid_before(now).not_valid_after(now+datetime.timedelta(days=30)).sign(ca_key, hashes.SHA256())
    m=cc.merge_certificate("merge1", [signed.public_bytes(Encoding.DER)])
    check("merged", m.name=="merge1" and m.cer)
    cc.update_certificate_policy("cert1", CertificatePolicy(issuer_name="Self", subject="CN=example.com", validity_in_months=24))
    check("policy update", cc.get_certificate_policy("cert1").validity_in_months==24)
    nc=cc.begin_create_certificate("cert1", cc.get_certificate_policy("cert1")).result()
    check("new version", len(list(cc.list_properties_of_certificate_versions("cert1")))==2)
    cc.set_contacts([__import__("azure.keyvault.certificates", fromlist=["CertificateContact"]).CertificateContact(email="a@example.com")])
    check("contacts", cc.get_contacts()[0].email=="a@example.com")
    cc.create_issuer("iss1", "Test")
    check("issuer", cc.get_issuer("iss1").provider=="Test" and [i.name for i in cc.list_properties_of_issuers()]==["iss1"])
    b=cc.backup_certificate("cert2")
    cc.begin_delete_certificate("cert2").wait()
    try: kc.get_key("cert2"); check("cascade delete", False)
    except ResourceNotFoundError: check("cascade delete", True)
    cc.purge_deleted_certificate("cert2")
    check("restore cert", cc.restore_certificate_backup(b).name=="cert2" and sc.get_secret("cert2").value)
    check("list certs", sorted(x.name for x in cc.list_properties_of_certificates())==["cert1","cert2","imp1","imp2","imp3","merge1"])

def arm_children():
    s=km.secrets.create_or_update("kvrg","myvault1","armsecret",{"properties":{"value":"from-arm"}})
    check("arm secret", s.properties.secret_uri.endswith("/secrets/armsecret") and getattr(s.properties,"value",None) is None)
    check("arm secret dataplane", SecretClient(URL, cred).get_secret("armsecret").value=="from-arm")

for n,f in [("secrets",secrets),("keys",keys),("certs",certs),("arm",arm_children)]: run(n,f)
print("FAILS", fails)
sys.exit(1 if fails else 0)
