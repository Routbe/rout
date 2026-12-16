"""SPIFFE SVID mTLS with real openssl-issued certs (URI SAN spiffe://).
SPIRE itself absent locally = GAP; SVID format + mTLS authn/authz proven.
Negative: foreign trust-domain CA, unauthorized SPIFFE ID (valid CA),
no client cert. Server authorizes exact SPIFFE ID, not just any SVID."""
import os,socket,ssl,subprocess,threading
def sh(*a): subprocess.check_call(a,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def make_ca(d,name):
    sh("openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
       "-keyout",f"{d}/{name}-key.pem","-out",f"{d}/{name}.pem","-days","1","-subj",f"/CN={name}")
def make_svid(d,ca,cn,spiffe_id):
    sh("openssl","req","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
       "-keyout",f"{d}/{cn}-key.pem","-out",f"{d}/{cn}.csr","-subj",f"/CN={cn}")
    with open(f"{d}/{cn}.ext","w") as f: f.write(f"subjectAltName=URI:{spiffe_id}\nextendedKeyUsage=serverAuth,clientAuth\n")
    sh("openssl","x509","-req","-in",f"{d}/{cn}.csr","-CA",f"{d}/{ca}.pem","-CAkey",f"{d}/{ca}-key.pem",
       "-CAcreateserial","-out",f"{d}/{cn}.pem","-days","1","-extfile",f"{d}/{cn}.ext")
def san(cert):
    return subprocess.check_output(["openssl","x509","-in",cert,"-noout","-ext","subjectAltName"],text=True)
def run(d):
    make_ca(d,"rout-ca"); make_ca(d,"foreign-ca")
    make_svid(d,"rout-ca","edge","spiffe://rout.be/edge")
    make_svid(d,"rout-ca","app","spiffe://rout.be/rout-app")
    make_svid(d,"rout-ca","admin","spiffe://rout.be/rout-admin")
    make_svid(d,"foreign-ca","evil","spiffe://evil.example/rout-app")
    results={}
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(f"{d}/edge.pem",f"{d}/edge-key.pem")
    ctx.load_verify_locations(f"{d}/rout-ca.pem"); ctx.verify_mode=ssl.CERT_REQUIRED
    srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    srv.bind(("127.0.0.1",0)); srv.listen(8); port=srv.getsockname()[1]
    def serve():
        for _ in range(4):
            try:
                c,_=srv.accept()
                try:
                    t=ctx.wrap_socket(c,server_side=True)
                    peer=t.getpeercert(); uris=[v for k,v in peer.get("subjectAltName",()) if k=="URI"]
                    ok=uris==["spiffe://rout.be/rout-app"]  # exact-ID authz
                    t.sendall(b"OK" if ok else b"DENY-ID"); t.close()
                except Exception: pass
            except Exception: break
    th=threading.Thread(target=serve,daemon=True); th.start()
    def client(cert=None):
        c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.minimum_version=ssl.TLSVersion.TLSv1_3
        c.load_verify_locations(f"{d}/rout-ca.pem"); c.check_hostname=False
        if cert: c.load_cert_chain(f"{d}/{cert}.pem",f"{d}/{cert}-key.pem")
        try:
            with c.wrap_socket(socket.create_connection(("127.0.0.1",port),timeout=5)) as t:
                return t.recv(16).decode()
        except Exception as e: return f"TLS-FAIL:{type(e).__name__}"
    results["valid_app"]=client("app")
    results["admin_id_denied"]=client("admin")
    results["foreign_ca"]=client("evil")
    results["no_cert"]=client(None)
    srv.close(); return results
