"""Measure unit operations and derive an explicit, non-overlapping cost ledger."""
import hashlib
import hmac
import json
import os
import platform
import statistics
import sys
import time
from collections import Counter
from pathlib import Path
import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import evaluate as s2
import benchmark_crt_ablation as pair
import public_paths as pub
from groups import A,L,openssl_version

def profile():
    workloads={}
    ledger={}
    def register(name,fun,loops=1000):
        workloads.setdefault(name,(fun,loops))
        return name
    fix=pair.fixture_for(3)
    ns=[t.modulus for t in fix.targets]
    residues=[s2.residue(n,128,t.identity)[0] for n,t in zip(ns,fix.targets)]
    token=s2.crt(residues,ns)
    key=os.urandom(16)
    ek,mk=s2.traffic_keys(key)
    iv=os.urandom(16)
    ct=s2.encrypt(ek,s2.PAYLOAD,iv)
    packed=s2.PREFIX+b"handover"+token.to_bytes(60,"big")+s2.IDR+ct
    tag=hmac.digest(mk,packed,"sha256")[:20]
    def verify():
        if not hmac.compare_digest(hmac.digest(mk,packed,"sha256")[:20],tag):
            raise ValueError("MAC")
    assert len(packed)==363
    aead=AESGCM(key)
    nonce=os.urandom(12)
    msg=key+s2.EXP
    aad=pair.ticket_aad(s2.IDR,fix.targets[0].identity)
    enc=aead.encrypt(nonce,msg,aad)
    assert aead.decrypt(nonce,enc,aad)==msg and s2.decrypt(ek,ct)==s2.PAYLOAD
    register("mod",lambda:token%ns[0],20000)
    register("crt",lambda:s2.crt(residues,ns),300)
    register("session",lambda:s2.session_key(key,key,s2.EXP,s2.IDR,fix.targets[0].identity))
    register("traffic",lambda:s2.traffic_keys(key))
    register("mac.make",lambda:hmac.digest(mk,packed,"sha256")[:20])
    register("mac.verify",verify)
    register("ctr.encrypt",lambda:s2.encrypt(ek,s2.PAYLOAD,iv))
    register("ctr.decrypt",lambda:s2.decrypt(ek,ct))
    register("gcm.seal",lambda:aead.encrypt(nonce,msg,aad))
    register("gcm.open",lambda:aead.decrypt(nonce,enc,aad))
    ledger["CRT.router"]=dict(traffic=1,**{"mac.make":1,"ctr.encrypt":1})
    ledger["CRT.target"]=dict(mod=1,session=1,traffic=1,**{"mac.verify":1,"ctr.decrypt":1})

    a=pub.Aha()
    au,prev=a.enroll(0,False),a.enroll(1,True)
    stamp=pub.fixed(42,4)
    ar,z=a.access_request(au,prev,stamp)
    ap,key_a=a.access_reply(au,prev,ar,stamp,42)
    assert key_a==a.access_finish(au,prev,ar,z,ap,42)
    l=pub.Lpha()
    lu,lt=l.enroll(0,False),l.enroll(1,True)
    target_id=pub.ident(2,13)
    group_name={id(A):"A",id(L):"L"}
    original={n:getattr(pub,n) for n in ("hs","digest","mask4")}
    multiples={id(c):c.mul for c in (A,L)}
    active=""
    def tracked(name,f,args,stem):
        # Each public hash-to-scalar or mask is one *complete* operation.
        def call():
            current={n:getattr(pub,n) for n in original}
            try:
                for n,v in original.items(): setattr(pub,n,v)
                return f(*args)
            finally:
                for n,v in current.items(): setattr(pub,n,v)
        # Timer must not contain the temporary instrumentation itself.
        if name=="digest":
            direct=lambda:hashlib.sha256(args[0]+b"".join(args[1:])).digest()[:20]
        elif name=="hs":
            direct=lambda:int.from_bytes(hashlib.sha256(args[1]+b"".join(args[2:])).digest()[:20],"big")%args[0].n
        else:
            direct=lambda:b"".join(hashlib.sha256(b"4"+args[0]+bytes([i])).digest()[:20] for i in range(8))[:148]
        key=register(stem,direct)
        ledger[active][key]+=1
        return call()
    def d(label,*parts):
        return tracked("digest",original["digest"],(label,*parts),active.split(".")[0]+".hash."+str(len(label)+sum(map(len,parts))))
    def h(curve,label,*parts):
        return tracked("hs",original["hs"],(curve,label,*parts),group_name[id(curve)]+".scalarhash."+str(len(label)+sum(map(len,parts))))
    def mask(point):
        return tracked("mask4",original["mask4"],(point,),"L.mask.128to148")
    def make_mul(curve):
        def observe(k,point=None):
            fun=multiples[id(curve)]
            name=group_name[id(curve)]+(".fixed" if point is None else ".variable")
            register(name,lambda:fun(k,point),40)
            ledger[active][name]+=1
            return fun(k,point)
        return observe
    pub.digest,pub.hs,pub.mask4=d,h,mask
    for c in (A,L): c.mul=make_mul(c)
    def stage(label,fn,*args):
        nonlocal active
        active=label
        ledger.setdefault(label,Counter())
        return fn(*args)
    try:
        vec=stage("A.prev",a.vector,ar,key_a,target_id)
        ch,at=stage("A.target",a.challenge,vec,prev.identity,target_id,stamp)
        resp,am=stage("A.mobile",a.respond,ar,z,key_a,ch,stamp,42)
        stage("A.target",a.accept,vec,at,resp,42)
        assert am==at
        adv=(lt.cert,lt.pub)
        req,st=stage("L.mobile",l.request,lu,adv,stamp)
        rep,lk=stage("L.target",l.accept,lt,req,stamp,42,set())
        assert lk==stage("L.mobile",l.finish,adv,st,rep,42,set())
    finally:
        for n,v in original.items(): setattr(pub,n,v)
        for c in (A,L): del c.mul
    result={}
    for name,(f,count) in workloads.items():
        for _ in range(min(count,20)): f()
        vals=[]
        for _ in range(9):
            start=time.perf_counter_ns()
            for _ in range(count): f()
            vals.append((time.perf_counter_ns()-start)/count/1000)
        result[name]={"median_us":statistics.median(vals),"batch_us":vals,"loops":count}
    totals={role:sum(result[key]["median_us"]*n for key,n in counts.items()) for role,counts in ledger.items()}
    for curve,fixed_total,hash_total in (("A",3,10),("L",10,10)):
        keys=Counter()
        for role,counts in ledger.items():
            if role.startswith(curve+"."): keys.update(counts)
        assert sum(n for k,n in keys.items() if k.endswith((".fixed",".variable")))==fixed_total
        assert sum(n for k,n in keys.items() if "hash" in k or "mask" in k)==hash_total
    return {"host":"Intel Core i9-12900H","os":platform.platform(),"python":sys.version.split()[0],
        "cryptography":cryptography.__version__,"ec_library":openssl_version,"units":result,"role_counts":ledger,
        "role_us":totals,"gcm_aad_bytes":len(aad)}

if __name__=="__main__":
    dest=Path(sys.argv[1]) if len(sys.argv)>1 else HERE/"data"/"primitive.json"
    with dest.open("x",encoding="utf8") as f:
        output=profile()
        json.dump(output,f,indent=2)
    print(output["role_us"])
