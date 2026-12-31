"""Implement role transitions at the matching network events."""
import dataclasses
import hashlib
import hmac
import os
import sys
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from public_paths import Aha,Lpha,equal,fixed,fresh
from network import Deadline,Lost
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
import evaluate as old
import benchmark_crt_ablation as pair

def service_seal(key,label,payload):
    secret=hmac.digest(key,b"CEE common application "+label,"sha256")[:16]
    nonce=os.urandom(12)
    return nonce+AESGCM(secret).encrypt(nonce,payload,label)

def service_open(key,label,packet):
    secret=hmac.digest(key,b"CEE common application "+label,"sha256")[:16]
    return AESGCM(secret).decrypt(packet[:12],packet[12:],label)


class Background:
    """One installed population of router, serving satellite and six eligible targets."""
    def __init__(self,window):
        self.window=window
        self.fixture=pair.fixture_for(6)
        self.a=Aha()
        self.au=self.a.enroll(10,False)
        self.previous=self.a.enroll(11,True)
        self.na=[self.a.enroll(i+20,True) for i in range(6)]
        self.l=Lpha()
        self.lu=self.l.enroll(10,False)
        self.nl=[self.l.enroll(i+20,True) for i in range(6)]
        # Deployment scenario: common suite and authority trust anchors preinstalled.
        # Account explicit management payload bytes; underlying secure-channel framing excluded.
        self.setup_bytes={"CRT":{"roots_and_moduli":2*(13+16)+6*(13+16+20)},
                          "AHA":{"registration":8*(13+40+40+40+20)},
                          "LPHA":{"registration":7*(20+128+20+20)}}
        # One scheduled LPHA rekey per window. Validate received certificates on all roles.
        new=Lpha()
        user,up=new.update(self.l,self.lu,False)
        changed=[new.update(self.l,t,True) for t in self.nl]
        self.setup_bytes["LPHA"]["key_update"]=sum(sum(map(len,m)) for m in [up]+[m for _,m in changed])
        self.l,self.lu,self.nl=new,user,[c for c,_ in changed]

    def share(self,scheme):
        return 8*sum(self.setup_bytes[scheme.split("-")[0]].values())/self.window


def request_tag(key, role, body):
    mac_key = old.traffic_keys(key)[1]
    return hmac.digest(mac_key, old.PREFIX + role + body, "sha256")[:20]

def make_uplink(f,stamp):
    nonce=os.urandom(16)
    body=old.IDR+nonce+stamp
    return body+request_tag(f.router_key,b"access",body)

def relay(f,m1,pending):
    sid=(500).to_bytes(13,"big")
    body=sid+m1
    pending[m1[13:29]]=m1[:13]
    return body+request_tag(f.serving_key,b"relay",body)

def issue(f,m2,now):
    body,tag=m2[:-20],m2[-20:]
    equal(request_tag(f.serving_key,b"relay",body),tag)
    m1=body[13:]
    equal(request_tag(f.router_key,b"access",m1[:-20]),m1[-20:])
    equal(m1[:13],old.IDR)
    fresh(m1[29:33],now)
    nonce=m1[13:29]
    old.EXP=(now//1000+60).to_bytes(4,"big")
    token,masters=pair.issue_crt_material(f)
    entries=b"".join(t.identity+k for t,k in zip(f.targets,masters))
    serving=os.urandom(16)
    rc,rt=old.seal(f.router_key,b"router-down",b"",nonce+token+old.EXP+entries+serving)
    mobile=rc+rt
    sc,st=old.seal(f.serving_key,b"satellite-down",nonce,old.IDR+serving,mobile)
    return nonce+sc+mobile+st

def downlink(f,message,pending):
    nonce=message[:16]
    router_id=pending[nonce]
    split=16+16+13+16
    mobile=message[split:-20]
    fields=old.open_message(f.serving_key,b"satellite-down",nonce,message[16:split],message[-20:],mobile)
    equal(fields[:13],router_id)
    del pending[nonce]
    return mobile

def read_cache(f,packet,nonce):
    fields=old.open_message(f.router_key,b"router-down",b"",packet[:-20],packet[-20:])
    equal(fields[:16],nonce)
    m=len(f.targets)
    end=16+20*m
    assert len(fields)==end+4+29*m+16
    masters={}
    for j,t in enumerate(f.targets):
        start=end+4+j*29
        equal(fields[start:start+13],t.identity)
        masters[t.identity]=fields[start+13:start+29]
    return pair.RouterCache(fields[16:end],fields[end:end+4],masters,{})

def crt_prepare(e,bg,ids):
    f=dataclasses.replace(bg.fixture,targets=tuple(bg.fixture.targets[i] for i in ids))
    while True:
        pending={}
        try:
            m=e.cpu("router preparation",make_uplink,f,e.stamp())
            m1,=e.hop("crt.request","U",m)
            m=e.cpu("serving relay",relay,f,m1,pending)
            m2,=e.hop("crt.relay","G",m)
            m=e.cpu("gateway issuance",issue,f,m2,e.now())
            packet,=e.hop("crt.downlink","G",m)
            m=e.cpu("serving unpack",downlink,f,packet,pending)
            packet,=e.hop("crt.forward","D",m)
            cache=e.cpu("router unpack",read_cache,f,packet,m1[13:29])
            e.generation+=1
            e.event("issued",e.t,e.t,len(ids))
            return cache,set(cache.masters)
        except Lost:
            continue

def crt_attempt(e,bg,cache,unused):
    target=bg.fixture.targets[e.target]
    pkt=e.cpu("router activation",pair.consume_and_activate,"crt",cache,target.identity,e.now()//1000,unused)
    e.event("consume",e.t,e.t)
    packet,=e.hop("crt.activation","U",pkt,256)
    parsed=e.cpu("parse activation",pair.parse_activation,"crt",packet)
    record=parsed.router_id+parsed.material
    e.cpu("target replay lookup",e.precheck,record)
    def validate():
        key,expiry=pair.recover_crt(target,parsed,e.now()//1000)
        body=old.open_message(key,b"handover",parsed.material+parsed.router_id,parsed.ciphertext,parsed.tag)
        return body,key,expiry
    body,remote,exp=e.cpu("target crypto",validate)
    e.cpu("target replay commit",e.commit,record,exp,pair.CLOCK_SKEW,pair.MAX_LIFETIME)
    e.mark("accept")
    equal(body,old.PAYLOAD)
    return cache.masters[target.identity],remote

def aha_prepare(e,b):
    while True:
        try:
            msg,z=e.cpu("access request",b.a.access_request,b.au,b.previous,e.stamp())
            req=e.hop("aha.access.up","U",msg)
            msg,key=e.cpu("access target",b.a.access_reply,b.au,b.previous,req,e.stamp(),e.now())
            reply=e.hop("aha.access.down","D",msg)
            local=e.cpu("access mobile",b.a.access_finish,b.au,b.previous,req,z,reply,e.now())
            equal(local,key)
            return req,z,local,key
        except Lost:
            continue

def application_request(e,key):
    data=e.cpu("protect service request",service_seal,key,b"up",old.PAYLOAD)
    pkt,=e.hop("service.request","U",data,256)
    return pkt

def aha_vector(e,b,context,target_id):
    req,_,_,previous=context
    target=b.na[target_id].identity
    data=e.cpu("previous vector",b.a.vector,req,previous,target,e.scheme!="AHA-cache")
    return e.hop("aha.vector","I",data)

def aha_attempt(e,b,context,vectors):
    req,z,local,_=context
    target=b.na[e.target].identity
    include=e.scheme!="AHA-cache"
    # A vector is specific to a target and an access context. Consume it on use.
    vec=vectors.pop(e.target,None)
    if vec is None:
        vec=aha_vector(e,b,context,e.target)
    ch,remote=e.cpu("new target",b.a.challenge,vec,b.previous.identity,target,e.stamp(),None if include else req[2])
    challenge=e.hop("aha.challenge","D",ch)
    resp,master=e.cpu("user response",b.a.respond,req,z,local,challenge,e.stamp(),e.now())
    e.mark("native")
    # The mobile queues the service packet behind its response, without an invented ACK.
    dt=None
    try:
        response=e.hop("aha.final","U",resp)
    except Lost:
        dt=e.t
    departure=e.last_send
    if dt is None:
        e.cpu("verify final",b.a.accept,vec,remote,response,e.now())
        e.mark("accept")
    target_time=e.t
    e.t=departure
    try:
        payload=application_request(e,master)
    finally:
        e.t=max(e.t,target_time)
    if dt is not None:
        raise Lost
    equal(e.cpu("open service request",service_open,remote,b"up",payload),old.PAYLOAD)
    return master,remote

def broadcast(e,b,i):
    t=b.nl[i]
    return e.hop("lpha.broadcast","D",(t.cert,t.pub))

def lpha_attempt(e,b,adverts,remote_seen,local_seen):
    i=e.target
    if i not in adverts:
        adverts[i]=broadcast(e,b,i)
    advert=adverts[i]
    data,state=e.cpu("user request",b.l.request,b.lu,advert,e.stamp())
    req=e.hop("lpha.request","U",data)
    rep,remote=e.cpu("verify and establish",b.l.accept,b.nl[i],req,e.stamp(),e.now(),remote_seen[i])
    e.mark("accept")
    reply=e.hop("lpha.reply","D",rep)
    master=e.cpu("verify target reply",b.l.finish,advert,state,reply,e.now(),local_seen)
    e.mark("native")
    payload=application_request(e,master)
    equal(e.cpu("open service request",service_open,remote,b"up",payload),old.PAYLOAD)
    return master,remote

def run_episode(e,b):
    remaining=set()
    adverts={}
    vectors={}
    remote_seen=[set() for _ in range(6)]
    local_seen=set()
    ids=(0,1,2)
    was_reset=False
    try:
        if e.scheme=="CRT":
            cache,remaining=crt_prepare(e,b,ids)
        elif e.scheme.startswith("AHA"):
            context=aha_prepare(e,b)
            if e.scheme!="AHA-on-demand":
                # The first predicted target is known when preparation starts.
                # The trusted ISL remains available even when that target later withdraws.
                vectors[ids[0]]=aha_vector(e,b,context,ids[0])
        else:
            # Obtain only the first eligible target's public advertisement.
            # Fetch another one if the selected target changes after the trigger.
            while not adverts:
                e.wait_targets()
                i=e.schedule.available(e.t)[0]
                try: adverts[i]=broadcast(e,b,i)
                except Lost: pass
        e.ready=e.t
        e.event("ready",e.t,e.t)
        e.t=max(0.,e.t)
        while e.t<1000:
            e.wait_targets()
            avail=e.schedule.available(e.t)
            if e.scheme=="CRT":
                usable=[i for i in avail if b.fixture.targets[i].identity in remaining]
                expired=int.from_bytes(cache.expiry,"big") < e.now()//1000
                if expired: usable=[]
                if not usable:
                    if expired:
                        e.event("expired_pool",e.t,e.t,len(remaining))
                    elif not remaining:
                        e.drained+=1
                        e.event("pool_drained",e.t,e.t)
                    else:
                        e.event("unused_unavailable",e.t,e.t,len(remaining))
                    e.unused+=len(remaining)
                    e.target=-1
                    cache,remaining=crt_prepare(e,b,avail)
                    e.reissued+=1
                    continue
                target=usable[0]
            else:
                target=avail[e.attempt%len(avail)]
                if e.scheme.startswith("AHA") and e.schedule.cohort=="withdrawal" and e.schedule.reset_context and not was_reset:
                    context=aha_prepare(e,b)
                    vectors.clear()
                    was_reset=True
                    e.event("context_reacquired",e.t,e.t)
            e.target=target
            e.attempt+=1
            try:
                if e.scheme=="CRT": local,remote=crt_attempt(e,b,cache,remaining)
                elif e.scheme.startswith("AHA"): local,remote=aha_attempt(e,b,context,vectors)
                else: local,remote=lpha_attempt(e,b,adverts,remote_seen,local_seen)
                equal(local,remote)
                # Echo generation and authentication actually execute; common plaintext is 32 bytes.
                packet=e.cpu("generate protected return",lambda:service_seal(remote,b"down",hashlib.sha256(old.PAYLOAD).digest()))
                received,=e.hop("service.return","D",packet,32)
                clear=e.cpu("verify service return",service_open,local,b"down",received)
                equal(clear,hashlib.sha256(old.PAYLOAD).digest())
                e.mark("return")
                break
            except Lost:
                continue
    except Deadline:
        pass
    e.unused+=len(remaining)
    e.event("end",e.t,e.t,"return" if e.returned is not None else "horizon")
    return e
