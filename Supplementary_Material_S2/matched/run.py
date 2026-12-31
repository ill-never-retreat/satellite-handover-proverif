"""Run deterministic paths, paired pilot, or the matched lifecycle study."""
import argparse
import csv
import dataclasses
import gzip
import json
import os
import random
import statistics
import tempfile
from pathlib import Path

from network import Clock,COHORTS,SCHEMES,Schedule,connect
from roles import Background,run_episode,crt_prepare,crt_attempt,service_seal,service_open
from public_paths import equal
import evaluate as old

FIELDS=("cohort","id","block","scheme","cold","Nprep","ready","first_accept","verified_return",
        "full_return","native","attempts","accepted_attempts","drained","reissued","unused",
        "initial_unavailable","failed_transmissions","bits","setup_share","radio_up","radio_down","gw","isl")
HERE=Path(__file__).resolve().parent

def stats(e,b):
    def val(v):
        return "" if v is None else round(v,6)
    return dict(zip(FIELDS,(e.schedule.cohort,e.identifier,e.identifier//100,e.scheme,int(e.schedule.cold),
        e.generation,val(None if e.ready is None else e.ready-e.start),val(e.accepted),val(e.returned),
        val(None if e.returned is None else e.returned-e.start),val(e.native[0] if e.native else None),
        e.attempt,len(e.accepted_attempts),e.drained,e.reissued,e.unused,int(e.initial_unavailable),e.drops,
        round(e.charge,6),b.share(e.scheme),*[e.bylink.get(k,0) for k in ("U","D","G","I")]), strict=True))

def run_batch(folder,n,seed):
    folder.mkdir(parents=True,exist_ok=False)
    manifests=[]
    with tempfile.TemporaryDirectory(dir=folder) as temporary, \
         (folder/"episodes.csv").open("x",newline="",encoding="utf8") as summary, \
         gzip.open(folder/"events.jsonl.gz","xt",encoding="utf8",compresslevel=2) as raw:
        db=connect(Path(temporary)/"replay.sqlite")
        writer=csv.DictWriter(summary,fieldnames=FIELDS)
        writer.writeheader()
        for ci,cohort in enumerate(COHORTS):
            for index in range(n):
                if index%100==0:
                    b=Background(min(100,n-index))
                    manifests.append([cohort,index,b.window,b.setup_bytes])
                identifier=ci*n+index
                s=Schedule.sample(index,cohort,seed)
                order=list(SCHEMES)
                random.Random(seed+identifier).shuffle(order)
                for scheme in order:
                    e=run_episode(Clock(s,identifier,scheme,b.share(scheme),db),b)
                    record=stats(e,b)
                    writer.writerow(record)
                    raw.write(json.dumps([identifier,scheme,dataclasses.astuple(s),e.events],separators=(",",":"))+"\n")
                if (index+1)%1000==0:
                    print(cohort,index+1,flush=True)
        db.close()
    (folder/"run.json").write_text(json.dumps({"per_cohort":n,"seed":seed,"protocols":SCHEMES,
        "horizon_ms":1000,"timeout_ms":50,"one_way_ms":10,"bitrate":1000000,
        "service_request_B":256,"service_response_B":32,"setup_windows":manifests},indent=1),encoding="utf8")

def deterministic(folder):
    folder.mkdir(parents=True,exist_ok=False)
    schedules={
        "normal":Schedule("normal",False,"",0,0,0,False),
        "cold":Schedule("normal",True,"",0,0,0,False),
        "expired":Schedule("normal",False,"",0,0,0,False,stale=True),
        "prep_loss":Schedule("normal",False,"",0,0,0,False,True),
        "activation_loss":Schedule("loss",False,"U",-1,40,0,False),
        "return_loss":Schedule("loss",False,"D",-1,40,0,False),
        "drained":Schedule("loss",False,"U",-1,150,0,False),
        "recovery_loss":Schedule("loss",False,"U",-1,150,0,False,False,True),
        "unavailable":Schedule("withdrawal",False,"",0,0,120,True),
        "permanent_withdrawal":Schedule("withdrawal",False,"",0,0,1200,True),
        "return_absent":Schedule("loss",False,"D",-1,1200,0,False)}
    rows={}
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        dbpath=Path(tmp)/"durable.sqlite"
        db=connect(dbpath)
        b=Background(100)
        for i,(key,s) in enumerate(schedules.items()):
            rows[key]={}
            for arm in SCHEMES:
                e=run_episode(Clock(s,i,arm,b.share(arm),db),b)
                rows[key][arm]={"summary":stats(e,b),"trace":e.events}
                if key in ("normal","cold","prep_loss","activation_loss","return_loss","drained","recovery_loss","unavailable"):
                    assert e.returned is not None,(key,arm)
                elif key=="permanent_withdrawal":
                    assert e.returned is None and e.accepted is None
                if arm=="CRT":
                    if key=="normal":
                        sends=[event for event in e.events if event[0]=="send"]
                        assert 8*sum(ev[8] for ev in sends[:4])==5264
                        assert (sends[4][8]-sends[4][9])*8==872
                    if key=="activation_loss": assert e.accepted_attempts[0]>1
                    if key=="return_loss": assert e.accepted_attempts[0]==1 and e.attempt>1
                    if key in ("drained","recovery_loss"):
                        assert e.drained>=1 and e.reissued>=1
                    if key=="expired": assert e.reissued>=1 and e.returned is not None and any(x[0]=="expired_pool" for x in e.events)
                    if key=="recovery_loss": assert any(x[0]=="send" and x[5]==2 and x[10]=="lost" for x in e.events)
                    if key=="unavailable": assert e.unused>=3 and e.drained==0
                    if key=="return_absent": assert e.accepted is not None and e.returned is None
                if key=="normal" and arm.startswith("AHA"):
                    evec=next(ev for ev in e.events if ev[0]=="send" and ev[6]=="aha.vector")
                    assert evec[8]==(113 if arm=="AHA-cache" else 153)
            assert rows[key]["CRT"]["summary"]["native"]==""
        # Actual three-target reuse of one fresh bundle without loss.
        er=Clock(schedules["normal"],100,"CRT",0,db)
        cache,remaining=crt_prepare(er,b,(0,1,2))
        er.t=0
        reuse=[]
        for i in range(3):
            er.target=i
            er.attempt=i+1
            local,remote=crt_attempt(er,b,cache,remaining)
            result=service_seal(remote,b"down",b"x"*32)
            packet,=er.hop("service.return","D",result,32)
            equal(service_open(local,b"down",packet),b"x"*32)
            reuse.append(er.charge)
        assert not remaining and reuse==[5264+(872+224)*i for i in (1,2,3)]
        before=db.execute("SELECT count(*) FROM accepted").fetchone()[0]
        db.close()
        db=connect(dbpath)
        assert db.execute("SELECT count(*) FROM accepted").fetchone()[0]==before
        db.close()
    (folder/"paths.json").write_text(json.dumps({"cases":rows,"reuse_bits":reuse,"durable_after_reopen":before},indent=1),encoding="utf8")
    print("Deterministic cases",len(schedules)*len(SCHEMES),"reuse",reuse,"persisted",before)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=("paths","pilot","formal"))
    p.add_argument("out",type=Path)
    args=p.parse_args()
    if args.mode=="paths": deterministic(args.out)
    else: run_batch(args.out,30 if args.mode=="pilot" else 5000,202612011 if args.mode=="pilot" else 202612012)
