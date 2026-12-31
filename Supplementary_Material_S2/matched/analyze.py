"""Reconstruct endpoint and traffic metrics from events; compute stratified paired uncertainty."""
import argparse
import csv
import gzip
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np

ARMS=("CRT","AHA","LPHA","AHA-cache","AHA-on-demand")
COHORTS=("normal","loss","withdrawal")
TIME=("ready","first_accept","verified_return","full_return","native")
COUNT=("attempts","accepted_attempts","drained","reissued","unused","failed_transmissions")
LINKS=dict(zip("UDGI",("radio_up","radio_down","gw","isl")))

def equal(a,b):
    if a is None or b is None:
        assert a==b,(a,b)
    else:
        assert abs(a-b)<0.00002,(a,b)

def stats(a):
    v=np.asarray(a,dtype=float)
    v=v[np.isfinite(v)]
    if not len(v): return dict(n=0,mean=None,p95=None)
    return dict(n=len(v),mean=float(v.mean()),p95=float(np.percentile(v,95)))

def wilson(k,n):
    z=1.95996398454
    d=1+z*z/n
    c=(k/n+z*z/(2*n))/d
    h=z*math.sqrt(k/n*(1-k/n)/n+z*z/(4*n*n))/d
    return [max(0,c-h),min(1,c+h)]

def audit(folder,manifest):
    records=defaultdict(list)
    id_schedules={}
    with (folder/"episodes.csv").open(newline="",encoding="utf8") as f,gzip.open(folder/"events.jsonl.gz","rt",encoding="utf8") as tr:
        for row,line in zip(csv.DictReader(f),tr,strict=True):
            i,arm,s,ev=json.loads(line)
            assert str(i)==row["id"] and arm==row["scheme"] and s[0]==row["cohort"]
            if i in id_schedules: assert id_schedules[i]==s
            else: id_schedules[i]=s
            assert s[0]==COHORTS[i//manifest["per_cohort"]]
            assert int(row["cold"])==int(s[1])
            r={k:(float(row[k]) if row[k] else None) for k in TIME+COUNT+tuple(LINKS.values())+("setup_share","bits")}
            window=(i%manifest["per_cohort"])//100
            windows_per=(manifest["per_cohort"]+99)//100
            scope,_,size,setup=manifest["setup_windows"][COHORTS.index(s[0])*windows_per+window]
            assert scope==s[0]
            share=sum(setup[arm.split("-")[0]].values())*8/size
            equal(r["setup_share"],share)
            links=Counter()
            stages=Counter()
            events=defaultdict(list)
            drops=0
            for e in ev:
                kind,a,b,attempt,target,generation,*fields=e
                events[kind].append(e)
                if kind=="send":
                    stage,direction,length,payload,status=fields
                    assert a<1000 and b>=a and length>=payload>=0
                    charge=8*(length-payload)
                    links[direction]+=charge
                    stages[stage]+=charge
                    drops+=status=="lost"
            for k,v in LINKS.items(): equal(links[k],r[v])
            equal(r["bits"],share+sum(links.values()))
            equal(r["failed_transmissions"],drops)
            for key,code in (("ready","ready"),("first_accept","accept"),("verified_return","return"),("native","native")):
                v=events[code][0][1] if events[code] else None
                if v is not None:
                    assert v<=1000
                    if key=="ready": v+=0 if s[1] else 180
                equal(r[key],v)
            equal(r["accepted_attempts"],len(events["accept"]))
            equal(r["drained"],len(events["pool_drained"]))
            if arm=="CRT":
                assert not events["native"]
                assert len(events["consume"])==int(r["attempts"])
                commit={(e[3],e[4],e[5],e[2]) for e in events["cpu"] if e[6]=="target replay commit"}
                assert all((e[3],e[4],e[5],e[1]) in commit for e in events["accept"])
            if events["return"]:
                ret=events["return"][0]
                assert len(events["return"])==1 and any(e[3:6]==ret[3:6] and e[2]<=ret[1] for e in events["accept"])
                assert any(e[6]=="verify service return" and e[2]==ret[1] for e in events["cpu"])
                equal(r["full_return"],ret[1]+(0 if s[1] else 180))
            else:
                assert r["full_return"] is None
            assert ev[-1][0]=="end"
            assert (ev[-1][6]=="return")==bool(events["return"])
            if not events["return"]: equal(ev[-1][1],1000)
            r["failure_reason"]=None
            if not events["return"]:
                if events["wait"] and events["wait"][-1][2]==1000:
                    r["failure_reason"]="no_replacement_by_horizon"
                elif events["send"]:
                    last=events["send"][-1]
                    r["failure_reason"]="deadline_after_"+last[6]+"_"+last[10]
                else:
                    r["failure_reason"]="deadline_before_first_send"
            initial = [e for e in events["consume"] if e[5] == 1]
            exhausted = arm == "CRT" and len(initial) == 3
            entered = next((e for e in events["pool_drained"] if e[5] == 1), None)
            third_return = exhausted and any(e[3:6] == initial[-1][3:6] for e in events["return"])
            r.update(initial_pool_consumed=exhausted, initial_third_return=third_return,
                     initial_reissuance_entry=entered is not None)
            if entered:
                assert exhausted and not third_return and initial[-1][2] <= entered[2]
                for kind in ("accept", "return"):
                    later = next((e for e in events[kind] if e[5] > 1 and e[1] >= entered[2]), None)
                    r["from_consumption_" + kind] = later[1] - initial[-1][2] if later else None
                    r["from_reissuance_" + kind] = later[1] - entered[2] if later else None
            r.update(id=i,cold=s[1],stages=dict(stages),lost=drops>0,
                     attempted_recovery=bool(events["pool_drained"]),
                     remedied=any(e[5]>1 for e in events["return"]),
                     discarded=bool(events["unused_unavailable"]),reset=bool(events["context_reacquired"]))
            records[arm,s[0]].append(r)
    for arm in ARMS:
        for ci,name in enumerate(COHORTS):
            rows=records[arm,name]
            assert [e["id"] for e in rows]==list(range(ci*manifest["per_cohort"],(ci+1)*manifest["per_cohort"]))
    return records

def summarize(rows):
    n=len(rows)
    out={"N":n}
    for key in TIME:
        d=stats([e[key] for e in rows])
        d["wilson95"]=wilson(d["n"],n)
        out[key]=d
    for key in COUNT+tuple(LINKS.values())+("bits","setup_share"):
        out[key]=float(np.mean([e[key] for e in rows]))
    out["counts"]={k:sum(bool(row[k]) for row in rows) for k in ("cold","lost","attempted_recovery","remedied","discarded","reset")}
    out["counts"].update(retried=sum(e["attempts"]>1 for e in rows),
        accepted_without_return=sum(e["first_accept"] is not None and e["verified_return"] is None for e in rows),
        returned_after_drain=sum(e["attempted_recovery"] and e["remedied"] for e in rows),
        returned_after_discard=sum(e["discarded"] and e["remedied"] for e in rows),
        multiple_accepts=sum(e["accepted_attempts"]>1 for e in rows))
    out["failure_reason_counts"]=dict(Counter(e["failure_reason"] for e in rows if e["failure_reason"]))
    out["stages"]={stage:sum(e["stages"].get(stage,0) for e in rows)/n for stage in sorted(set().union(*(e["stages"] for e in rows)))}
    out["short_horizon_500"]={k:sum(e[k] is not None and e[k]<=500 for e in rows) for k in ("first_accept","verified_return")}
    return out

def interval(samples):
    return [float(x) for x in np.percentile(samples,[2.5,97.5])]

def uncertainty(records,selected,reps,rng):
    """Resample whole setup windows inside strata with the same indices for all arms."""
    keys=("first_accept","verified_return","bits")
    data={(a,k):np.array([e[k] for c in selected for e in records[a,c]],dtype=float) for a in ARMS for k in keys}
    n=len(records[ARMS[0],selected[0]])
    width=min(100,n)
    assert n%width==0
    nwin=n//width
    pairarms=("AHA","LPHA","AHA-cache","AHA-on-demand")
    def measures(ix):
        d={}
        for arm in ARMS:
            for key in keys[:2]:
                v=data[arm,key][ix]
                d[arm+"."+key+".p95"]=float(np.nanpercentile(v,95))
        for arm in pairarms:
            for key in keys:
                v=data["CRT",key][ix]-data[arm,key][ix]
                d["CRT-minus-"+arm+"."+key]=float(np.nanmean(v))
        return d
    baseline=measures(np.arange(n*len(selected)))
    sample=defaultdict(list)
    for _ in range(reps):
        windows=np.concatenate([j*n+rng.integers(nwin,size=nwin)*width for j in range(len(selected))])
        ix=(windows[:,None]+np.arange(width)).ravel()
        for key,v in measures(ix).items(): sample[key].append(v)
    out={k:dict(value=v,interval95=interval(sample[k])) for k,v in baseline.items()}
    for arm in pairarms:
        for key in keys:
            out["CRT-minus-"+arm+"."+key]["matched_n"]=int(np.isfinite(data["CRT",key]-data[arm,key]).sum())
    return out

def main(folder,outfile,reps):
    manifest=json.loads((folder/"run.json").read_text())
    records=audit(folder,manifest)
    result={"config":{k:v for k,v in manifest.items() if k!="setup_windows"},"bootstrap_repetitions":reps,
        "bootstrap_seed":202612013,"arms":{},"uncertainty":{}}
    for a in ARMS:
        sets={c:records[a,c] for c in COHORTS}
        sets["all"]=sum(sets.values(),[])
        result["arms"][a]={c:summarize(v) for c,v in sets.items()}
    # This secondary selection uses events in the proposed arm; all controls share its IDs.
    loss = records["CRT", "loss"]
    used = [e for e in loss if e["initial_pool_consumed"]]
    entered = [e for e in used if e["initial_reissuance_entry"]]
    third_returns = sum(e["initial_third_return"] for e in used)
    ids = {e["id"] for e in entered}
    result["initial_pool_consumption"] = {
        "loss_initiations": len(loss), "used_all_three": len(used),
        "returned_on_third": third_returns, "entered_reissuance": len(entered),
        "neither_by_horizon": len(used) - third_returns - len(entered)}
    result["reissuance_required"] = {
        "selector": "First-generation pool_drained after an unsuccessful third initial credential, CRT loss stratum",
        "n": len(entered),
        "elapsed_ms": {start: {kind: stats([e["from_" + start + "_" + kind] for e in entered])
                               for kind in ("accept", "return")}
                       for start in ("consumption", "reissuance")},
        "by_arm": {arm: summarize([e for e in records[arm, "loss"] if e["id"] in ids]) for arm in ARMS}}
    result["by_preparation_start"]={}
    for a in ARMS:
        rows=sum((records[a,c] for c in COHORTS),[])
        result["by_preparation_start"][a]={label:summarize([e for e in rows if e["cold"]==flag])
            for label,flag in (("at_trigger",True),("180ms_before",False))}
    rng=np.random.default_rng(202612013)
    for c in ("all",)+COHORTS:
        result["uncertainty"][c]=uncertainty(records,COHORTS if c=="all" else [c],reps,rng)
    outfile.write_text(json.dumps(result,indent=2,allow_nan=False),encoding="utf8")
    for a in ARMS:
        for c in ("all","normal","loss","withdrawal"):
            b=result["arms"][a][c]
            print(a,c,b["N"],*[f'{b[k]["n"]}/{b[k]["mean"]:.1f}/{b[k]["p95"]:.1f}' for k in ("first_accept","verified_return")],round(b["bits"]),b["counts"]["returned_after_drain"])
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--reps",type=int,default=500)
    args=p.parse_args()
    main(args.folder,args.output,args.reps)
