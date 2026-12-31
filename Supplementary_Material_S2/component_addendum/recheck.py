"""Recompute component, encoding and matched-schedule tables from recorded data."""
import argparse
from collections import defaultdict
import csv, gzip, hashlib, io, json, math
from pathlib import Path
from statistics import median, mean
import zipfile
import numpy as np


def read_s2(path):
    """Read the distributed input files without extracting or executing them."""
    if path.is_file():
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if not n.endswith("/")]
            roots = [n[:-len("MANIFEST.json")] for n in names
                     if n.split("/")[-1] == "MANIFEST.json"]
            if len(roots) != 1 or len(names) != len(set(names)):
                raise ValueError("Expected one S2 manifest and unique filenames")
            root = roots[0]
            return {n[len(root):]: z.read(n) for n in names if n.startswith(root)}
    if (path / "MANIFEST.json").is_file():
        # Only read files under this directory that are named in the two lists.
        root = path.resolve()
        def get(name):
            f = (root / name).resolve()
            if not f.is_relative_to(root) or not f.is_file():
                raise ValueError("Missing or invalid S2 path " + name)
            return f.read_bytes()
        files = {"MANIFEST.json": get("MANIFEST.json")}
        for name in json.loads(files["MANIFEST.json"])["sha256"]:
            files[name] = get(name)
        for line in files["EXTENSION_SHA256SUMS.txt"].decode("utf-8").splitlines():
            if line:
                name = line.split("  ", 1)[1]
                files[name] = get(name)
        return files
    if (path / "S2_MANIFEST.json").is_file():
        return {f.name.removeprefix("S2_").replace("__", "/"): f.read_bytes()
                for f in path.glob("S2_*") if f.is_file() and not f.is_symlink()}
    raise ValueError("Supply the S2 directory, its ZIP file or the directory of separate S2_ files")


def verify(inputs):
    manifest = json.loads(inputs["MANIFEST.json"])
    if manifest.get("artifact") != "Supplementary_Material_S2":
        raise ValueError("The input is not Supplementary Material S2")

    def check(name, expected):
        if name not in inputs or hashlib.sha256(inputs[name]).hexdigest() != expected:
            raise ValueError("Missing file or SHA-256 mismatch for " + name)

    def listing(name):
        pairs = [line.split("  ", 1) for line in inputs[name].decode("utf-8").splitlines() if line]
        entries = {path: digest for digest, path in pairs}
        if len(entries) != len(pairs):
            raise ValueError("Repeated filename in " + name)
        return entries

    for name, digest in manifest["sha256"].items():
        check(name, digest)
    extra = listing("EXTENSION_SHA256SUMS.txt")
    for name, digest in extra.items():
        check(name, digest)
    component = listing("component_addendum/SHA256SUMS.txt")
    for name, digest in component.items():
        if extra.get("component_addendum/" + name) != digest:
            raise ValueError("Conflicting component digest for " + name)
    coverage = set(manifest["sha256"]) | set(extra)
    if (len(coverage) != 49 or len(extra) != 18 or len(component) != 14 or
            set(manifest["sha256"]) & set(extra)):
        raise ValueError("Incomplete S2 checksum coverage")


def medians(records,key="batch_us"):
    m={}
    for name,record in records.items():
        values=record[key]
        assert len(values)==9
        assert median(values)==record["median_us"]
        m[name]=median(values)
    return m


def operations(inputs, timings=None):
    def timing_record(name):
        if timings is not None:
            return json.loads((timings / (name + ".json")).read_bytes())
        return json.loads(inputs["component_addendum/raw/" + name + ".json"])
    u, h, p = [timing_record(key) for key in ("uniform_timings", "hmac_timings", "baseline_primitives")]
    unit=medians(u["units"])
    mac=mean(medians(h["units"]).values())
    assert math.isclose(mac,h["equal_weight_us"])
    other=medians(p["scenario_timings"])
    prices={family:mean(other[k] for k in keys) for family,keys in p["families"].items()}
    for name,v in prices.items():
        assert math.isclose(v,p["unit_us"][name])
    prices.update(MAC=mac,SE=mean([unit["enc"],unit["dec"]]), PM=mean([unit["F"],unit["V"]]),
                  PA=unit["A"],SA=mean([unit["M"],unit["S"]]))
    counts={"Proposed.mobile":dict(MAC=4,SE=1),"Proposed.target":dict(mod=1,MAC=6,SE=1),
            "AHA-BV.mobile":dict(PM=1,H=5),"AHA-BV.target":dict(PM=2,H=3),
            "LPHA.mobile":dict(PM=4,PA=2,SA=3,H=16,mod=4,XOR=7),
            "LPHA.target":dict(PM=6,PA=3,SA=1,H=16,mod=4,XOR=7)}
    widths=((60,13,16,20),(),(20,4),(32,13,64,20,4),(77,64,32,4),(64,13,32,4))
    bits={arm:8*sum(fields) for arm,fields in zip(counts,widths,strict=True)}
    assert all(u["roles"][arm]["bits"]==bits[arm] for arm in counts)
    return dict(weights_us=prices,counts=counts,
        estimates_us={arm:math.fsum(prices[k]*n for k,n in role.items()) for arm,role in counts.items()},
        control_bits=bits)


def encoding(inputs):
    paired=json.loads(inputs["recorded_results/crt_ablation.json"])
    independent=json.loads(inputs["recorded_results/results.json"])["simulation"]
    assert len(independent)==72
    for record in independent:
        assert record["episodes"]==20000
        assert math.isclose((1-record["candidate_available_probability"]*(1-record["packet_loss"])**2)**record["m"],
                            record["analytic_fallback_rate"])
    outcomes=[]
    for r in paired["rows"]:
        m=r["m"]
        for arm in ("crt","encrypted_bundle"):
            budget=r["wire_cost"][arm]
            expected=(2912+784*m,392+160*m,4+49*m) if arm=="crt" else (2912+1232*m,776,4+77*m)
            assert (budget["preparation_control_bits"],budget["activation_control_bits"],
                    budget["router_cache_encoded_bytes"])==expected
            timings=medians({k:v[arm] for k,v in r["timing"].items()},"batch_means_us")
            outcomes.append(dict(m=m,arm=arm,timings_us=timings,cost=budget))
    rows = list(csv.DictReader(io.StringIO(inputs["recorded_results/crt_ablation_summary.csv"].decode("utf-8-sig"))))
    table = {(int(row["candidates"]), row["arm"]): row for row in rows}
    if len(rows) != 16 or len(table) != 16 or len(outcomes) != 16:
        raise ValueError("Expected eight complete encoding pairs")
    for record in outcomes:
        row = table[record["m"], record["arm"]]
        for key in ("preparation_control_bits", "activation_control_bits", "router_cache_encoded_bytes"):
            if int(row[key]) != record["cost"][key]:
                raise ValueError("Inconsistent CSV count for " + key)
        for key, value in record["timings_us"].items():
            # The summary CSV reports each median to three decimal places in microseconds.
            if row[key + "_median_us"] != format(value, ".3f"):
                raise ValueError("Inconsistent CSV timing for " + key)
    return outcomes


def stats(v):
    x=np.asarray(v,dtype=float)
    x=x[np.isfinite(x)]
    return dict(n=int(len(x)),mean=float(x.mean()),p95=float(np.percentile(x,95)),
                p99=float(np.percentile(x,99))) if len(x) else dict(n=0)


def lifecycle(inputs):
    base="matched/data/formal/"
    rows=csv.DictReader(io.StringIO(inputs[base+"episodes.csv"].decode("utf8")))
    lines=gzip.GzipFile(fileobj=io.BytesIO(inputs[base+"events.jsonl.gz"]))
    reference=json.loads(inputs["matched/data/summary.json"])
    arms=("CRT","AHA","LPHA")
    cohorts=("normal","loss","withdrawal")
    metrics={a:{k:np.full(15000,np.nan) for k in ("T_A","T_S","T_R","control")} for a in arms}
    ready=np.zeros(15000,dtype=bool)
    schedules={}
    commits=[]
    for row,line in zip(rows,lines,strict=True):
        i,arm,plan,events=json.loads(line)
        assert str(i)==row["id"] and plan[0]==row["cohort"]==cohorts[i//5000] and arm==row["scheme"]
        if arm not in arms:
            continue
        assert schedules.setdefault(i,plan)==plan
        ready[i]=not plan[1]
        if arm=="CRT":
            commit=[e for e in events if e[0]=="cpu" and e[6]=="target replay commit"]
            accepted=[e for e in events if e[0]=="accept"]
            assert len(commit)==len(accepted)
            for c,a in zip(commit,accepted,strict=True):
                assert c[3:6]==a[3:6] and c[2]==a[1]
                commits.append((c[2]-c[1])*1000)
        data=metrics[arm]
        assert np.isnan(data["control"][i])
        sends=[e for e in events if e[0]=="send"]
        data["control"][i]=sum(8*(e[8]-e[9]) for e in sends)+float(row["setup_share"])
        assert math.isclose(data["control"][i],float(row["bits"]))
        for k,stage,col in (("T_A","accept","first_accept"),("T_R","return","verified_return")):
            t=next((e[1] for e in events if e[0]==stage),None)
            if t is None:
                assert row[col]==""
            else:
                assert math.isclose(t,float(row[col]))
                data[k][i]=t
        t0=next((e[1] for e in sends if e[6]=="service.return"),None)
        if t0 is not None:
            data["T_S"][i]=t0
            assert data["T_A"][i]<=t0
            assert np.isnan(data["T_R"][i]) or t0<=data["T_R"][i]
        else:
            assert np.isnan(data["T_R"][i])
    assert len(schedules)==15000 and ready[:5000].sum()==4026
    results={}
    subsets={name:np.arange(n*5000,(n+1)*5000) for n,name in enumerate(cohorts)}
    subsets.update(all=np.arange(15000),normal_ready=np.where(ready[:5000])[0],normal_cold=np.where(~ready[:5000])[0])
    for arm,data in metrics.items():
        results[arm]={}
        for group,ix in subsets.items():
            value={k:stats(v[ix]) for k,v in data.items()}
            assert value["control"]["n"]==len(ix)
            value["N"]=len(ix)
            value["accepted_without_return"]=int(np.sum(np.isfinite(data["T_A"][ix])&np.isnan(data["T_R"][ix])))
            results[arm][group]=value
            if group in ("normal_ready","normal_cold"):
                continue
            archived=reference["arms"][arm][group]
            assert math.isclose(archived["bits"],value["control"]["mean"])
            for key,col in [("T_R","verified_return"),("T_A","first_accept")]:
                for metric in ("n","mean","p95"):
                    assert math.isclose(value[key][metric],archived[col][metric])
    # 50 setup windows per cohort, each containing 100 initiations. Draw
    # corresponding windows for both arms, matching the original estimator.
    rng=np.random.default_rng(202612013)
    draws=np.stack([np.concatenate([j*50+rng.integers(50,size=50) for j in range(3)]) for _ in range(500)])
    pairs={}
    for arm in arms[1:]:
        pairs[arm]={}
        for k in metrics[arm]:
            v=metrics["CRT"][k]-metrics[arm][k]
            sum_win=np.nansum(v.reshape(-1,100),axis=1)
            n_win=np.isfinite(v.reshape(-1,100)).sum(axis=1)
            replicates=sum_win[draws].sum(axis=1)/n_win[draws].sum(axis=1)
            ci=np.percentile(replicates,[2.5,97.5]).tolist()
            diff=dict(n=int(n_win.sum()),mean=float(np.nanmean(v)),interval95=ci)
            pairs[arm][k]=diff
            if k=="T_S":
                continue
            refkey={"T_A":"first_accept","T_R":"verified_return","control":"bits"}[k]
            origin=reference["uncertainty"]["all"]["CRT-minus-"+arm+"."+refkey]
            assert np.allclose(ci,origin["interval95"],rtol=1e-10,atol=1e-10)
            assert diff["n"]==origin["matched_n"] and math.isclose(diff["mean"],origin["value"])
    return dict(arms=results,paired_differences_proposed_minus_control=pairs,
                commit_event_us=dict(stats(commits),median=float(np.median(commits))))


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("s2",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("--timings", type=Path, help="Separate directory of newly measured unit timings")
    args=cli.parse_args()
    if not __debug__:
        raise SystemExit("Leave Python assertions enabled for the numerical checks.")
    source=read_s2(args.s2)
    verify(source)
    report=dict(operations=operations(source, args.timings),encoding=encoding(source),matched=lifecycle(source))
    with args.output.open("x",encoding="utf8") as f:
        json.dump(report,f,indent=2,allow_nan=False)
        f.write("\n")
    print("Verified the distributed S2 files and recomputed the component, encoding and matched results.")
    if args.timings is not None:
        print("Operation estimates use the separately supplied timing inputs.")
