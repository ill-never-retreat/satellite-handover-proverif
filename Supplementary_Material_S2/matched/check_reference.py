"""Check the recorded component summaries and independent-input scenarios."""
import csv
import json
import math
import statistics
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import evaluate

def main():
    saved=HERE.parent/"recorded_results"
    old=json.loads((saved/"results.json").read_text())
    primitive=json.loads((HERE/"data/primitive.json").read_text())
    for key,v in primitive["units"].items():
        assert len(v["batch_us"])==9 and v["loops"]>0
        assert statistics.median(v["batch_us"])==v["median_us"],key
    for name,counts in primitive["role_counts"].items():
        total=sum(primitive["units"][k]["median_us"]*v for k,v in counts.items())
        assert math.isclose(total,primitive["role_us"][name],rel_tol=1e-12)
    assert len(old["simulation"])==72 and len(old["benchmark"])==16
    for row in old["benchmark"]:
        calculated=evaluate.cost(row["m"],row["modulus_bits"])
        for k in calculated:
            assert math.isclose(row[k],calculated[k],abs_tol=1e-9),k
    assert old["simulation_assumptions"]["return_ms"]==20
    for cell in old["simulation"]:
        sample=evaluate.simulate(cell["m"],cell["candidate_available_probability"],cell["packet_loss"],cell["episodes"])
        assert sample.keys()==cell.keys()
        for k in cell: assert math.isclose(cell[k],sample[k],rel_tol=1e-10,abs_tol=1e-9),(cell["m"],k,sample[k],cell[k])
    with (saved/"crt_ablation_summary.csv").open(newline="") as f:
        row=list(csv.DictReader(f))
    assert len(row)==16
    for e in row:
        m=int(e["candidates"])
        p=evaluate.cost(m,160)
        if e["arm"]=="crt":
            assert int(e["preparation_control_bits"])==p["prepare_bits"] and int(e["activation_control_bits"])==p["ho_control_bits"]
            assert int(e["router_cache_encoded_bytes"])*8==p["router_cache_bits"]
        else:
            assert e["arm"]=="encrypted_bundle" and int(e["activation_control_bits"])==776
    print(f'{len(primitive["units"])} unit timings, {len(primitive["role_counts"])} role sums, 16 measured profiles, 16 ablation rows and 72 x 20,000 independent-input episodes verified.')
if __name__=="__main__": main()
