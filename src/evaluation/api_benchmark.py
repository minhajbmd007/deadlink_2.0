"""Loopback-only sequential latency and evidence contract benchmark."""
from __future__ import annotations
import json
import os
from pathlib import Path
import platform
import time
import numpy as np
import httpx

from src.evaluation.url_evaluation import save_report
from src.fusion.risk_fusion import RiskFusionEngine

BASE="http://127.0.0.1:8000"
ENDPOINT="/api/v1/analyze"
ROOT=Path(__file__).resolve().parents[2]
WARMUP=3
REPEATS=25
CASES={
    "single_url":{"urls":["https://example.com/"]},
    "multiple_urls":{"urls":["https://example.com/","https://example.org/"]},
    "text_only":{"subject":"Meeting reminder","body":"The project review is on Monday."},
    "combined":{"urls":["https://example.com/","https://example.org/"],"subject":"Meeting reminder","body":"The project review is on Monday."},
    "partial_invalid":{"urls":["https://example.com/","invalid"]},
    "empty":{},
}


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def verify(result, expected, expect_text):
    for field in ("url_policy_status","highest_scored_url_tier","url_coverage",
                  "url_artifact_sha256"):
        require(result.get(field)==expected[field], f"Inconsistent API {field}.")
    for field in ("message_verdict","fused_probability"):
        require(field in result and result[field] is None, "Unexpected verdict.")
    require(result.get("automatic_blocking") is False,"Unexpected blocking.")
    actual=result["url_evidence"]
    require(len(actual)==len(expected["url_evidence"]),"Evidence length mismatch.")
    for a,b in zip(actual, expected["url_evidence"]):
        require(a["input_index"]==b["input_index"],"Evidence index mismatch.")
        u,v=a["url_model"],b["url_model"]
        for key in ("status","risk_level","warning_threshold","high_risk_threshold"):
            require(u.get(key)==v.get(key),"URL policy mismatch.")
        if v["status"]=="SCORED":
            for k in ("raw_score","calibrated_score"):
                require(np.isclose(u[k],v[k],rtol=0,atol=1e-9),"URL score mismatch.")
            require(a["reputation"].get("decision_authority") is False,"Unexpected reputation authority.")
    t=result["text_evidence"]
    require(t.get("decision_authority") is False,"Unexpected text authority.")
    require(t.get("status")==("EXPERIMENTAL_EVIDENCE" if expect_text else "NOT_PROVIDED"),
            "Unexpected text evidence state.")


def main():
    token=os.environ.get("DEADLINK_API_TOKEN")
    if not token:
        raise SystemExit("Use the PowerShell session containing the server API token.")
    engine=RiskFusionEngine.from_project(ROOT,include_text=False,include_reputation=False)
    rows=[]
    with httpx.Client(base_url=BASE,trust_env=False,follow_redirects=False,timeout=30) as client:
        health=client.get("/health")
        require(health.status_code==200,"Local backend unavailable.")
        state=health.json()
        require(state.get("status")=="ready" and state.get("url_model")=="READY"
                and state.get("text_module")=="READY","URL or text module not ready.")
        heads={"X-DeadLink-Token":token}
        for response, code in [(client.post(ENDPOINT,json={}),401),
                               (client.post(ENDPOINT,headers=heads,json={"urls":123}),422),
                               (client.get("/health?unexpected=1"),400)]:
            require(response.status_code==code and response.headers.get("cache-control")=="no-store",
                    "API request guard mismatch.")
        for name,payload in CASES.items():
            expected=engine.assess(**payload)
            # A failed direct fixture URL must not be counted as a passing equivalence test.
            require(expected["url_coverage"]["inference_failed"]==0,"Direct model inference failed.")
            times=[]
            for i in range(WARMUP+REPEATS):
                start=time.perf_counter()
                r=client.post(ENDPOINT,headers=heads,json=payload)
                elapsed=(time.perf_counter()-start)*1000
                require(r.status_code==200 and r.headers.get("cache-control")=="no-store",
                        "Local assessment request failed.")
                verify(r.json(),expected,bool(payload.get("subject") or payload.get("body")))
                if i>=WARMUP:
                    times.append(elapsed)
            row={"case":name,"measured_requests":len(times),"warmup_requests":WARMUP,
                 "median_ms":float(np.median(times)),"p95_ms":float(np.percentile(times,95)),
                 "min_ms":float(min(times)),"max_ms":float(max(times))}
            rows.append(row)
            print(f"{name:17s} median={row['median_ms']:.2f} ms; p95={row['p95_ms']:.2f} ms; PASS")
    report={"protocol":"sequential loopback; warm models; harmless fixtures; HTTP round trip, not browser rendering",
            "health":state,"url_artifact_sha256":engine.url_artifact_sha256,
            "platform":platform.platform(),"python":platform.python_version(),
            "results":rows,"guards_passed":True,"functional_only":True}
    dest=save_report(ROOT,"phase11_api_benchmark",report)
    print("Aggregate benchmark saved:",dest.relative_to(ROOT))

if __name__=="__main__":
    try:
        main()
    except (RuntimeError,httpx.HTTPError,ValueError,OSError,KeyError) as exc:
        # Do not expose headers, URLs or response bodies on errors.
        print("Benchmark stopped:",str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__)
        raise SystemExit(1)
