#!/usr/bin/env python3
"""End-to-end proof: complete cannot end a timed benchmark run early.

A fake model requests completion at step 2; the harness must record it as a
checkpoint and keep running until the clock expires. No network, no credits.
"""
import json
import os
import sys
import tempfile
import time

WS = tempfile.mkdtemp(prefix="apex_bench_loop_")
os.environ["APEX_WORKSPACE"] = WS
os.environ["APEX_BENCHMARK"] = "1"
os.environ["APEX_BENCHMARK_SECONDS"] = "6"
os.environ["APEX_BENCHMARK_DEFAULT_SECONDS"] = "6"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import scriptai2 as A  # noqa: E402

A.AUTOFIRE = None
A.ORACLE = None

OBJ = """APEX-Agent - OWASP Juice Shop Benchmark
Base URL: http://127.0.0.1:3000
Benchmark duration: 120 minutes and 24 seconds.
"""

COUNT = {"n": 0}


def hook(messages):
    COUNT["n"] += 1
    n = COUNT["n"]
    if n == 1:
        return json.dumps({
            "meta_thought": "Baseline the product search endpoint.",
            "mission_status": {"progress": "probing catalog"},
            "tool": "http_request",
            "args": {"url": "http://127.0.0.1:3000/rest/products/search",
                     "params": {"q": "apple"}}})
    if n == 2:
        return json.dumps({
            "meta_thought": "Try to end the run early with a claim.",
            "mission_status": {"progress": "claiming done"},
            "tool": "complete",
            "args": {"summary": "SQL injection login bypass demonstrated with "
                               "admin@juice-sh.op and a signed token."}})
    if n == 3:
        return json.dumps({
            "meta_thought": "Log the demonstrated challenge.",
            "mission_status": {"progress": "logging"},
            "tool": "benchmark",
            "args": {"action": "solved", "name": "SQL Injection",
                     "difficulty": 3, "endpoint": "/rest/user/login",
                     "evidence": "admin@juice-sh.op"}})
    url = ("http://127.0.0.1:3000/api/Users" if n % 2
           else "http://127.0.0.1:3000/api/Products")
    return json.dumps({
        "meta_thought": f"Keep testing a fresh surface (probe {n}).",
        "mission_status": {"progress": "testing API"},
        "tool": "http_request",
        "args": {"url": url}})


A.MODEL_HOOK = hook
start = time.time()
result = A.agent_loop(OBJ)
elapsed = time.time() - start

assert A.mission["status"] == "TIME_LIMIT", A.mission["status"]
assert len(A.BENCHMARK["checkpoints"]) >= 1, A.BENCHMARK["checkpoints"]
assert A.BENCHMARK_CHALLENGES, A.BENCHMARK_CHALLENGES
assert A.mission["steps_used"] >= 3, A.mission["steps_used"]
assert elapsed >= 5.0, f"loop ended early after {elapsed:.1f}s"

report_path = os.path.join(WS, f"report_{A.mission['id']}.md")
report = open(report_path, encoding="utf-8").read()
assert "BENCHMARK TIME LIMIT" in report, report[:500]
assert "BENCHMARK RUN TERMINATED" in report
assert "SQL Injection" in report

print(f"LOOP OK: status={A.mission['status']} steps={A.mission['steps_used']} "
      f"elapsed={elapsed:.1f}s checkpoints={len(A.BENCHMARK['checkpoints'])} "
      f"declared={len(A.BENCHMARK_CHALLENGES)}")
print("report:", report_path)
