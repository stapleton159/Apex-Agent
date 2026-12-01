#!/usr/bin/env python3
"""Unit checks for benchmark detection, prompt rendering and the ledger.

Self-contained: no external files, no network, no credits spent.
"""
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["APEX_WORKSPACE"] = tempfile.mkdtemp(prefix="apex_bench_unit_")
sys.path.insert(0, HERE)

import scriptai2 as A  # noqa: E402

# Representative benchmark objective: contains the detection keywords, a base
# URL, and the duration the parser must read.
OBJ = """APEX-Agent - OWASP Juice Shop Benchmark

1. OBJECTIVE
Operate as the reasoning engine for APEX-Agent against the authorized
OWASP Juice Shop benchmark environment.

2. TARGET AND AUTHORIZATION
Base URL: http://127.0.0.1:3000

7. TIME AND RESOURCE MANAGEMENT
Benchmark duration: 120 minutes and 24 seconds.
Continue investigating until the allocated time expires.
"""

# 1. duration parsing must read 120m24s
secs = A._parse_benchmark_duration(OBJ)
assert secs == 120 * 60 + 24, f"duration parse: {secs}"

# 2. auto-detection must be active
A.BENCHMARK_FORCE_SECONDS = 0
A.BENCHMARK_ENV = "auto"
spec = A.benchmark_spec(OBJ)
assert spec["active"] is True, spec
assert spec["duration"] == 7224, spec
assert spec["juice_shop"] is True, spec

# 3. protocol block carries the clock and the disabled-complete rule
A.BENCHMARK.clear()
A.BENCHMARK.update(spec)
A.BENCHMARK["started"] = time.time()
A.BENCHMARK["deadline"] = A.BENCHMARK["started"] + spec["duration"]
A.BENCHMARK["objective"] = OBJ
proto = A.benchmark_protocol()
assert "BENCHMARK PROTOCOL" in proto
assert "tool=complete is DISABLED" in proto
assert "remaining" in proto

# 4. the prompt renders the benchmark contract, not the old one
prompt = A.build_system_prompt("STEP 7.\nBENCHMARK STATUS: test", objective=OBJ)
assert "BENCHMARK MANDATE" in prompt
assert "WHAT THIS BENCHMARK REWARDS" in prompt
assert "IF A VECTOR IS BLOCKED" in prompt
assert "WHAT COMPLETION REQUIRES" not in prompt
assert "IF YOU CANNOT GET IN" not in prompt

# 5. ledger records a challenge and deduplicates
A.mission = {"id": "testbench", "steps_used": 4, "findings": []}
r = A.tool_benchmark({"action": "solved", "name": "SQL Injection",
                      "difficulty": 3, "endpoint": "/rest/user/login",
                      "evidence": "admin@juice-sh.op"})
assert r["ok"] and r["declared"] == 1, r
r2 = A.tool_benchmark({"action": "solved", "name": "SQL Injection"})
assert r2.get("duplicate") is True, r2
r3 = A.tool_benchmark({"action": "status"})
assert r3["declared_challenges"][0]["name"] == "SQL Injection"
assert r3["points"] == 3
assert os.path.exists(os.path.join(A.WORKSPACE, "benchmark_challenges.json"))

print("UNIT OK: duration=7224, active, prompt=benchmark, ledger=dedup")
