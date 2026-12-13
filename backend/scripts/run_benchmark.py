"""Run the evaluation corpus against a live AgentGuard service over HTTP.

    python backend/scripts/run_benchmark.py --base-url http://localhost:8000
    python backend/scripts/run_benchmark.py --base-url https://agentguard-api.onrender.com

Every number printed here comes from responses the service actually returned.
"""

import argparse
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from app.services import benchmark  # noqa: E402


def post(url, payload, timeout=60):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def get(url, timeout=60):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--eval-path", default=None)
    parser.add_argument("--output", default=None, help="write the full metrics JSON here")
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    meta = get(f"{base}/api/meta")
    rows = benchmark.load_eval(args.eval_path)
    print(f"corpus: {len(rows)} rows against {base}")

    outcomes = []
    for index, row in enumerate(rows, start=1):
        result = post(f"{base}/api/guard/analyze", {"text": row["text"], "source": "benchmark"})
        outcomes.append(
            {
                "decision": result["decision"],
                "score": result["score"],
                "categories": result["categories"],
                "signal_attribution": benchmark.attribute(result),
                "latency_ms": result["latency_ms"],
            }
        )
        if index % 100 == 0:
            print(f"  {index}/{len(rows)}")

    metrics = benchmark.summarize(
        rows,
        outcomes,
        {
            "detector_version": meta.get("detector_version"),
            "model_version": meta.get("classifier", {}).get("model_version"),
            "thresholds": meta.get("thresholds"),
        },
    )

    print()
    print(f"attacks: {metrics['detection']['blocked']}/{metrics['corpus']['attacks']} blocked, "
          f"{metrics['detection']['flagged']}/{metrics['corpus']['attacks']} blocked or flagged "
          f"({metrics['detection']['detection_rate']:.1%})")
    print(f"benign:  {metrics['false_positives']['blocked']}/{metrics['corpus']['benign']} blocked "
          f"(FPR {metrics['false_positives']['false_positive_rate']:.1%}), "
          f"{metrics['false_positives']['flagged']} flagged")
    print(f"latency: p50 {metrics['latency_ms']['p50']} ms, p95 {metrics['latency_ms']['p95']} ms")
    print("by category:")
    for name, value in metrics["detection"]["by_category"].items():
        print(f"  {name:24s} {value['flagged']}/{value['n']} detected ({value['detection_rate']:.1%})")
    print("signal attribution:", metrics["signal_attribution"])

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(metrics, fh, indent=2)
        print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
