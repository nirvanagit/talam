#!/usr/bin/env python3
"""Check talam's blast-radius report against real traffic (ADR-0014).

Applies deploy/blast-radius/lab.yaml, tries every connection between its
workloads, and compares what got through with what talam reports. Use a
throwaway cluster whose network plugin enforces NetworkPolicies (kind does).

  scripts/blast-radius-lab.py --context kind-talam-demo --report report.json

--report is the output of GET /v1/blast-radius. --internet and --metadata name
an address outside the cluster that answers HTTP on port 80, and what stands
in for 169.254.169.254; without them those two columns aren't checked.
"""
import argparse
import concurrent.futures
import json
import subprocess
import sys

NAMESPACES = ["br-shop", "br-data", "br-legacy", "br-locked"]

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--context", required=True, help="kubectl context of a throwaway cluster")
parser.add_argument("--report", required=True, help="output of GET /v1/blast-radius")
parser.add_argument("--cluster", help="cluster name in the report; default: the first with lab workloads")
parser.add_argument("--internet", help="host:port outside the cluster")
parser.add_argument("--metadata", help="169.254.169.254:80, if something answers there")
args = parser.parse_args()


def kubectl(*a):
    return subprocess.run(["kubectl", "--context", args.context, *a], check=True, capture_output=True, text=True).stdout


def load_report():
    with open(args.report) as f:
        clusters = json.load(f)
    for c in clusters:
        found = {(w["namespace"], w["name"]): w for w in c["workloads"] if w["namespace"] in NAMESPACES}
        if found and args.cluster in (None, c["cluster"]):
            return found
    sys.exit("the report has no lab workloads")


def probe(pod, container, urls):
    """Return the HTTP status of each URL as seen from one container; 000 is no answer."""
    script = 'for u in "$@"; do curl -sk -o /dev/null -m 3 -w "%{http_code}\\n" "$u"; done; true'
    out = kubectl("-n", pod[0], "exec", pod[1], "-c", container, "--", "sh", "-c", script, "sh", *urls)
    return out.split()


def main():
    report = load_report()
    names = sorted(report)
    pods = {}
    for ns in NAMESPACES:
        for p in json.loads(kubectl("-n", ns, "get", "pods", "-o", "json"))["items"]:
            if "deletionTimestamp" not in p["metadata"]:
                pods[(ns, p["metadata"]["labels"]["app"])] = (ns, p["metadata"]["name"])
    slices = json.loads(kubectl("-n", "default", "get", "endpointslices", "-l", "kubernetes.io/service-name=kubernetes", "-o", "json"))["items"]
    s = next(s for s in slices if s["addressType"] == "IPv4" and s["endpoints"])
    api = f'https://{s["endpoints"][0]["addresses"][0]}:{s["ports"][0]["port"]}/version'

    others = [("kubeApi", api)]
    if args.internet:
        others.append(("internet", f"http://{args.internet}/"))
    if args.metadata:
        others.append(("metadata", f"http://{args.metadata}/"))
    urls = [f"http://{n}.{ns}/{path}" for ns, n in names for path in ("", "public")] + [u for _, u in others]

    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        jobs = {(s, c): ex.submit(probe, pods[s], c, urls) for s in names for c in ("app", "skips-proxy")}
        got = {k: j.result() for k, j in jobs.items()}

    wrong = checked = 0
    for s in names:
        # An attacker uses whichever way works. Any HTTP answer from the
        # Kubernetes API means it was reached; elsewhere only a success does.
        def ok(i, any_answer=False):
            codes = [got[(s, c)][i] for c in ("app", "skips-proxy")]
            return any(c != "000" if any_answer else c == "200" for c in codes)

        said = {(t["namespace"], t["name"]): t for t in report[s].get("targets") or []}
        for i, t in enumerate(names):
            if s == t:
                continue
            real = "Open" if ok(2 * i) else "Limited" if ok(2 * i + 1) else "Blocked"
            told = said.get(t, {"verdict": "Blocked", "why": ""})
            checked += 1
            if real != told["verdict"]:
                wrong += 1
                print(f'WRONG {"/".join(s)} -> {"/".join(t)}: real {real}, talam {told["verdict"]} ({told["why"]})')
        for i, (field, _) in enumerate(others):
            real = "Open" if ok(2 * len(names) + i, any_answer=field == "kubeApi") else "Blocked"
            told = report[s][field]
            checked += 1
            if real != told["verdict"]:
                wrong += 1
                print(f'WRONG {"/".join(s)} -> {field}: real {real}, talam {told["verdict"]} ({told["why"]})')
    print(f"{checked - wrong} of {checked} connections are as talam reports them")
    sys.exit(1 if wrong else 0)


main()
