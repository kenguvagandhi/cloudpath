"""Find attack paths in the graph, score them, and explain them in plain English."""

from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx
import yaml

from ..models import AttackPath, Edge, Finding, Node
from .build import INTERNET

MAX_HOPS = 10
NETWORK_KINDS = {"internet", "aws_security_group", "k8s:Service", "k8s:Ingress"}
RULES = Path(__file__).resolve().parent.parent / "rules" / "attack_paths.yaml"


@lru_cache(maxsize=1)
def patterns() -> List[Dict[str, Any]]:
    return yaml.safe_load(RULES.read_text(encoding="utf-8"))["patterns"]


def severity_for(score: float) -> str:
    if score >= 8:
        return "critical"
    if score >= 6:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _human_actions(actions: List[str]) -> str:
    words = []
    acts = [a.lower() for a in actions]
    if any("get" in a or a.endswith(":*") or a == "*" for a in acts):
        words.append("read")
    if any("put" in a or a.endswith(":*") or a == "*" for a in acts):
        words.append("change")
    if any("delete" in a or a.endswith(":*") or a == "*" for a in acts):
        words.append("delete")
    if any("getsecretvalue" in a for a in acts) and "read" not in words:
        words.append("read")
    if not words:
        return "use"
    if len(words) == 1:
        return words[0]
    return ", ".join(words[:-1]) + " and " + words[-1]


def _lc_first(text: str) -> str:
    return text[:1].lower() + text[1:] if text[:4] in ("The ", "Ever", "Pass", "Full") else text


def describe(edge: Edge, src: Node, dst: Node) -> str:
    a = edge.attrs
    k = edge.kind
    if k == "exposes":
        if dst.kind == "aws_s3_bucket":
            return f"Anyone on the internet can {_human_actions(a.get('actions', []))} the files in {dst.label}. No login needed."
        if dst.kind == "aws_security_group":
            return f"{dst.label} lets anyone on the internet connect ({', '.join(a.get('ports', []))})."
        if dst.kind == "k8s:Ingress":
            return f"{dst.label} is published on the internet."
        if dst.kind == "k8s:Service":
            ports = ", ".join(a.get("ports", []))
            return f"{dst.label} is published to the internet" + (f" ({ports})." if ports else ".")
        return f"{dst.label} accepts connections from the internet."
    if k == "routes_to":
        return f"That traffic is sent to {dst.label}."
    if k == "runs_as" and a.get("imds_v1"):
        return (f"{src.label} still allows the old metadata service (IMDSv1). One SSRF bug in the website lets "
                f"an attacker fetch the temporary AWS keys of {dst.label}.")
    if k == "runs_as":
        return (f"If an attacker breaks into {src.label} (for example through a bug in its code), they get its "
                f"Kubernetes identity, {dst.label}.")
    if k == "can_assume" and a.get("irsa"):
        return f"{src.label} is linked to {dst.label}, so the attacker can use that AWS role's permissions."
    if k == "can_assume":
        return f"Any AWS account in the world is allowed to use {dst.label}."
    if k == "escalates_to":
        acts = ", ".join(a.get("actions", []))
        return f"{src.label} is allowed to {a.get('how')} ({acts}). That makes the attacker an administrator."
    if k == "can_access":
        return f"{src.label} is allowed to {_human_actions(a.get('actions', []))} everything in {dst.label}."
    if k == "bound_to":
        where = " across the whole cluster" if a.get("cluster_wide") else ""
        return f"{src.label} is given {dst.label}{where}."
    if k == "grants":
        if a.get("what") == "admin":
            return f"{src.label} gives full control of the cluster."
        return f"{src.label} includes permission to read {_lc_first(dst.label)}."
    if k == "escapes_to":
        return f"Because {'; '.join(a.get('reasons', []))}, the attacker can break out of the container onto {_lc_first(dst.label)}."
    return f"{src.label} can reach {dst.label}."


def _matches(match: Dict[str, Any], nodes: List[Node], edges: List[Edge]) -> bool:
    kinds = {n.kind for n in nodes}
    ekinds = {e.kind for e in edges}
    if match.get("edges") and not set(match["edges"]) <= ekinds:
        return False
    if match.get("node_kinds") and not set(match["node_kinds"]) <= kinds:
        return False
    if match.get("sink_kinds") and nodes[-1].kind not in match["sink_kinds"]:
        return False
    if match.get("edge_attr") and not any(e.attrs.get(match["edge_attr"]) for e in edges):
        return False
    if match.get("max_hops") is not None and len(edges) > match["max_hops"]:
        return False
    return True


def classify(nodes: List[Node], edges: List[Edge]) -> Dict[str, Any]:
    for p in patterns():
        if _matches(p.get("match") or {}, nodes, edges):
            return p
    return patterns()[-1]


def _fill(text: str, nodes: List[Node]) -> str:
    entry = nodes[1].label if len(nodes) > 1 else nodes[0].label
    return " ".join(str(text).split()).replace("{sink}", nodes[-1].label).replace("{entry}", entry)


def find_paths(G: nx.DiGraph, findings: List[Finding]) -> List[AttackPath]:
    if INTERNET not in G:
        return []
    sinks = [n for n, d in G.nodes(data=True) if d["data"].sink and n != INTERNET]
    best: Dict[Tuple[str, Tuple[str, ...]], Tuple[float, List[str]]] = {}
    for sink in sinks:
        if not nx.has_path(G, INTERNET, sink):
            continue
        for path in nx.all_simple_paths(G, INTERNET, sink, cutoff=MAX_HOPS):
            # A path that walks *through* another sink is a longer story about that sink; skip it.
            if any(G.nodes[n]["data"].sink for n in path[1:-1]):
                continue
            likelihood = 1.0
            for a, b in zip(path, path[1:]):
                likelihood *= G.edges[a, b]["likelihood"]
            score = round(likelihood * G.nodes[sink]["data"].sensitivity, 1)
            key = (sink, tuple(n for n in path if G.nodes[n]["data"].kind not in NETWORK_KINDS))
            cur = best.get(key)
            if cur is None or score > cur[0] or (score == cur[0] and len(path) < len(cur[1])):
                best[key] = (score, path)

    out: List[AttackPath] = []
    for score, path in best.values():
        nodes = [G.nodes[n]["data"] for n in path]
        edges = [Edge(src=a, dst=b, kind=G.edges[a, b]["kind"], likelihood=G.edges[a, b]["likelihood"],
                      attrs=G.edges[a, b]["attrs"]) for a, b in zip(path, path[1:])]
        pat = classify(nodes, edges)
        involved = set(path)
        for e in edges:
            involved |= set(e.attrs.get("cause") or [])
        on_path = [f for f in findings if f.resource in involved]
        pid = "CP-" + hashlib.sha1("|".join(path).encode()).hexdigest()[:6].upper()
        out.append(AttackPath(
            id=pid,
            pattern=pat["id"],
            title=_fill(pat["title"], nodes),
            severity=severity_for(score),
            score=score,
            nodes=nodes,
            edges=edges,
            summary=_fill(pat["summary"], nodes),
            steps=[describe(e, G.nodes[e.src]["data"], G.nodes[e.dst]["data"]) for e in edges],
            impact=_fill(pat["impact"], nodes),
            learn=_fill(pat.get("learn", ""), nodes),
            findings=on_path,
        ))
    out.sort(key=lambda p: (-p.score, p.title))
    return out


def fix_hint(pattern_id: str) -> Optional[str]:
    for p in patterns():
        if p["id"] == pattern_id:
            return p.get("fix_hint")
    return None
