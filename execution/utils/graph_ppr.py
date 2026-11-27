"""Personalized PageRank (PPR) multi-hop entity risk diffusion engine.

Implements zero-dependency power-iteration Personalized PageRank over the entity
interaction graph (`src_entity <-> risk_object` and shared external infrastructure)
to expose stepping-stone pivots and multi-hop collusion rings (`RBA-A07`).

Usage:
  python -m execution.utils.graph_ppr --sync-splunk
"""

from __future__ import annotations

import argparse
import csv
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, Mapping, Sequence

if TYPE_CHECKING:
    from execution.utils.splunk_client import SplunkClient

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PPR_CSV = (
    PROJECT_ROOT / "splunk_app" / "rba_siem" / "lookups" / "baseline_graph_ppr.csv"
)

PPR_CSV_HEADERS: list[str] = [
    "risk_object",
    "direct_risk",
    "ppr_score",
    "diffused_risk",
    "amplification_ratio",
    "neighbor_count",
    "top_neighbors",
    "ring_role",
    "updated_epoch",
]

EXCLUDED_SHARED_ENTITIES: frozenset[str] = frozenset(
    {
        "",
        "-",
        "*",
        "unknown",
        "none",
        "null",
        "not available",
        "n/a",
        "localhost",
        "local",
        "system",
        "local service",
        "network service",
        "anonymous logon",
        "root",
        "administrator",
        "admin",
        "ubuntu",
        "ec2-user",
        "windows",
        "linux",
    }
)


@dataclass(frozen=True)
class PPRNodeResult:
    """Converged Personalized PageRank risk diffusion metrics for one entity."""

    risk_object: str
    direct_risk: float
    ppr_score: float
    diffused_risk: float
    amplification_ratio: float
    neighbor_count: int
    top_neighbors: list[str]
    ring_role: str

    def to_csv_row(self, updated_epoch: int) -> list[str]:
        """Format node metrics as a lookup row for `baseline_graph_ppr.csv`."""
        joined_neighbors = (
            "|".join(self.top_neighbors[:5]) if self.top_neighbors else "NONE"
        )
        return [
            self.risk_object,
            f"{self.direct_risk:.2f}",
            f"{self.ppr_score:.6f}",
            f"{self.diffused_risk:.2f}",
            f"{self.amplification_ratio:.3f}",
            str(self.neighbor_count),
            joined_neighbors,
            self.ring_role,
            str(updated_epoch),
        ]


def is_valid_graph_entity(entity: str) -> bool:
    """Return True when `entity` is a high/medium-confidence non-shared graph node."""
    cleaned = entity.strip().lower()
    if cleaned in EXCLUDED_SHARED_ENTITIES or cleaned.endswith("$"):
        return False
    if cleaned.startswith(("127.", "169.254.", "0.0.0.")):
        return False
    if len(cleaned) >= 5 and cleaned[0] == "t" and cleaned[1:5].isdigit():
        return False
    parts = cleaned.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return False
    return True


def build_interaction_graph(
    edges: Iterable[tuple[str, str, float]],
    *,
    reverse_weight: float = 0.45,
) -> dict[str, dict[str, float]]:
    """Build weighted adjacency map `u -> {v: weight}` with bidirectional coupling.

    Forward edges (`src -> dst`) carry full weight, while reverse coupling
    (`dst -> src` weighted by `reverse_weight`) allows risk from compromised
    downstream targets to diffuse back onto quiet stepping-stone pivots.
    """
    adjacency: dict[str, dict[str, float]] = {}
    for raw_u, raw_v, raw_w in edges:
        u = raw_u.strip().lower()
        v = raw_v.strip().lower()
        if u == v or not is_valid_graph_entity(u) or not is_valid_graph_entity(v):
            continue
        weight = max(0.1, float(raw_w))
        adjacency.setdefault(u, {})[v] = adjacency.get(u, {}).get(v, 0.0) + weight
        adjacency.setdefault(v, {})[u] = adjacency.get(v, {}).get(u, 0.0) + (
            weight * reverse_weight
        )
    return adjacency


def compute_personalized_pagerank(
    adjacency: Mapping[str, Mapping[str, float]],
    seed_risks: Mapping[str, float],
    *,
    alpha: float = 0.75,
    max_iter: int = 50,
    tol: float = 1e-7,
) -> list[PPRNodeResult]:
    """Run power-iteration Personalized PageRank seeded by entity risk scores.

    Conserves total probability mass across dangling nodes by teleporting stranded
    walk mass back through the normalized personalization vector `r0`.
    """
    if not 0.0 < alpha < 1.0:
        raise ValueError(f"Damping factor alpha must be in (0, 1), got {alpha}")

    nodes_set: set[str] = {
        n.strip().lower() for n in seed_risks if is_valid_graph_entity(n)
    }
    for u, nbrs in adjacency.items():
        if is_valid_graph_entity(u):
            nodes_set.add(u)
            for v in nbrs:
                if is_valid_graph_entity(v):
                    nodes_set.add(v)

    if not nodes_set:
        return []

    nodes = sorted(nodes_set)
    clean_seeds: dict[str, float] = {
        n: max(0.0, float(seed_risks.get(n, 0.0))) for n in nodes
    }
    total_seed = sum(clean_seeds.values())
    if total_seed <= 0.0:
        uniform = 1.0 / len(nodes)
        r0 = {n: uniform for n in nodes}
        effective_total_risk = float(len(nodes)) * 10.0
    else:
        r0 = {n: clean_seeds[n] / total_seed for n in nodes}
        effective_total_risk = total_seed

    out_sums: dict[str, float] = {}
    normalized_adj: dict[str, list[tuple[str, float]]] = {}
    for n in nodes:
        nbr_map = adjacency.get(n, {})
        valid_items = [
            (nbr, float(w))
            for nbr, w in nbr_map.items()
            if nbr in nodes_set and float(w) > 0.0
        ]
        s_out = sum(w for _, w in valid_items)
        out_sums[n] = s_out
        if s_out > 0.0:
            normalized_adj[n] = [(nbr, w / s_out) for nbr, w in valid_items]
        else:
            normalized_adj[n] = []

    pi: dict[str, float] = dict(r0)
    for _ in range(max_iter):
        dangling_mass = sum(pi[n] for n in nodes if out_sums[n] <= 0.0)
        next_pi: dict[str, float] = {
            n: ((1.0 - alpha) + (alpha * dangling_mass)) * r0[n] for n in nodes
        }
        for u in nodes:
            u_mass = alpha * pi[u]
            if u_mass <= 0.0:
                continue
            for v, trans_p in normalized_adj[u]:
                next_pi[v] += u_mass * trans_p

        l1_diff = sum(abs(next_pi[n] - pi[n]) for n in nodes)
        pi = next_pi
        if l1_diff < tol:
            break

    results: list[PPRNodeResult] = []
    for n in nodes:
        direct = clean_seeds[n]
        ppr_val = pi[n]
        total_equiv_risk = ppr_val * effective_total_risk
        # Non-self diffused contribution equals excess above teleportation baseline
        teleport_floor = (1.0 - alpha) * direct
        network_diffused = max(0.0, total_equiv_risk - teleport_floor)
        denom = max(direct, 15.0)
        amp_ratio = (direct + network_diffused) / denom

        nbr_map = adjacency.get(n, {})
        ranked_nbrs = sorted(
            (nbr for nbr in nbr_map if nbr in nodes_set),
            key=lambda k: (pi.get(k, 0.0), nbr_map.get(k, 0.0)),
            reverse=True,
        )
        nbr_count = len(ranked_nbrs)

        if nbr_count >= 2 and direct < 60.0 and network_diffused >= 20.0:
            role = "Stepping-Stone Pivot"
        elif nbr_count >= 3 and network_diffused >= 45.0:
            role = "Collusion Ring Hub"
        elif nbr_count >= 1 and network_diffused >= 15.0:
            role = "Coupled Ring Member"
        else:
            role = "Isolated Entity"

        results.append(
            PPRNodeResult(
                risk_object=n,
                direct_risk=round(direct, 2),
                ppr_score=round(ppr_val, 6),
                diffused_risk=round(network_diffused, 2),
                amplification_ratio=round(amp_ratio, 3),
                neighbor_count=nbr_count,
                top_neighbors=ranked_nbrs[:5],
                ring_role=role,
            )
        )

    results.sort(
        key=lambda item: (item.diffused_risk, item.amplification_ratio, item.ppr_score),
        reverse=True,
    )
    return results


def write_ppr_lookup_csv(
    results: Sequence[PPRNodeResult],
    csv_path: Path = DEFAULT_PPR_CSV,
    *,
    updated_epoch: int | None = None,
) -> Path:
    """Write converged PPR results plus wildcard `*` fallback to `baseline_graph_ppr.csv`."""
    epoch = int(time.time()) if updated_epoch is None else int(updated_epoch)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="\n") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(PPR_CSV_HEADERS)
        for item in results:
            if item.neighbor_count >= 1 or item.diffused_risk >= 5.0:
                writer.writerow(item.to_csv_row(epoch))
        writer.writerow(
            ["*", "0.00", "0.000000", "0.00", "1.000", "0", "NONE", "Fallback", str(epoch)]
        )
    return csv_path


def sync_ppr_with_splunk(
    client: SplunkClient,
    csv_path: Path = DEFAULT_PPR_CSV,
    *,
    app: str = "rba_siem",
) -> dict[str, Any]:
    """Extract live entity risk & interaction edges from Splunk, run PPR, and update lookup."""
    seed_rows = client.run_oneshot_search(
        "search `high_confidence_risk_base` "
        "| stats sum(risk_score) AS raw_risk dc(rule_id) AS rules count AS hits by risk_object "
        "| eval attenuated_seed = round((raw_risk / max(1, hits)) * ln(1 + hits) * (1 + 0.25 * (rules - 1)), 2)",
        earliest="0",
        latest="now",
        app=app,
        max_count=2000,
    )
    seed_risks: dict[str, float] = {}
    for row in seed_rows:
        ent = str(row.get("risk_object", "")).strip().lower()
        if is_valid_graph_entity(ent):
            seed_risks[ent] = float(row.get("attenuated_seed", 0.0) or 0.0)

    edge_rows = client.run_oneshot_search(
        "search `high_confidence_risk_base` "
        '| where isnotnull(src_entity) AND src_entity!="unknown" AND src_entity!=risk_object '
        "AND coalesce(src_credential_shared, 0)=0 "
        "| stats count AS events dc(rule_id) AS rules by src_entity risk_object",
        earliest="0",
        latest="now",
        app=app,
        max_count=5000,
    )
    edges: list[tuple[str, str, float]] = []
    for row in edge_rows:
        u = str(row.get("src_entity", "")).strip().lower()
        v = str(row.get("risk_object", "")).strip().lower()
        cnt = float(row.get("events", 1) or 1)
        rules = float(row.get("rules", 1) or 1)
        w = math.log1p(cnt) * (1.0 + 0.3 * max(0.0, rules - 1.0))
        edges.append((u, v, w))

    # Add bipartite shared-dataset / campaign co-participation edges for small clusters (<= 6 entities)
    co_rows = client.run_oneshot_search(
        "search `high_confidence_risk_base` "
        '| where isnotnull(source_dataset) AND NOT in(lower(source_dataset), "unknown", "unknown_dataset", "attack_range") '
        "| stats values(risk_object) AS members dc(risk_object) AS member_count by source_dataset "
        "| where member_count >= 2 AND member_count <= 6",
        earliest="0",
        latest="now",
        app=app,
        max_count=1000,
    )
    for row in co_rows:
        raw_members = row.get("members", [])
        members = (
            [str(m).strip().lower() for m in raw_members]
            if isinstance(raw_members, list)
            else [str(raw_members).strip().lower()]
        )
        valid_m = [m for m in members if is_valid_graph_entity(m)]
        for idx, m_u in enumerate(valid_m):
            for m_v in valid_m[idx + 1 :]:
                edges.append((m_u, m_v, 0.75))

    adjacency = build_interaction_graph(edges)
    results = compute_personalized_pagerank(adjacency, seed_risks, alpha=0.75)
    epoch = int(time.time())
    write_ppr_lookup_csv(results, csv_path, updated_epoch=epoch)

    # Push top 250 active graph nodes + '*' fallback into live Splunk lookup table
    active = [
        r for r in results if r.neighbor_count >= 1 or r.diffused_risk >= 5.0
    ][:250]
    if active:
        clauses: list[str] = []
        for item in active:
            nbr_str = "|".join(item.top_neighbors[:5]) if item.top_neighbors else "NONE"
            safe_ro = item.risk_object.replace('"', "")
            safe_nbr = nbr_str.replace('"', "")
            clauses.append(
                f'eval row=mvappend(row, "{safe_ro},{item.direct_risk:.2f},'
                f"{item.ppr_score:.6f},{item.diffused_risk:.2f},{item.amplification_ratio:.3f},"
                f'{item.neighbor_count},{safe_nbr},{item.ring_role},{epoch}")'
            )
        clauses.append(
            f'eval row=mvappend(row, "*,0.00,0.000000,0.00,1.000,0,NONE,Fallback,{epoch}")'
        )
        push_spl = (
            "| makeresults | "
            + " | ".join(clauses)
            + " | mvexpand row | eval p=split(row, \",\"), "
            "risk_object=mvindex(p,0), direct_risk=mvindex(p,1), ppr_score=mvindex(p,2), "
            "diffused_risk=mvindex(p,3), amplification_ratio=mvindex(p,4), "
            "neighbor_count=mvindex(p,5), top_neighbors=mvindex(p,6), "
            "ring_role=mvindex(p,7), updated_epoch=mvindex(p,8) "
            "| table risk_object, direct_risk, ppr_score, diffused_risk, amplification_ratio, "
            "neighbor_count, top_neighbors, ring_role, updated_epoch "
            "| outputlookup baseline_graph_ppr_lookup"
        )
        client.run_search_job(
            push_spl,
            earliest="-1m",
            latest="now",
            app=app,
            max_wait_sec=60.0,
            max_results=5,
        )

    pivots = [r for r in results if r.ring_role != "Isolated Entity"]
    return {
        "nodes_evaluated": len(results),
        "edges_built": len(edges),
        "active_ring_nodes": len(pivots),
        "lookup_path": str(csv_path),
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for Personalized PageRank computation and Splunk sync."""
    parser = argparse.ArgumentParser(
        description="Compute Personalized PageRank multi-hop risk diffusion for rba_siem."
    )
    parser.add_argument(
        "--sync-splunk",
        action="store_true",
        help="Query live Splunk risk graph and update baseline_graph_ppr_lookup.",
    )
    parser.add_argument(
        "--csv-out",
        type=Path,
        default=DEFAULT_PPR_CSV,
        help="Output CSV path for baseline_graph_ppr.csv.",
    )
    args = parser.parse_args(argv)

    if args.sync_splunk:
        from execution.utils.env_loader import load_splunk_env
        from execution.utils.splunk_client import SplunkClient

        client = SplunkClient(load_splunk_env())
        summary = sync_ppr_with_splunk(client, args.csv_out)
        print(f"[graph_ppr] Synced live PPR graph: {summary}")
        return 0

    write_ppr_lookup_csv([], args.csv_out)
    print(f"[graph_ppr] Initialized fallback lookup at {args.csv_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
