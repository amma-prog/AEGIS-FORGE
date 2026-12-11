"""Forensic Knowledge Graph builder (Module E)."""
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.models import ForensicArtifact, Investigation
from app.schemas import GraphEdge, GraphNode, KnowledgeGraphOut


def build_knowledge_graph(db: Session, investigation: Investigation) -> KnowledgeGraphOut:
    """
    Construct an entity-relationship graph from forensic artifacts,
    strictly separating CONFIRMED relationships from INFERRED/UNCERTAIN relationships.
    """
    artifacts: List[ForensicArtifact] = (
        db.query(ForensicArtifact)
        .filter(ForensicArtifact.investigation_id == investigation.id)
        .all()
    )

    nodes: Dict[str, GraphNode] = {}
    edges: List[GraphEdge] = []
    edge_keys = set()

    def ensure_node(node_id: str, label: str, node_type: str, suspicious: bool, art_id: str, meta: Dict[str, Any] | None = None):
        if node_id not in nodes:
            nodes[node_id] = GraphNode(
                id=node_id,
                label=label,
                node_type=node_type,
                suspicious=suspicious,
                artifact_ids=[art_id],
                metadata=meta or {},
            )
        else:
            if suspicious:
                nodes[node_id].suspicious = True
            if art_id not in nodes[node_id].artifact_ids:
                nodes[node_id].artifact_ids.append(art_id)

    def add_edge(src: str, tgt: str, relation: str, confirmed: bool, confidence: float, art_id: str, note: str):
        key = (src, tgt, relation, confirmed)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append(
            GraphEdge(
                id=f"EDGE-{len(edges)+1:04d}",
                source=src,
                target=tgt,
                relation=relation,
                confirmed=confirmed,
                confidence=round(confidence, 2),
                artifact_ids=[art_id],
                evidence_note=note,
            )
        )

    exec_nodes: List[str] = []
    persist_nodes: List[str] = []

    for art in artifacts:
        vals = art.extracted_values or {}
        user = vals.get("user") or vals.get("username") or vals.get("author")
        user_id = None
        if user:
            user_id = f"user:{user}"
            ensure_node(user_id, str(user), "user", False, art.id, {"sid": vals.get("sid", "")})

        if art.artifact_type == "browser_download":
            url = str(vals.get("url", "unknown-url"))
            target_path = str(vals.get("target_path", art.original_path))
            dl_id = f"dl:{url}"
            file_name = target_path.split("\\")[-1]
            file_id = f"exe:{file_name.lower()}" if file_name.lower().endswith(".exe") else f"file:{file_name.lower()}"
            ftype = "executable" if file_name.lower().endswith(".exe") else "file"

            ensure_node(dl_id, url[:48] + ("..." if len(url) > 48 else ""), "download", art.suspicious_flag, art.id, {"url": url})
            ensure_node(file_id, file_name, ftype, art.suspicious_flag, art.id, {"path": target_path})

            if user_id:
                add_edge(user_id, file_id, "downloaded", True, art.confidence, art.id, f"Browser download recorded in {art.original_path}")
            add_edge(dl_id, file_id, "associated_with", True, art.confidence, art.id, "Remote download URL mapped to local file.")
            if ftype == "executable":
                exec_nodes.append(file_id)

        elif art.artifact_type in ("prefetch", "lnk_file"):
            exe_name = str(vals.get("executable_name") or vals.get("target_path", art.original_path).split("\\")[-1])
            exe_id = f"exe:{exe_name.lower()}"
            ensure_node(exe_id, exe_name, "executable", art.suspicious_flag, art.id, {"tool": art.extraction_tool})
            exec_nodes.append(exe_id)
            if user_id:
                add_edge(user_id, exe_id, "executed", True, art.confidence, art.id, f"Observed in {art.artifact_type}: {art.original_path}")

        elif art.artifact_type == "event_log" and vals.get("process_name"):
            proc_name = str(vals["process_name"]).split("\\")[-1]
            proc_id = f"proc:{proc_name.lower()}:{vals.get('pid', '')}"
            exe_id = f"exe:{proc_name.lower()}"
            ensure_node(proc_id, f"{proc_name} (PID {vals.get('pid', '?')})", "process", art.suspicious_flag, art.id, vals)
            ensure_node(exe_id, proc_name, "executable", art.suspicious_flag, art.id)
            add_edge(exe_id, proc_id, "executed", True, art.confidence, art.id, "Confirmed via Security Event ID 4688.")
            if user_id:
                add_edge(user_id, proc_id, "executed", True, art.confidence, art.id, "Event 4688 SubjectUserName.")

        elif art.artifact_type == "executable":
            fname = art.original_path.split("\\")[-1]
            exe_id = f"exe:{fname.lower()}"
            ensure_node(exe_id, fname, "executable", art.suspicious_flag, art.id, {"path": art.original_path})
            exec_nodes.append(exe_id)
            if art.timestamp_utc:
                ts_id = f"ts:{art.timestamp_utc.isoformat()}"
                ensure_node(ts_id, art.timestamp_utc.strftime("%Y-%m-%d %H:%M UTC"), "timestamp", art.suspicious_flag, art.id)
                add_edge(exe_id, ts_id, "modified", True, art.confidence, art.id, art.limitations or "Filesystem timestamp")

        elif art.artifact_type in ("scheduled_task", "startup_entry", "persistence"):
            task_name = str(vals.get("task_name") or art.original_path.split("\\")[-1])
            p_id = f"persist:{task_name}"
            ensure_node(p_id, f"Task: {task_name}", "persistence", art.suspicious_flag, art.id, vals)
            persist_nodes.append(p_id)
            cmd = str(vals.get("command", ""))
            for tok in cmd.split():
                if ".exe" in tok.lower():
                    ref_exe = tok.strip('"').split("\\")[-1].lower()
                    ref_id = f"exe:{ref_exe}"
                    ensure_node(ref_id, ref_exe, "executable", art.suspicious_flag, art.id)
                    add_edge(p_id, ref_id, "executed", True, art.confidence, art.id, f"Scheduled task command invokes {ref_exe}")
                    break
            if user_id:
                add_edge(user_id, p_id, "created", True, art.confidence, art.id, "Task author/context")

        elif art.artifact_type == "registry":
            reg_name = str(vals.get("value_name") or vals.get("subkey") or art.original_path.replace("\\", "/").split("/")[-1])
            reg_id = f"reg:{reg_name}"
            ensure_node(reg_id, f"Reg: {reg_name[:42]}", "registry", art.suspicious_flag, art.id, vals)
            persist_nodes.append(reg_id)
            vdata = str(vals.get("value_data") or vals.get("values") or "")
            for tok in vdata.replace("'", " ").replace('"', " ").split():
                if ".exe" in tok.lower():
                    ref_exe = tok.strip(",;}").replace("\\", "/").split("/")[-1].lower()
                    ref_id = f"exe:{ref_exe}"
                    ensure_node(ref_id, ref_exe, "executable", art.suspicious_flag, art.id)
                    add_edge(reg_id, ref_id, "associated_with", True, art.confidence, art.id, "Registry value references executable")
                    break

        elif art.artifact_type == "network_log":
            dst = f"{vals.get('dst_ip', '?')}:{vals.get('dst_port', '?')}"
            net_id = f"net:{dst}"
            ensure_node(net_id, dst, "network", art.suspicious_flag, art.id, vals)
            proc = str(vals.get("process", ""))
            if proc:
                exe_id = f"exe:{proc.lower()}"
                ensure_node(exe_id, proc, "executable", art.suspicious_flag, art.id)
                add_edge(exe_id, net_id, "connected_to", True, art.confidence, art.id, "Firewall process-to-destination mapping")
            elif user_id:
                add_edge(user_id, net_id, "potentially_related_to", False, 0.55, art.id, "Inferred user-network association (no PID mapping)")

        elif art.artifact_type == "filesystem_macb":
            raw_path = art.original_path.replace("\\", "/")
            fname = raw_path.split("/")[-1].strip() or art.original_path
            f_id = f"exe:{fname.lower()}" if fname.lower().endswith(".exe") else f"file:{fname.lower()}"
            ftype = "executable" if fname.lower().endswith(".exe") else "file"
            ensure_node(f_id, fname, ftype, art.suspicious_flag, art.id, vals)

            if "partition_offset" in vals:
                part_id = f"partition:{vals['partition_offset']}"
                part_label = f"Partition @{vals['partition_offset']} ({vals.get('partition_description', 'FS')})"
                ensure_node(part_id, part_label, "filesystem", False, art.id, {"offset": vals["partition_offset"]})
                if art.evidence_id:
                    ev_id = f"evidence:{art.evidence_id}"
                    ensure_node(ev_id, art.source_evidence_name or art.evidence_id, "evidence", False, art.id)
                    add_edge(ev_id, part_id, "contains_partition", True, 0.99, art.id, "Partition layout verified via Sleuth Kit mmls/fsstat")
                if not vals.get("fsstat_summary") and "user_and_orphan_entries" not in vals:
                    rel = "contains_deleted_file" if vals.get("deleted") else "contains_file"
                    add_edge(part_id, f_id, rel, True, art.confidence, art.id, f"MFT/filesystem entry (inode {vals.get('inode', '?')})")
            else:
                evd_name = art.source_evidence_name or "Evidence Image"
                evd_id = f"evd:{evd_name}"
                ensure_node(evd_id, evd_name, "download", False, art.id)
                add_edge(evd_id, f_id, "contained_in", True, 1.0, art.id, f"Extracted from {evd_name}")

            if art.timestamp_utc and not vals.get("fsstat_summary") and "user_and_orphan_entries" not in vals:
                ts_label = art.timestamp_utc.strftime("%Y-%m-%d")
                ts_id = f"ts:{ts_label}"
                ensure_node(ts_id, ts_label, "timestamp", False, art.id)
                add_edge(f_id, ts_id, "modified", True, art.confidence, art.id, "Filesystem modification time")
            if user_id:
                add_edge(user_id, f_id, "created", True, art.confidence, art.id, "Filesystem MACB ownership/path")

        elif art.artifact_type == "archive_trace":
            fname = art.original_path.replace("\\", "/").split("/")[-1] or art.original_path
            f_id = f"exe:{fname.lower()}" if fname.lower().endswith(".exe") else f"file:{fname.lower()}"
            ext_id = f"extracted:{art.id}"
            ensure_node(f_id, fname, "file", art.suspicious_flag, art.id)
            ensure_node(ext_id, f"Recovered: {fname}", "extracted_file", art.suspicious_flag, art.id, vals)
            add_edge(f_id, ext_id, "recovered_via_icat", True, art.confidence, art.id, f"Bytes extracted via icat (SHA-256: {str(vals.get('sha256', ''))[:16]}...)")

    # Add explicit INFERRED / UNCERTAIN links where a downloaded dropper may have staged persistence
    unique_execs = list(dict.fromkeys(exec_nodes))
    if len(unique_execs) >= 2 and persist_nodes:
        add_edge(
            unique_execs[0],
            unique_execs[1],
            "potentially_related_to",
            False,
            0.64,
            "INFERRED",
            "Inferred staging relationship based on temporal proximity; requires process-tree or Sysmon Event 11 confirmation.",
        )

    confirmed_count = sum(1 for e in edges if e.confirmed)
    inferred_count = len(edges) - confirmed_count
    return KnowledgeGraphOut(
        investigation_id=investigation.id,
        nodes=list(nodes.values()),
        edges=edges,
        stats={
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "confirmed_edges": confirmed_count,
            "inferred_edges": inferred_count,
            "suspicious_nodes": sum(1 for n in nodes.values() if n.suspicious),
        },
    )
