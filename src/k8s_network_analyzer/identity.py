"""Evidence-based cgroup identity and optional Kubernetes PodList enrichment."""

import re
from collections import defaultdict

UUID_PATTERN = r"[0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12}"
POD = re.compile(r"(?:^|-)pod(" + UUID_PATTERN + r")(?:\.slice)?$", re.I)
SCOPE = re.compile(
    r"(?:cri-containerd|containerd|crio|docker|libpod)-([0-9a-f]{64})(?:\.scope)?$", re.I
)
HEX_ID = re.compile(r"[0-9a-f]{64}$", re.I)
CURRENT_TASKS = {"linked", "validated_scan"}


def cgroup_identity(paths: list[str]) -> dict:
    pods, containers = set(), set()
    for path in paths:
        parts = path.strip("/").split("/")
        under_pod = False
        for index, part in enumerate(parts):
            pod = POD.search(part)
            if pod:
                pods.add(pod.group(1).replace("_", "-").lower())
                under_pod = True
            scope = SCOPE.fullmatch(part)
            if scope:
                containers.add(scope.group(1).lower())
            elif HEX_ID.fullmatch(part) and (
                under_pod or (index > 0 and parts[index - 1] == "docker")
            ):
                containers.add(part.lower())
    return {"pod_uids": sorted(pods), "container_ids": sorted(containers)}


class K8sContext:
    """Offline enrichment; namespace sharing never establishes membership."""

    def __init__(self, document: dict | None = None):
        self.by_container = defaultdict(list)
        self.by_pod = defaultdict(list)
        if document is None:
            return
        if not isinstance(document, dict):
            raise ValueError("K8s context must be a Kubernetes Pod or PodList JSON object")
        if document.get("kind") == "Pod":
            pods = [document]
        elif document.get("kind") in {"PodList", "List"} and isinstance(
            document.get("items"), list
        ):
            pods = document["items"]
        else:
            raise ValueError("K8s context must have kind Pod, PodList, or List")
        for pod in pods:
            if not isinstance(pod, dict) or pod.get("kind", "Pod") != "Pod":
                raise ValueError("K8s context contains a non-Pod entry")
            metadata = pod.get("metadata", {})
            uid = metadata.get("uid", "")
            if not re.fullmatch(UUID_PATTERN, uid):
                raise ValueError("Each context Pod must have a full metadata.uid")
            row = {
                "pod_uid": uid.replace("_", "-").lower(),
                "pod_name": metadata.get("name"),
                "kubernetes_namespace": metadata.get("namespace"),
                "node_name": pod.get("spec", {}).get("nodeName"),
            }
            if row not in self.by_pod[row["pod_uid"]]:
                self.by_pod[row["pod_uid"]].append(row)
            status = pod.get("status", {})
            for category in (
                "containerStatuses",
                "initContainerStatuses",
                "ephemeralContainerStatuses",
            ):
                for container in status.get(category, []):
                    identifier = container.get("containerID", "").split("://")[-1].lower()
                    if not identifier:
                        continue
                    if not HEX_ID.fullmatch(identifier):
                        raise ValueError(
                            "Context containerID must contain a full 64-hex runtime ID"
                        )
                    entry = dict(row, container_name=container.get("name"))
                    if entry not in self.by_container[identifier]:
                        self.by_container[identifier].append(entry)

    def attribute(self, task: dict) -> dict:
        paths = task.get("cgroup_paths", [])
        candidates = cgroup_identity(paths)
        result = {
            "status": "unresolved",
            "container_id": None,
            "pod_uid": None,
            "sources": [],
            "candidates": candidates,
            "issues": [],
        }
        if task.get("task_status") not in CURRENT_TASKS:
            result["issues"].append("task_is_not_a_current_reference")
            return result
        if task.get("pid_conflict") or task.get("identity_conflict"):
            result["status"] = "conflict"
            result["issues"].append("kernel_identity_conflict")
            return result
        if task.get("cgroup_complete") is not True:
            result["issues"].append("cgroup_membership_incomplete")
            return result
        cids, uids = candidates["container_ids"], candidates["pod_uids"]
        if len(cids) > 1 or len(uids) > 1:
            result["status"] = "conflict"
            result["issues"].append("multiple_cgroup_identities")
            return result
        cid = cids[0] if cids else None
        uid = uids[0] if uids else None
        entries = self.by_container.get(cid, [])
        if len(entries) > 1 or (entries and uid and entries[0]["pod_uid"] != uid):
            result["status"] = "conflict"
            result["issues"].append("k8s_context_conflicts_with_membership")
            result["context_candidates"] = entries
            return result
        if cid or uid:
            result["sources"].append("task_own_cgroup")
        result.update(container_id=cid, pod_uid=uid)
        if entries:
            result.update(entries[0])
            result["sources"].append("k8s_context_container_id")
        elif uid and len(self.by_pod.get(uid, [])) == 1:
            result.update(self.by_pod[uid][0])
            result["sources"].append("k8s_context_pod_uid")
        elif uid and len(self.by_pod.get(uid, [])) > 1:
            result["issues"].append("conflicting_pod_context_metadata")
        result["status"] = (
            "resolved"
            if result["container_id"] and result["pod_uid"]
            else "container_only"
            if result["container_id"]
            else "pod_only"
            if result["pod_uid"]
            else "unresolved"
        )
        return result
