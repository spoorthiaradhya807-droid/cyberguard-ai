"""Read the official MITRE ATT&CK Enterprise STIX bundle into plain technique records."""
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

CITATION = re.compile(r"\(Citation:[^)]*\)")
MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
TAGS = re.compile(r"</?code>")


class AttackDataError(Exception):
    """The ATT&CK file is missing or is not a STIX bundle."""


@dataclass
class Technique:
    id: str
    name: str
    description: str
    tactics: list[str]  # tactic display names, e.g. "Execution"
    platforms: list[str] = field(default_factory=list)
    is_subtechnique: bool = False
    url: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def clean_text(text: str) -> str:
    text = CITATION.sub("", text or "")
    text = MD_LINK.sub(r"\1", text)
    text = TAGS.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def _attack_id(obj: dict) -> tuple[str, str]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url", "")
    return "", ""


def parse_bundle(path: str | Path) -> tuple[dict, list[Technique]]:
    """Return (metadata, techniques). Revoked and deprecated techniques are left out."""
    file = Path(path)
    if not file.is_file():
        raise AttackDataError(f"ATT&CK file not found: {file}")
    try:
        bundle = json.loads(file.read_text(encoding="utf-8"))
        objects = bundle["objects"]
    except (ValueError, KeyError, TypeError) as exc:
        raise AttackDataError(f"{file} is not a valid STIX bundle: {exc}") from exc

    tactic_names = {
        o["x_mitre_shortname"]: o["name"]
        for o in objects
        if o.get("type") == "x-mitre-tactic" and o.get("x_mitre_shortname")
    }
    collection = next((o for o in objects if o.get("type") == "x-mitre-collection"), {})
    techniques: list[Technique] = []
    skipped = 0
    for o in objects:
        if o.get("type") != "attack-pattern":
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            skipped += 1
            continue
        tid, url = _attack_id(o)
        if not tid:
            continue
        phases = [
            tactic_names.get(p["phase_name"], p["phase_name"])
            for p in o.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        techniques.append(
            Technique(
                id=tid,
                name=o.get("name", ""),
                description=clean_text(o.get("description", "")),
                tactics=phases,
                platforms=list(o.get("x_mitre_platforms", [])),
                is_subtechnique=bool(o.get("x_mitre_is_subtechnique")),
                url=url,
            )
        )
    if not techniques:
        raise AttackDataError("No techniques found in the bundle.")
    techniques.sort(key=lambda t: t.id)
    meta = {
        "name": collection.get("name", "Enterprise ATT&CK"),
        "version": collection.get("x_mitre_version", "unknown"),
        "modified": collection.get("modified", ""),
        "techniques": len(techniques),
        "skipped_revoked_or_deprecated": skipped,
        "source": "https://github.com/mitre-attack/attack-stix-data",
    }
    return meta, techniques
