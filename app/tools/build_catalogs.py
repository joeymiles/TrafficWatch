"""Makes app/catalog/*.json from the public catalogs. Run by a developer, never by the app.

    python app/tools/build_catalogs.py <folder with the downloads>

The folder holds three files, downloaded first:
  attack.json   https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
  misp-ta.json  https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json
  rmm.json      https://lolrmm.io/api/rmm_tools.json

The results are small, are read in review like code, and ship with the app, so
the app itself never downloads them. Licences: app/catalog/NOTICE.md.
"""
from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP))
from threat_names import squash  # noqa: E402

OUT = APP / "catalog"

# Names that ThreatFox and ATT&CK use for different malware.
NOT_THE_SAME = {"chaos", "hermes", "hook"}

# LOLRMM also lists file sharing, terminals and viewers that only control OTHER
# computers. Only tools that let someone control THIS computer belong here.
FROM_THE_MIXED_LIST = {
    "UltraVNC", "Ultra VNC", "RealVNC", "VNC", "VNC Connect", "TightVNC", "TigerVNC", "pcAnywhere",
    "TrustConnect", "Quick Assist", "Parsec", "Chrome Remote Desktop", "NoMachine", "rdpwrap", "Veyon",
}
# In the main list too, but these watch, back up, update or protect computers.
NOT_CONTROL = re.compile(
    r"(?i)zabbix|nezha|komari|rapid7|freshservice|site24x7|ocs inventory|ninite|msp360|faronics|nvda|royal|"
    r"servicedesk|sophos|vizor|eset|auvik|domotz|netmaster|absolute|pandora|webex|adobe"
)
# A part that gives no control by itself, or a file people only download.
SKIP_FILES = re.compile(
    r"setup|install|remover|vncviewer|vncconfig|vnconfig|backup|updater|feedback|^g2m|"
    r"^(intouch|simpleservice|beacon-agent|sentinel-agent|opale-agent)\.exe$"
)
# Known files whose names do not contain the name of the tool.
ALSO = {
    "aa_v3.exe": "Ammyy Admin",
    "awhost32.exe": "pcAnywhere",
    "basupsrvc.exe": "N-able",
    "client32.exe": "NetSupport Manager",
    "dwagent.exe": "DW Service",
    "dwagsvc.exe": "DW Service",
    "dwrcs.exe": "DameWare",
    "g2comm.exe": "GoToMyPC",
    "g2host.exe": "GoToMyPC",
    "g2svc.exe": "GoToMyPC",
    "lmi_rescue.exe": "LogMeIn Rescue",
    "lmi_rescue_srv.exe": "LogMeIn Rescue",
    "ltsvc.exe": "ConnectWise Automate",
    "meshagent.exe": "MeshCentral",
    "parsecd.exe": "Parsec",
    "remoting_host.exe": "Chrome Remote Desktop",
    "rfusclient.exe": "Remote Manipulator System",
    "romserver.exe": "LiteManager",
    "rserver3.exe": "Radmin",
    "rutserv.exe": "Remote Utilities",
    "rutview.exe": "Remote Utilities",
    "srserver.exe": "Splashtop",
    "srservice.exe": "Splashtop",
    "strwinclt.exe": "Splashtop",
    "tvnserver.exe": "TightVNC",
    "winvnc.exe": "VNC",
    "winvnc4.exe": "VNC",
    "za_connect.exe": "Zoho Assist",
    "zaservice.exe": "Zoho Assist",
}


def load(folder: Path, name: str):
    return json.loads((folder / name).read_text(encoding="utf-8"))


def outside_id(o: dict) -> str:
    return next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")


# The names that news reports use most, such as Cozy Bear and Labyrinth Chollima.
ANIMAL = re.compile(r"(?i)\b(bear|panda|kitten|spider|chollima|tiger|buffalo|leopard|jackal|crane|hawk|lynx|wolf)$")


def threats(folder: Path) -> dict:
    objects = load(folder, "attack.json")["objects"]
    live = {o["id"]: o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    software = {i: o for i, o in live.items() if o["type"] in ("malware", "tool")}
    actors = {i: o for i, o in live.items() if o["type"] == "intrusion-set"}
    used_by = defaultdict(set)
    for o in live.values():
        if o["type"] == "relationship" and o["relationship_type"] == "uses":
            if o["source_ref"] in actors and o["target_ref"] in software:
                used_by[o["target_ref"]].add(outside_id(actors[o["source_ref"]]))

    misp = defaultdict(list)
    for v in load(folder, "misp-ta.json")["values"]:
        meta = v.get("meta") or {}
        words = " ".join([*meta.get("synonyms", []), *meta.get("refs", [])])
        for gid in set(re.findall(r"\bG\d{4}\b", words)):
            misp[gid] += [v["value"], *meta.get("synonyms", [])]

    owners = defaultdict(set)
    entries = {}
    for i, o in software.items():
        sid = outside_id(o)
        entries[sid] = {"name": o["name"], "groups": sorted(used_by[i])}
        for name in {o["name"], *o.get("x_mitre_aliases", [])}:
            if len(squash(name)) >= 4 and squash(name) not in NOT_THE_SAME:
                owners[squash(name)].add(sid)
    groups = {}
    for o in actors.values():
        gid = outside_id(o)
        also, seen = [], {squash(o["name"]), "the" + squash(o["name"])}
        for name in [*o.get("aliases", []), *misp[gid]]:
            if squash(name) not in seen and not re.fullmatch(r"G\d{4}", name) and len(name) <= 40:
                seen.add(squash(name))
                also.append(name)
        groups[gid] = {"name": o["name"], "also": sorted(also, key=lambda n: not ANIMAL.search(n))[:3]}
    version = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    return {
        "source": f"MITRE ATT&CK {version}; other names for groups from the MISP galaxy",
        "names": {n: next(iter(s)) for n, s in sorted(owners.items()) if len(s) == 1},
        "software": dict(sorted(entries.items())),
        "groups": dict(sorted(groups.items())),
    }


def tools(folder: Path) -> dict:
    """File names that contain the name of their tool, so a match can hardly be another program."""
    files = dict(ALSO)
    for x in load(folder, "rmm.json"):
        name = re.sub(r"\s*\(.*", "", x["Name"]).strip()
        if NOT_CONTROL.search(name) or (x["Category"] != "RMM" and x["Name"] not in FROM_THE_MIXED_LIST):
            continue
        parts = x["Details"].get("PEMetadata") or []
        parts = [parts] if isinstance(parts, dict) else parts
        paths = [str(p.get("Filename") or "") for p in parts]
        paths += [str(p) for p in x["Details"].get("InstallationPaths") or []]
        for path in paths:
            file = re.split(r"[\\/]", path.strip().strip('"'))[-1].lower()
            stem, word = squash(file[:-4].split("*")[0]), squash(name)
            if not file.endswith(".exe") or not file.isascii() or len(stem) < 6 or SKIP_FILES.search(file):
                continue
            if stem in word or word[: max(6, len(word) // 2)] in stem:
                if file not in files or len(name) < len(files[file]):
                    files[file] = name
    return {"source": "LOLRMM", "files": dict(sorted(files.items()))}


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for name, make in (("threats", threats), ("remote_tools", tools)):
        text = json.dumps(make(Path(sys.argv[1])), indent=0, ensure_ascii=False)
        (OUT / f"{name}.json").write_text(text + "\n", encoding="utf-8", newline="\n")
        print(name, len(text))
