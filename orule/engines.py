from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .hashing import natural_hash, rule_hash
from .sysutil import parse_port_int, run_cmd

class CollectedRule:
    rule_id: str
    rule: Dict[str, Any]


class FirewallEngine:
    name: str = "base"

    def available(self) -> bool:
        return False

    def collect(self) -> List[CollectedRule]:
        raise NotImplementedError(f"{self.__class__.__name__}.collect() not implemented")

    @staticmethod
    def _direction(chain: str) -> str:
        c = chain.upper()
        if c in ("INPUT", "PREROUTING"):
            return "IN"
        if c in ("OUTPUT", "POSTROUTING"):
            return "OUT"
        return "FWD"


# ─── nftables ────────────────────────────────────────────────
class NftablesEngine(FirewallEngine):
    name = "nftables"

    def available(self) -> bool:
        rc, _, _ = run_cmd(["nft", "--version"])
        return rc == 0

    def collect(self) -> List[CollectedRule]:
        rc, out, e = run_cmd(["nft", "-j", "list", "ruleset"])
        if rc != 0:
            raise RuntimeError(f"nft failed (rc={rc}): {e.strip()}")
        try:
            data = json.loads(out)
        except json.JSONDecodeError as ex:
            raise RuntimeError(f"nft JSON parse failed: {ex}") from ex

        rules_by_tc: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        for item in data.get("nftables", []):
            if "rule" not in item:
                continue
            r     = item["rule"]
            fam   = r.get("family", "ip")
            table = r.get("table", "filter")
            chain = r.get("chain", "INPUT")
            parsed = self._parse_nft_expr(r.get("expr", []))
            comment = r.get("comment")
            parsed.update({
                "engine":  self.name,
                "family":  fam,
                "table":   table,
                "chain":   chain,
                "handle":  r.get("handle"),
                "comment": comment if isinstance(comment, str) else parsed.get("comment"),
                "raw":     None,
            })
            rules_by_tc.setdefault((f"{fam}:{table}", chain), []).append(parsed)

        collected: List[CollectedRule] = []
        for (ftable, chain), rr in rules_by_tc.items():
            fam, table = ftable.split(":", 1)
            for idx, rule in enumerate(rr, start=1):
                cname = rule.get("chain") or chain
                rid   = f"{fam}:{table}:{cname}:{idx}"
                rule["position"]     = idx
                rule["rule_id"]      = rid
                rule["direction"]    = self._direction(cname)
                rule["hash"]         = rule_hash(rule)
                rule["natural_hash"] = natural_hash(rule)
                collected.append(CollectedRule(rule_id=rid, rule=rule))
        return collected

    def _parse_nft_expr(self, expr: List[Any]) -> Dict[str, Any]:
        rule: Dict[str, Any] = {k: None for k in (
            "action", "protocol", "src", "dst",
            "sport", "dport", "interface_in", "interface_out",
            "state", "ctstate", "icmp_type", "comment",
        )}

        def set_first(k: str, v: Any) -> None:
            if v is not None and rule.get(k) is None:
                rule[k] = v

        for e in expr:
            if not isinstance(e, dict):
                continue

            # — match expressions —
            if "match" in e and isinstance(e["match"], dict):
                m     = e["match"]
                left  = m.get("left")
                right = m.get("right")
                if isinstance(left, dict):
                    ct = left.get("ct")
                    if ct == "state":
                        rule["ctstate"] = (list(right) if isinstance(right, list)
                                           else [right] if isinstance(right, str) else None)
                    meta = left.get("meta")
                    if meta == "iifname":
                        set_first("interface_in",  right if isinstance(right, str) else None)
                    if meta == "oifname":
                        set_first("interface_out", right if isinstance(right, str) else None)
                    if meta == "l4proto":
                        set_first("protocol", str(right).lower() if right is not None else None)

                    pl  = left.get("payload", {}) if isinstance(left.get("payload"), dict) else {}
                    hdr = pl.get("protocol") if pl else left.get("payload")

                    if hdr in ("tcp", "udp"):
                        set_first("protocol", hdr)
                        fld = pl.get("field") if pl else left.get("field")
                        if fld == "dport":
                            set_first("dport", str(right))
                        if fld == "sport":
                            set_first("sport", str(right))
                    if hdr == "ip" or hdr == "ip6":
                        fld = pl.get("field") if pl else left.get("field")
                        if fld == "saddr":
                            set_first("src", right if isinstance(right, str) else None)
                        if fld == "daddr":
                            set_first("dst", right if isinstance(right, str) else None)
                    if hdr == "icmp" or hdr == "icmpv6":
                        fld = pl.get("field") if pl else left.get("field")
                        if fld == "type":
                            set_first("icmp_type", str(right))

            # — comment —
            if "comment" in e and isinstance(e["comment"], str):
                set_first("comment", e["comment"])

            # — verdict —
            if "verdict" in e and isinstance(e["verdict"], dict):
                v = e["verdict"]
                if "accept" in v:
                    rule["action"] = "ACCEPT"
                elif "drop" in v:
                    rule["action"] = "DROP"
                elif "reject" in v:
                    rule["action"] = "REJECT"
                elif "return" in v:
                    rule["action"] = "RETURN"
                elif "goto" in v:
                    rule["action"] = f"GOTO:{v['goto']}"
                elif "jump" in v:
                    rule["action"] = f"JUMP:{v['jump']}"

            # — log —
            if "log" in e:
                rule.setdefault("action", "LOG")

        return rule


# ─── iptables ────────────────────────────────────────────────
class IptablesEngine(FirewallEngine):
    name = "iptables"
    _save_cmd = "iptables-save"
    _family   = "ip"

    def available(self) -> bool:
        rc, _, _ = run_cmd([self._save_cmd, "-t", "filter"])
        return rc == 0

    def collect(self) -> List[CollectedRule]:
        rc, out, e = run_cmd([self._save_cmd])
        if rc != 0:
            raise RuntimeError(f"{self._save_cmd} failed (rc={rc}): {e.strip()}")

        table: Optional[str] = None
        rules_by_tc: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

        for ln in (l.strip() for l in out.splitlines() if l.strip()):
            if ln.startswith("*"):
                table = ln[1:].strip()
                continue
            if ln.startswith("COMMIT"):
                table = None
                continue
            if not table or not ln.startswith("-A "):
                continue
            r = self._parse_line(ln)
            chain = r.get("chain", "INPUT") or "INPUT"
            r.update({
                "engine": self.name,
                "family": self._family,
                "table":  table,
                "chain":  chain,
                "raw":    ln,
            })
            rules_by_tc.setdefault((f"{self._family}:{table}", chain), []).append(r)

        collected: List[CollectedRule] = []
        for (ftable, chain), rr in rules_by_tc.items():
            fam, tbl = ftable.split(":", 1)
            for idx, rule in enumerate(rr, start=1):
                cname = rule.get("chain") or chain
                rid   = f"{fam}:{tbl}:{cname}:{idx}"
                rule["position"]     = idx
                rule["rule_id"]      = rid
                rule["direction"]    = self._direction(cname)
                rule["hash"]         = rule_hash(rule)
                rule["natural_hash"] = natural_hash(rule)
                collected.append(CollectedRule(rule_id=rid, rule=rule))
        return collected

    def _parse_line(self, ln: str) -> Dict[str, Any]:
        tokens = ln.split()
        rule: Dict[str, Any] = {k: None for k in (
            "action", "protocol", "src", "dst", "sport", "dport",
            "interface_in", "interface_out", "state", "ctstate",
            "icmp_type", "comment", "chain",
        )}
        PAIRS: Dict[str, str] = {
            "-A": "chain", "-p": "protocol", "-s": "src", "-d": "dst",
            "-i": "interface_in", "-o": "interface_out",
            "--dport": "dport", "--destination-port": "dport",
            "--sport": "sport", "--source-port": "sport",
            "--icmp-type": "icmp_type", "--comment": "comment",
            "-j": "_jump", "--to-destination": "_nat_dst",
        }
        STATE_FLAGS: Dict[str, str] = {
            "--state": "state", "--ctstate": "ctstate",
        }
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t in PAIRS and i + 1 < len(tokens):
                val = tokens[i + 1]
                key = PAIRS[t]
                if key == "_jump":
                    rule["action"] = val.upper()
                elif key == "_nat_dst":
                    pass  # NAT target destination — skip
                elif key == "protocol":
                    rule[key] = val.lower()
                elif key == "src" and val.startswith("!"):
                    rule[key] = "!" + val[1:]
                elif key == "dst" and val.startswith("!"):
                    rule[key] = "!" + val[1:]
                else:
                    rule[key] = val
                i += 2
                continue
            if t in STATE_FLAGS and i + 1 < len(tokens):
                rule[STATE_FLAGS[t]] = [x.strip() for x in tokens[i + 1].split(",") if x.strip()]
                i += 2
                continue
            if t == "--multiport" and i + 2 < len(tokens):
                # --multiport --dports 80,443
                i += 1
                continue
            i += 1
        if rule["action"] is None:
            rule["action"] = "UNKNOWN"
        return rule


# ─── ip6tables ───────────────────────────────────────────────
class Ip6tablesEngine(IptablesEngine):
    name     = "ip6tables"
    _save_cmd = "ip6tables-save"
    _family   = "ip6"

    def available(self) -> bool:
        rc, _, _ = run_cmd([self._save_cmd, "-t", "filter"])
        return rc == 0


# ─── UFW ─────────────────────────────────────────────────────
class UfwEngine(FirewallEngine):
    name = "ufw"

    def available(self) -> bool:
        rc, _, _ = run_cmd(["ufw", "status"])
        return rc == 0

    def collect(self) -> List[CollectedRule]:
        rc, out, e = run_cmd(["ufw", "status", "verbose"])
        if rc != 0:
            raise RuntimeError(f"ufw status failed (rc={rc}): {e.strip()}")

        collected: List[CollectedRule] = []
        idx = 0
        # Simple line-by-line parse of ufw verbose output
        for ln in out.splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("Status") or ln.startswith("Logging") \
                    or ln.startswith("Default") or ln.startswith("New profiles") \
                    or ln.startswith("To") or ln.startswith("--"):
                continue
            rule = self._parse_ufw_line(ln, idx)
            if rule:
                idx += 1
                cname = rule.get("chain", "INPUT")
                rid   = f"ip:filter:{cname}:{idx}"
                rule["position"]     = idx
                rule["rule_id"]      = rid
                rule["direction"]    = self._direction(cname)
                rule["hash"]         = rule_hash(rule)
                rule["natural_hash"] = natural_hash(rule)
                collected.append(CollectedRule(rule_id=rid, rule=rule))
        return collected

    def _parse_ufw_line(self, ln: str, idx: int) -> Optional[Dict[str, Any]]:
        rule: Dict[str, Any] = {
            "engine": self.name, "family": "ip", "table": "filter",
            "chain": "INPUT", "raw": ln,
            "action": None, "protocol": None, "src": None, "dst": None,
            "sport": None, "dport": None, "interface_in": None,
            "interface_out": None, "state": None, "ctstate": None,
            "icmp_type": None, "comment": None,
        }
        # UFW lines: "22/tcp   ALLOW IN    Anywhere"
        m = re.match(
            r"^(\S+)\s+(ALLOW|DENY|REJECT|LIMIT)\s*(IN|OUT|FWD)?\s*(.*)$",
            ln, re.IGNORECASE
        )
        if not m:
            return None
        port_proto, action, direction, rest = m.groups()
        rule["action"] = action.upper()
        if direction:
            d = direction.upper()
            rule["chain"] = "INPUT" if d == "IN" else "OUTPUT" if d == "OUT" else "FORWARD"
        # port/protocol
        if "/" in port_proto:
            parts = port_proto.split("/", 1)
            p = parse_port_int(parts[0])
            if p:
                rule["dport"] = str(p)
            rule["protocol"] = parts[1].lower()
        elif port_proto.isdigit():
            rule["dport"] = port_proto
        elif port_proto.lower() not in ("anywhere",):
            rule["protocol"] = port_proto.lower()
        rest = rest.strip()
        if rest and rest.lower() != "anywhere":
            rule["src"] = rest.split()[0]
        return rule


# ─── Engine picker ───────────────────────────────────────────
ENGINES: Dict[str, type] = {
    "nft":       NftablesEngine,
    "nftables":  NftablesEngine,
    "iptables":  IptablesEngine,
    "ip6tables": Ip6tablesEngine,
    "ufw":       UfwEngine,
}

def pick_engine(preferred: str) -> FirewallEngine:
    preferred = (preferred or "auto").lower().strip()

    if preferred in ENGINES:
        eng = ENGINES[preferred]()
        if not eng.available():
            raise RuntimeError(
                f"Engine '{preferred}' is not available "
                "(missing command, not root, or not installed)"
            )
        return eng

    if preferred == "auto":
        for cls in (NftablesEngine, IptablesEngine, Ip6tablesEngine, UfwEngine):
            e = cls()
            if e.available():
                return e
        raise RuntimeError(
            "No supported firewall engine found. "
            "Ensure nft / iptables-save / ip6tables-save / ufw is installed and run as root."
        )

    raise ValueError(f"Unknown engine: '{preferred}'. "
                     f"Valid: {', '.join(sorted(ENGINES.keys()))}, auto")
