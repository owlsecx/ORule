from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from .hashing import natural_hash, rule_hash
from .sysutil import run_cmd

@dataclass
class CollectedRule:
    rule_id: str
    rule: Dict[str, Any]

_FIELDS = (
    "action", "protocol", "src", "dst", "sport", "dport", "interface_in", "interface_out",
    "state", "ctstate", "icmp_type", "comment",
)

_HOOKS = {"input": "IN", "prerouting": "IN", "ingress": "IN", "output": "OUT", "postrouting": "OUT", "forward": "FWD"}

class FirewallEngine:
    name: str = "base"

    def available(self) -> bool:
        return False

    def collect(self) -> List[CollectedRule]:
        raise NotImplementedError(f"{self.__class__.__name__}.collect() not implemented")

    def _finish(self, family: str, chains: Dict[Tuple[str, str], List[Dict[str, Any]]],
                hooks: Dict[Tuple[str, str], str], policies: Dict[Tuple[str, str], str]) -> List[CollectedRule]:
        """chains: (table, chain) → rules in their order. A chain without a hook of
        its own gets the direction of the chains that jump to it."""
        direction: Dict[Tuple[str, str], Set[str]] = {k: {v} for k, v in hooks.items()}
        todo = list(direction)
        while todo:
            key = todo.pop()
            for rule in chains.get(key, []):
                kind, _, target = str(rule["action"]).partition(":")
                other = (key[0], target)
                if kind in ("JUMP", "GOTO") and target and not direction[key] <= direction.get(other, set()):
                    direction.setdefault(other, set()).update(direction[key])
                    todo.append(other)

        collected: List[CollectedRule] = []
        for key in dict.fromkeys([*policies, *chains]):
            table, chain = key
            rules = list(chains.get(key, []))
            for rule in rules:
                rule.pop("position", None)
            if key in policies:                 # what happens to all that no rule matches
                rules.insert(0, {**dict.fromkeys(_FIELDS), "action": policies[key], "policy": True, "text": f"policy {policies[key].lower()}"})
            for idx, rule in enumerate(rules, 0 if key in policies else 1):
                ways = direction.get(key, set())
                rid  = f"{family}:{table}:{chain}:{'policy' if rule.get('policy') else idx}"
                rule.update({
                    "engine": self.name, "family": family, "table": table, "chain": chain,
                    "direction": ways.copy().pop() if len(ways) == 1 else "IN" if "IN" in ways else "FWD" if ways else "NONE",
                })
                rule["position"]     = idx
                rule["rule_id"]      = rid
                rule["hash"]         = rule_hash(rule)
                rule["natural_hash"] = natural_hash(rule)
                collected.append(CollectedRule(rule_id=rid, rule=rule))
        return collected

# ─── nftables ──
def _nft_text(value: Any) -> str:
    """Values of the nft JSON the way nft writes them."""
    if isinstance(value, dict):
        if "set" in value and isinstance(value["set"], list):
            return "{" + ",".join(_nft_text(x) for x in value["set"]) + "}"
        if "range" in value:
            return "-".join(_nft_text(x) for x in value["range"])
        if "prefix" in value:
            return f"{value['prefix'].get('addr')}/{value['prefix'].get('len')}"
        if "payload" in value:
            p = value["payload"]
            return f"{p['protocol']} {p['field']}" if "field" in p else json.dumps(p, sort_keys=True)
        for kind in ("meta", "ct"):
            if isinstance(value.get(kind), dict):
                return f"{kind} {value[kind].get('key')}"
        return json.dumps(value, sort_keys=True)
    if isinstance(value, list):
        return ",".join(_nft_text(x) for x in value)
    return str(value)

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
            items = json.loads(out).get("nftables", [])
        except (json.JSONDecodeError, AttributeError) as ex:
            raise RuntimeError(f"nft JSON parse failed: {ex}") from ex

        families: Dict[str, Tuple[dict, dict, dict]] = {}
        for item in items:
            kind = "chain" if "chain" in item else "rule" if "rule" in item else ""
            if not kind:
                continue
            obj = item[kind]
            chains, hooks, policies = families.setdefault(obj.get("family", "ip"), ({}, {}, {}))
            if kind == "chain":
                key = (obj.get("table", "?"), obj.get("name", "?"))
                chains.setdefault(key, [])
                if obj.get("hook"):
                    hooks[key] = _HOOKS.get(obj["hook"], "NONE")
                    policies[key] = str(obj.get("policy", "accept")).upper()
            else:
                rule = self._parse_nft_expr(obj.get("expr", []), obj.get("comment"))
                chains.setdefault((obj.get("table", "?"), obj.get("chain", "?")), []).append(rule)
        return [c for fam, parts in families.items() for c in self._finish(fam, *parts)]

    def _parse_nft_expr(self, expr: List[Any], comment: Optional[str] = None) -> Dict[str, Any]:
        rule: Dict[str, Any] = dict.fromkeys(_FIELDS)
        text: List[str] = []

        def first(field: str, value: str) -> None:
            if rule[field] is None:
                rule[field] = value

        for e in expr:
            if not isinstance(e, dict) or not e:
                continue
            kind, body = next(iter(e.items()))
            if kind == "match":
                left, right, op = body.get("left"), body.get("right"), body.get("op", "==")
                name, value = _nft_text(left), _nft_text(right)
                text.append(f"{name} {'' if op in ('==', 'in') else op + ' '}{value}")
                seen = ("!" if op == "!=" else "" if op in ("==", "in") else op) + value
                proto, _, field = name.partition(" ")
                if name in ("meta iifname", "meta iif"):
                    first("interface_in", seen)
                elif name in ("meta oifname", "meta oif"):
                    first("interface_out", seen)
                elif name in ("meta l4proto", "ip protocol", "ip6 nexthdr"):
                    first("protocol", seen)
                elif name == "ct state":
                    rule["ctstate"] = (["!"] if op == "!=" else []) + sorted(value.strip("{}").split(","))
                elif field in ("dport", "sport"):
                    if proto != "th":
                        first("protocol", proto)
                    first(field, seen)
                elif proto in ("ip", "ip6") and field in ("saddr", "daddr"):
                    first("src" if field == "saddr" else "dst", seen)
                elif proto in ("icmp", "icmpv6") and field == "type":
                    first("protocol", proto)
                    first("icmp_type", seen)
            elif kind == "counter":
                text.append("counter")          # its numbers change with every packet
            elif kind in ("accept", "drop", "reject", "return", "queue", "masquerade", "redirect", "dnat", "snat", "tproxy"):
                rule["action"] = kind.upper()
                text.append(kind + (f" {_nft_text(body)}" if body else ""))
            elif kind in ("jump", "goto"):
                rule["action"] = f"{kind.upper()}:{body.get('target')}"
                text.append(f"{kind} {body.get('target')}")
            elif kind == "xt":                  # written by iptables; nft cannot say what it is
                text.append(f"xt {_nft_text(body)}")
            else:
                text.append(kind + (f" {_nft_text(body)}" if body else ""))
        if rule["action"] is None:
            rule["action"] = "LOG" if any("log" in e for e in expr if isinstance(e, dict)) else "CONTINUE"
        if comment:
            rule["comment"] = comment
            text.append(f'comment "{comment}"')
        rule["text"] = " ".join(text)
        return rule

# ─── iptables ──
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
        table = ""
        chains: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        hooks: Dict[Tuple[str, str], str] = {}
        policies: Dict[Tuple[str, str], str] = {}
        for ln in (l.strip() for l in out.splitlines()):
            if ln.startswith("*"):
                table = ln[1:]
            elif ln.startswith(":") and table:
                name, policy = ln[1:].split()[:2]
                chains[(table, name)] = []
                if policy != "-":
                    hooks[(table, name)]    = _HOOKS.get(name.lower(), "NONE")
                    policies[(table, name)] = policy
            elif ln.startswith("-A ") and table:
                rule = self._parse_line(ln)
                own = [n for t, n in chains if t == table]
                if rule["action"] in own:       # a chain, not a verdict
                    rule["action"] = f"JUMP:{rule['action']}"
                chains.setdefault((table, rule.pop("chain")), []).append(rule)
        return self._finish(self._family, chains, hooks, policies)

    def _parse_line(self, ln: str) -> Dict[str, Any]:
        try:
            tokens = shlex.split(ln)
        except ValueError:
            tokens = ln.split()
        rule: Dict[str, Any] = {**dict.fromkeys(_FIELDS), "chain": tokens[1]}
        single = {
            "-p": "protocol", "-s": "src", "-d": "dst", "-i": "interface_in", "-o": "interface_out",
            "--dport": "dport", "--dports": "dport", "--ports": "dport", "--sport": "sport", "--sports": "sport",
            "--icmp-type": "icmp_type", "--icmpv6-type": "icmp_type", "--comment": "comment",
        }
        negated = False
        i = 2
        while i < len(tokens):
            t = tokens[i]
            value = tokens[i + 1] if i + 1 < len(tokens) else ""
            if t == "!":
                negated = True
                i += 1
                continue
            sign = "!" if negated else ""
            negated = False
            if t in single:
                rule[single[t]] = sign + value
                i += 2
            elif t in ("--state", "--ctstate"):
                rule[t[2:]] = ([sign] if sign else []) + sorted(x for x in value.split(",") if x)
                i += 2
            elif t in ("-j", "-g"):
                rule["action"] = value if t == "-j" else f"GOTO:{value}"
                i += 2
            else:
                i += 1
        rule["action"] = rule["action"] or "CONTINUE"
        rule["text"]   = ln.split(" ", 2)[2] if ln.count(" ") > 1 else ""
        return rule

# ─── ip6tables ──
class Ip6tablesEngine(IptablesEngine):
    name     = "ip6tables"
    _save_cmd = "ip6tables-save"
    _family   = "ip6"

class BothIptablesEngine(FirewallEngine):
    """IPv4 and IPv6 rules are separate; looking at one only would miss the other."""
    name = "iptables+ip6tables"

    def available(self) -> bool:
        return IptablesEngine().available() and Ip6tablesEngine().available()

    def collect(self) -> List[CollectedRule]:
        return IptablesEngine().collect() + Ip6tablesEngine().collect()

# ─── UFW ──
class UfwEngine(FirewallEngine):
    name = "ufw"

    def available(self) -> bool:
        rc, _, _ = run_cmd(["ufw", "status"])
        return rc == 0

    def collect(self) -> List[CollectedRule]:
        rc, out, e = run_cmd(["ufw", "status", "verbose"])
        if rc != 0:
            raise RuntimeError(f"ufw status failed (rc={rc}): {e.strip()}")
        return self.parse(out)

    def parse(self, out: str) -> List[CollectedRule]:
        names    = {"incoming": "INPUT", "outgoing": "OUTPUT", "routed": "FORWARD"}
        hooks    = {("filter", c): _HOOKS[c.lower()] for c in names.values()}
        policies: Dict[Tuple[str, str], str] = {}
        parts: Dict[str, Dict[Tuple[str, str], List[Dict[str, Any]]]] = {"ip": {}, "ip6": {}}
        if re.search(r"^Status: inactive", out, re.M):
            policies = {("filter", c): "ACCEPT" for c in names.values()}
        for ln in out.splitlines():
            if ln.startswith("Default:"):
                for action, way in re.findall(r"(\w+) \((\w+)\)", ln):
                    if way in names and action != "disabled":
                        policies[("filter", names[way])] = {"allow": "ACCEPT", "deny": "DROP"}.get(action, action.upper())
                continue
            rule = self._parse_ufw_line(ln.strip())
            if rule:
                parts[rule.pop("_family")].setdefault(("filter", rule.pop("chain")), []).append(rule)
        return self._finish("ip", parts["ip"], hooks, policies) + (self._finish("ip6", parts["ip6"], hooks, {}) if parts["ip6"] else [])

    @staticmethod
    def _side(text: str) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
        """(address, port, protocol, interface) of "10.0.0.1 22/tcp (v6) on eth0"."""
        m = re.search(r" on (\S+)$", text)
        iface = m.group(1) if m else None
        text  = (text[:m.start()] if m else text).replace("(v6)", "").strip()
        address = port = proto = None
        for word in text.split():
            if word.lower() == "anywhere":
                continue
            m = re.fullmatch(r"(\d+(?:[:,]\d+)*)(?:/(\w+))?", word)
            if m:
                port, proto = m.group(1), m.group(2) or proto
            elif re.match(r"[0-9a-fA-F:.]+(?:/\d+)?(?:/\w+)?$", word) and (":" in word or "." in word):
                m = re.match(r"(.*?)(?:/(tcp|udp|\w*[a-z]\w*))?$", word)
                address, proto = m.group(1), m.group(2) or proto
            else:                               # the name of an application profile
                port = f"{port} {word}" if port else word
        return address, port, proto, iface

    def _parse_ufw_line(self, ln: str) -> Optional[Dict[str, Any]]:
        # UFW lines: "22/tcp (v6)   ALLOW IN    Anywhere (v6)   # comment"
        m = re.match(r"^(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+?)(?:\s+#\s*(.*))?$", ln)
        if not m:
            return None
        to, action, way, source, comment = m.groups()
        rule: Dict[str, Any] = {**dict.fromkeys(_FIELDS), "action": action, "comment": comment, "text": re.sub(r"\s+", " ", ln)}
        dst, dport, proto, d_if = self._side(to)
        src, sport, proto2, s_if = self._side(re.sub(r"\s*\((?:log|log-all)\)$", "", source))
        rule.update({"dst": dst, "dport": dport, "protocol": proto or proto2, "src": src, "sport": sport})
        way = way or "IN"
        rule["interface_in"], rule["interface_out"] = {"IN": (d_if, None), "OUT": (None, s_if or d_if), "FWD": (s_if, d_if)}[way]
        rule["chain"]   = {"IN": "INPUT", "OUT": "OUTPUT", "FWD": "FORWARD"}[way]
        rule["_family"] = "ip6" if "(v6)" in ln else "ip"
        return rule

# ─── Engine picker ───────────────────────────────────────────
ENGINES: Dict[str, type] = {
    "nft":       NftablesEngine,
    "nftables":  NftablesEngine,
    "iptables":  IptablesEngine,
    "ip6tables": Ip6tablesEngine,
    "ufw":       UfwEngine,
    "iptables+ip6tables": BothIptablesEngine,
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
        for cls in (NftablesEngine, BothIptablesEngine, IptablesEngine, Ip6tablesEngine, UfwEngine):
            e = cls()
            if e.available():
                return e
        raise RuntimeError(
            "No supported firewall engine found. "
            "Ensure nft / iptables-save / ip6tables-save / ufw is installed and run as root."
        )

    raise ValueError(f"Unknown engine: '{preferred}'. "
                     f"Valid: {', '.join(sorted(ENGINES.keys()))}, auto")
