<h1 align="center">🦉 ORule</h1>

<p align="center"><b>Firewall Rule Change Auditor</b><br/>
nftables · iptables · ip6tables · ufw · baseline · diff · risk scoring · JSONL timeline · tamper detection</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ORule/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit only hosts you own or are explicitly
> permitted to assess. Reading live firewall rules generally requires **root**.

## 📌 Overview

ORule is a **forensics-grade firewall change auditor**. It captures a **baseline**
of the live ruleset across **nftables**, **iptables**, **ip6tables** and **ufw**,
then **diffs** the current rules against it — detecting adds, deletes, modifies
and **moves**, scoring each change by **risk**, and flagging **tamper** (baseline
integrity). Events stream to a **JSONL timeline**; snapshots are rotated and can
be diffed pairwise; a **high-risk open-port** review flags any/any ACCEPT on
sensitive ports. Output includes HTML/JSON/text reports and optional **syslog**
export, run once or continuously. It runs as an interactive console or from the
CLI with graceful degradation and signal handling.

## 💭 Why I built this

Firewalls drift: a temporary `ACCEPT` that never gets removed, a rule quietly
reordered, a baseline file tampered with. Noticing means capturing a known-good
snapshot and diffing it meaningfully — across nft/iptables/ufw, with risk
awareness, not just a text diff. I wanted one auditor that baselines the live
ruleset, scores what changed and how risky it is, keeps a tamper-evident
timeline, and can watch continuously.

## ✨ Features

- **Engines** — nftables, iptables together with ip6tables, ufw (auto-detected; an audit uses the one of the baseline)
- **Baseline & diff** — capture, integrity-verified baseline; add/delete/modify/move detection by what the rules say, default policies included
- **Risk** — per-change risk scoring (chains, actions, sensitive ports, any/any)
- **Timeline** — JSONL event log, snapshot rotation, pairwise snapshot diff
- **Review** — high-risk open-port flagging, baseline summary
- **Output** — self-contained HTML page, CSV, JSONL and text reports, changes to syslog; one-shot or continuous watch
- Interactive console TUI and a full non-interactive CLI

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/ORule.git
cd ORule
pip install .           # installs the `ORule` command
# or: python3 -m orule
```

Pure standard library — no third-party dependencies. Needs **root** to read live
firewall rules.

## 🚀 Usage

```bash
sudo ORule --baseline            # capture current rules as the baseline
sudo ORule --audit               # one-shot diff against the baseline
sudo ORule --watch 60            # continuous monitor every 60s
sudo ORule --summary                # baseline summary + integrity check
sudo ORule --high-risk              # flag any/any ACCEPT on sensitive ports
sudo ORule                       # interactive console
```

Baseline, log and snapshots are kept in `/var/lib/orule` (`--dir DIR` for another place).
An audit that finds changes writes them to the log and makes the present state the new baseline;
`--dry-run` only shows them. Exit code: 0 no change, 2 changes found, 1 error.

---
## 🗂️ Project layout

A Python package (`orule/`): `colours`, `logging_setup`, `banner_help`, `ui`,
`constants`, `sysutil`, `hashing`, `engines`, `risk`, `baseline`, `diff`,
`report`, `htmlkit`, `interrupt`, `audit`, `prompts`, `modules`, `snapshots`, `menu`, `cli` and
`entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ORule/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
