#!/usr/bin/env python3
"""THIRD_PARTY_NOTICES.md: engines (pinned commits) + every Rust crate with its license (cargo metadata)."""
import json, os, subprocess, sys, pathlib
inp = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("dist-in")
aether_ver = os.environ.get("AETHER_TAG", "v2.4.0").lstrip("v")
def commit(n):
    p = inp / n
    return p.read_text().strip() if p.exists() else "unknown"
meta = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--locked"], text=True))
ws = set(meta["workspace_members"])
rows = sorted({(p["name"], p["version"], p.get("license") or "see crate", p.get("repository") or "") for p in meta["packages"] if p["id"] not in ws})
out = ["# Third-party notices", "",
 "Sepehr itself is MIT licensed. It bundles and runs the following programs, built from source in CI, and links the Rust crates listed below.", "",
 "## Bundled engines", "",
 "| Component | License | Source (pinned) |", "|---|---|---|",
 f"| Aether {aether_ver} (CluvexStudio) | MIT | https://github.com/CluvexStudio/Aether @ `{commit('aether.commit')}` (includes vendored quiche, BSD-2-Clause) |",
 f"| psiphon-tunnel-core, ConsoleClient (CluvexStudio fork, branch `shirokhorshid`) | GPL-3.0 | https://github.com/CluvexStudio/psiphon-tunnel-core @ `{commit('psiphon.commit')}` |",
 f"| hev-socks5-tunnel (heiher) | MIT | https://github.com/heiher/hev-socks5-tunnel @ `{commit('hev.commit')}` |", "",
 "psiphon-tunnel-core is GPL-3.0: it runs as a separate process (`/usr/libexec/sepehr/psiphon-tunnel-core`) and its complete corresponding source is the repository and commit above.", "",
 "## Data", "",
 "* **Vazirmatn** font (Saber Rastikerdar), SIL Open Font License 1.1, bundled as `apps/desktop/ui/fonts/*.woff2`.", "",
 "* **flag-icons** (Panayiotis Lipiridis), MIT, bundled as `apps/desktop/ui/flags/*.svg`.", "",
 "* `assets/routing/*` and `assets/psiphon/server_entries.txt` come from the QW-AI-Code/Aether_Desktop reference project (MIT, (c) 2026 Cluvex Studio).", "",
 "## Rust crates linked into Sepehr", "", "| Crate | Version | License |", "|---|---|---|"]
out += [f"| [{n}]({r}) | {v} | {l} |" if r else f"| {n} | {v} | {l} |" for n, v, l, r in rows]
print("\n".join(out))
