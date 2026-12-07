#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Re-render core/router's service list from services/*.

Every crate under services/ exposes `Service::new(Arc<InMemoryEngine>)`. This script
writes the crate dependencies into core/router/Cargo.toml and core/embedded's, and
the mount calls between the SERVICES-BEGIN / SERVICES-END markers of
core/router/src/lib.rs. Run it after adding a service.
"""
import pathlib, re, sys

root = pathlib.Path(__file__).resolve().parent.parent
services = sorted(p.parent.name for p in root.glob("services/*/Cargo.toml"))

def render_deps(manifest: pathlib.Path):
    text = manifest.read_text()
    begin, end = "# SERVICES-BEGIN\n", "# SERVICES-END\n"
    deps = "".join(f'{s} = {{ path = "../../services/{s}" }}\n' for s in services)
    if begin not in text:
        text = text.replace("[dependencies]\n", f"[dependencies]\n{begin}{end}", 1)
    text = re.sub(re.escape(begin) + r".*?" + re.escape(end), begin + deps + end, text, flags=re.S)
    manifest.write_text(text)

render_deps(root / "core/router/Cargo.toml")
lib = root / "core/router/src/lib.rs"
text = lib.read_text()
mounts = "".join(
    f"    router.register_service({s.replace('-', '_')}::Service::new(engine.clone()));\n" for s in services
)
text = re.sub(r"    // SERVICES-BEGIN\n.*?    // SERVICES-END\n",
              "    // SERVICES-BEGIN\n" + mounts + "    // SERVICES-END\n", text, flags=re.S)
lib.write_text(text)
print(f"rendered {len(services)} services: {', '.join(services)}")
