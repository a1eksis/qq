#!/usr/bin/env python3
"""Check the discovery metadata that registries read from a packaged extension."""

import json
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile


def check_listing(archive_path: str) -> list[str]:
    with ZipFile(archive_path) as archive:
        pkg = json.loads(archive.read("extension/package.json"))
        manifest = ET.fromstring(archive.read("extension.vsixmanifest"))
        ships_test = "extension/test_package_vsix.py" in archive.namelist()

    problems = []
    tags = set(manifest.findtext("./{*}Metadata/{*}Tags", "").split(","))
    missing = (set(pkg["keywords"]) | {"__ext_qq"}) - tags
    if missing:
        problems.append(f"VSIX metadata lacks discovery tags {', '.join(sorted(missing))}")

    properties = {
        node.get("Id"): node.get("Value")
        for node in manifest.findall("./{*}Metadata/{*}Properties/{*}Property")
    }
    for label, expected in (("Learn", pkg["homepage"]), ("Support", pkg["bugs"]["url"])):
        if properties.get(f"Microsoft.VisualStudio.Services.Links.{label}") != expected:
            problems.append(f"VSIX metadata lacks the {label} link to {expected}")

    if ships_test:
        problems.append("VSIX includes the archive regression test")
    return problems


if __name__ == "__main__":
    if problems := check_listing(sys.argv[1]):
        raise SystemExit("\n".join(problems))
    print("Verified VSIX discovery tags and project links")
