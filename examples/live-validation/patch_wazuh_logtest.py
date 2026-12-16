#!/usr/bin/env python3
"""Apply the Wazuh 4.x logtest workaround to a copied 0575-win-base_rules.xml file.

Wazuh 4.x logtest does not natively feed Windows EventChannel events through the
windows_eventchannel decoder. For the disposable lab only, this changes base rule 60000
to decode the JSON fixture with the generic json decoder. The production rules keep their
normal windows_eventchannel/group scoping.

Usage:
  python patch_wazuh_logtest.py <path-to-0575-win-base_rules.xml>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ORIGINAL = """  <rule id="60000" level="0">
    <category>ossec</category>
    <decoded_as>windows_eventchannel</decoded_as>
    <field name="win.system.providerName">\\.+</field>
    <options>no_full_log</options>
    <description>Group of windows rules.</description>
  </rule>"""

PATCHED = """  <rule id="60000" level="2">
    <!-- category>ossec</category -->
    <decoded_as>json</decoded_as>
    <field name="win.system.providerName">\\.+</field>
    <options>no_full_log</options>
    <description>Group of windows rules (detops lab JSON workaround).</description>
  </rule>"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    args = parser.parse_args(argv)
    text = args.path.read_text(encoding="utf-8")
    if "<decoded_as>json</decoded_as>" in text and "detops lab JSON workaround" in text:
        print("already patched")
        return 0
    if ORIGINAL not in text:
        print(
            "error: base rule 60000 block not found; Wazuh image version changed?",
            file=sys.stderr,
        )
        return 1
    args.path.write_text(text.replace(ORIGINAL, PATCHED, 1), encoding="utf-8")
    print("patched rule 60000 for logtest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
