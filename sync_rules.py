#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Extract Loyalsoldier release data into Clash and Surge rule providers."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DOMAIN_TYPES = ("DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-SUFFIX", "DOMAIN")
DOMAIN_RULES = {"DOMAIN-KEYWORD", "DOMAIN-SUFFIX", "DOMAIN"}
HEADER = "# Source: https://github.com/Loyalsoldier/v2ray-rules-dat\n"


def read_varint(data, offset):
    value = 0
    for shift in range(0, 70, 7):
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("invalid protobuf varint")


def fields(data):
    """Read the varint and length-delimited fields in V2Fly's GeoSite schema."""
    offset = 0
    while offset < len(data):
        tag, offset = read_varint(data, offset)
        wire_type = tag & 7
        if wire_type == 0:
            value, offset = read_varint(data, offset)
        elif wire_type == 2:
            size, offset = read_varint(data, offset)
            end = offset + size
            if end > len(data):
                raise ValueError("truncated protobuf field")
            value, offset = data[offset:end], end
        else:
            raise ValueError(f"unexpected GeoSite protobuf wire type {wire_type}")
        yield tag >> 3, value


def read_geosite(data, categories):
    # https://github.com/v2fly/v2ray-core/blob/master/app/router/routercommon/common.proto
    rulesets = {}
    for field, site in fields(data):
        if field != 1:
            continue
        entries = list(fields(site))
        code = next(value.decode().lower() for key, value in entries if key == 1)
        if code not in categories:
            continue
        rules = set()
        for key, item in entries:
            if key != 2:
                continue
            parts = dict(fields(item))
            value = parts[2].decode()
            kind = parts.get(1, 0)
            if kind >= len(DOMAIN_TYPES) or not value or value.strip() != value:
                raise ValueError(f"{code}: invalid GeoSite entry {kind}, {value!r}")
            if any(character in value for character in "\r\n"):
                raise ValueError(f"{code}: multiline GeoSite entry")
            if "," in value and kind != 1:
                raise ValueError(f"{code}: comma in non-regex GeoSite entry")
            rules.add((DOMAIN_TYPES[kind], value))
        if not rules or code in rulesets:
            raise ValueError(f"empty or duplicate GeoSite category {code}")
        rulesets[code] = rules
    missing = categories - rulesets.keys()
    if missing:
        raise ValueError(f"missing Loyalsoldier categories: {', '.join(sorted(missing))}")
    return rulesets


def read_cidrs(path):
    lines = path.read_text().splitlines()
    if not lines or lines[0] != "payload:":
        raise ValueError(f"{path.name}: missing Clash CIDR payload")
    rules = []
    for raw in lines[1:]:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("- "):
            raise ValueError(f"{path.name}: invalid CIDR payload entry")
        network = ipaddress.ip_network(line[2:].strip().strip("'\""), strict=True)
        kind = "IP-CIDR" if network.version == 4 else "IP-CIDR6"
        rules.append(f"{kind},{network},no-resolve")
    if not rules:
        raise ValueError(f"{path.name}: no CIDR entries")
    return rules


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--geosite-tag", required=True)
    parser.add_argument("--clash-tag", required=True)
    args = parser.parse_args()

    mapping = {}
    for row in (ROOT / "categories.tsv").read_text().splitlines():
        if row and not row.startswith("#"):
            name, categories, *cidr = row.split("\t")
            mapping[name] = (categories.split(), cidr)
    data = (args.source / "geosite.dat").read_bytes()
    expected = (args.source / "geosite.dat.sha256sum").read_text().split()[0]
    if hashlib.sha256(data).hexdigest() != expected.lower():
        raise ValueError("Loyalsoldier geosite.dat SHA-256 mismatch")
    selected = {category for categories, _ in mapping.values() for category in categories}
    rulesets = read_geosite(data, selected)

    output = {}
    counts = {}
    for name, (categories, cidr) in mapping.items():
        domains = sorted(set().union(*(rulesets[category] for category in categories)))
        ip_rules = [rule for asset in cidr for rule in read_cidrs(args.source / asset)]
        clash = [f"{kind},{value}" for kind, value in domains
                 if kind != "DOMAIN-REGEX" or "," not in value] + ip_rules
        surge = [f"{kind},{value}" for kind, value in domains if kind in DOMAIN_RULES] + ip_rules
        if not clash or not surge:
            raise ValueError(f"{name}: empty client output")
        output[f"Clash/{name}.list"] = HEADER + "\n".join(clash) + "\n"
        output[f"Surge/{name}.list"] = HEADER + "\n".join(surge) + "\n"
        counts[name] = {"clash": len(clash), "surge": len(surge),
                        "clash_regex_skipped": len(domains) + len(ip_rules) - len(clash),
                        "surge_regex_skipped": len(domains) + len(ip_rules) - len(surge)}

    output["sources.json"] = json.dumps({
        "geosite": {"tag": args.geosite_tag, "sha256": expected},
        "clash_rules": {"tag": args.clash_tag},
        "rules": counts,
    }, ensure_ascii=False, indent=2) + "\n"
    for filename, content in output.items():
        path = ROOT / "rule" / filename
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(content)
    print(f"Generated {len(mapping)} categories for Clash and Surge")


if __name__ == "__main__":
    main()
