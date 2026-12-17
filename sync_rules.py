#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Extract Loyalsoldier release data into Clash and Surge rule providers."""
import argparse
import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DOMAIN_TYPES = ("DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-SUFFIX", "DOMAIN")
DOMAIN_RULES = {"DOMAIN-KEYWORD", "DOMAIN-SUFFIX", "DOMAIN"}
HEADER = "# Source: https://github.com/Loyalsoldier/v2ray-rules-dat\n"


def read_varint(data, offset):
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(data):
            raise ValueError("truncated protobuf varint")
        byte = data[offset]
        if shift == 63 and byte > 1:
            raise ValueError("overflowing protobuf varint")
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
        if not 0 < tag >> 3 < 1 << 29:
            raise ValueError("invalid protobuf field number")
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


def read_mapping(path):
    mapping = {}
    names = set()
    for index, row in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not row.strip() or row.lstrip().startswith("#"):
            continue
        columns = row.split("\t")
        name = columns[0]
        selectors = columns[1].lower().split() if len(columns) > 1 else []
        cidrs = columns[2:]
        if (not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", name)
                or name.lower() in names or not selectors
                or any(not re.fullmatch(r"[\w.!-]+(?:@[\w.!-]+)?", s, re.ASCII)
                       for s in selectors)
                or any(not re.fullmatch(r"[A-Za-z0-9_-]+\.txt", c) for c in cidrs)):
            raise ValueError(f"{path.name}:{index}: invalid or duplicate provider mapping")
        names.add(name.lower())
        mapping[name] = (selectors, cidrs)
    if not mapping:
        raise ValueError("empty category mapping")
    return mapping


def required_text(raw, label):
    if not isinstance(raw, bytes) or not raw:
        raise ValueError(f"missing or invalid GeoSite {label}")
    return raw.decode("utf-8")


def read_geosite(data, categories):
    # https://github.com/v2fly/v2ray-core/blob/master/app/router/routercommon/common.proto
    requested = defaultdict(set)
    for selector in categories:
        code, _, attr = selector.partition("@")
        requested[code].add(attr)
    rulesets = {name: set() for name in categories}
    seen = set()
    for field, site in fields(data):
        if field != 1:
            continue
        if not isinstance(site, bytes):
            raise ValueError("invalid GeoSite record")
        code = next((value for key, value in fields(site) if key == 1), None)
        code = required_text(code, "category").lower()
        if code not in requested:
            continue
        if code in seen:
            raise ValueError(f"duplicate GeoSite category {code}")
        seen.add(code)
        for key, item in fields(site):
            if key != 2:
                continue
            if not isinstance(item, bytes):
                raise ValueError(f"{code}: invalid domain record")
            # Domain.attribute is repeated. A dict alone drops all but the last key.
            parts, attributes = {}, set()
            for number, part in fields(item):
                if number == 3:
                    if not isinstance(part, bytes):
                        raise ValueError(f"{code}: invalid attribute record")
                    attributes.add(required_text(dict(fields(part)).get(1), "attribute").lower())
                else:
                    parts[number] = part
            value = required_text(parts.get(2), "domain")
            kind = parts.get(1, 0)
            if not isinstance(kind, int) or kind >= len(DOMAIN_TYPES) or value.strip() != value:
                raise ValueError(f"{code}: invalid GeoSite entry {kind}, {value!r}")
            if not value.isprintable():
                raise ValueError(f"{code}: multiline GeoSite entry")
            if "," in value and kind != 1:
                raise ValueError(f"{code}: comma in non-regex GeoSite entry")
            rule = DOMAIN_TYPES[kind], value
            if "" in requested[code]:
                rulesets[code].add(rule)
            for attr in requested[code] & attributes:
                rulesets[f"{code}@{attr}"].add(rule)
    missing = {name for name, rules in rulesets.items() if not rules}
    if missing:
        raise ValueError(f"missing or empty GeoSite selections: {', '.join(sorted(missing))}")
    return rulesets


def read_cidrs(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0] != "payload:":
        raise ValueError(f"{path.name}: missing Clash CIDR payload")
    rules = []
    for raw in lines[1:]:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("- "):
            raise ValueError(f"{path.name}: invalid CIDR payload entry")
        raw_network = line[2:].strip()
        if raw_network.startswith(("'", '"')) and raw_network.endswith(raw_network[0]):
            raw_network = raw_network[1:-1]
        if "/" not in raw_network or "%" in raw_network:
            raise ValueError(f"{path.name}: invalid CIDR {raw_network!r}")
        network = ipaddress.ip_network(raw_network, strict=True)
        kind = "IP-CIDR" if network.version == 4 else "IP-CIDR6"
        rules.append(f"{kind},{network},no-resolve")
    if not rules:
        raise ValueError(f"{path.name}: no CIDR entries")
    return rules


def play_wildcards(pattern):
    """Translate only the known upstream CDN pattern, never an arbitrary regex.

    Surge allows character classes but not regular expressions. Deliberately
    limit the repeated prefix to r/rr and one or two digits instead of using
    an unbounded '*' which also matches dots.
    """
    prefix = r"^r+[0-9]+(---|\.)sn-("
    cities, sep, suffix = pattern.removeprefix(prefix).partition(r")\w{5}\.")
    if (not pattern.startswith(prefix) or not sep
            or not re.fullmatch(r"[a-z0-9]{3}(?:\|[a-z0-9]{3})*", cities)
            or suffix not in (r"xn--ngstr-lra8j\.com$", r"googlevideo\.com$")):
        raise ValueError(f"unrecognized Google Play CDN pattern: {pattern!r}")
    host = suffix[:-1].replace(r"\.", ".")
    tail = "[a-z0-9_]" * 5
    for city in cities.split("|"):
        for label in ("r", "rr"):
            for digits in ("[0-9]", "[0-9][0-9]"):
                for separator in ("---", "."):
                    yield f"DOMAIN-WILDCARD,{label}{digits}{separator}sn-{city}{tail}.{host}"


def render(name, domains, ip_rules):
    clash, surge = [], []
    skipped_clash = skipped_surge = converted = 0
    for kind, value in sorted(domains):
        line = f"{kind},{value}"
        if kind in DOMAIN_RULES:
            clash.append(line)
            surge.append(line)
            continue
        if "," in value:
            skipped_clash += 1
        else:
            clash.append(line)
        if name == "GooglePlayCN":
            surge.extend(play_wildcards(value))
            converted += 1
        else:
            skipped_surge += 1
    clash = list(dict.fromkeys(clash + ip_rules))
    surge = list(dict.fromkeys(surge + ip_rules))
    if not clash or not surge:
        raise ValueError(f"{name}: empty client output")
    counts = {"clash": len(clash), "surge": len(surge),
              "clash_regex_skipped": skipped_clash, "surge_regex_skipped": skipped_surge}
    if converted:
        counts["surge_regex_converted"] = converted
    return clash, surge, counts


def build(source, geosite_tag, clash_tag, mapping):
    data = (source / "geosite.dat").read_bytes()
    digest = (source / "geosite.dat.sha256sum").read_text(encoding="ascii").split()
    actual = hashlib.sha256(data).hexdigest()
    if not digest or actual != digest[0].lower():
        raise ValueError("Loyalsoldier geosite.dat SHA-256 mismatch")
    selected = {category for categories, _ in mapping.values() for category in categories}
    rulesets = read_geosite(data, selected)

    output, counts, assets = {}, {}, {}
    for name, (categories, cidr) in mapping.items():
        domains = set().union(*(rulesets[category] for category in categories))
        ip_rules = []
        for asset in cidr:
            ip_rules.extend(read_cidrs(source / asset))
            assets[asset] = hashlib.sha256((source / asset).read_bytes()).hexdigest()
        clash, surge, counts[name] = render(name, domains, ip_rules)
        output[f"Clash/{name}.list"] = HEADER + "\n".join(clash) + "\n"
        output[f"Surge/{name}.list"] = HEADER + "\n".join(surge) + "\n"

    output["sources.json"] = json.dumps({
        "geosite": {"tag": geosite_tag, "sha256": actual},
        "clash_rules": {"tag": clash_tag, "sha256": assets},
        "rules": counts,
    }, ensure_ascii=False, indent=2) + "\n"
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--geosite-tag", required=True)
    parser.add_argument("--clash-tag", required=True)
    parser.add_argument("--check", action="store_true", help="verify outputs without writing")
    args = parser.parse_args()
    mapping = read_mapping(ROOT / "categories.tsv")
    output = build(args.source, args.geosite_tag, args.clash_tag, mapping)
    target = ROOT / "rule"
    stale = {p.relative_to(target).as_posix() for p in target.glob("*/*.list")} - output.keys()
    if stale:
        raise ValueError(f"unmapped generated lists: {sorted(stale)}")
    for filename, content in output.items():
        path = target / filename
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                raise ValueError(f"outdated generated file: {filename}")
            continue
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(content.encode("utf-8"))
    print(f"{'Verified' if args.check else 'Generated'} {len(mapping)} categories for Clash and Surge")


if __name__ == "__main__":
    main()
