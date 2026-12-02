"""Bounded DNS and public routing/registration attribution for scanned hosts."""

from __future__ import annotations

import asyncio
import ipaddress
import importlib.metadata
import json
import math
from typing import Any
from urllib.parse import quote

from .http_client import Fetcher
from .hosting import detect_cname_providers
from .models import DnsObservation, GeoIpInfo, HostTeardown, NetworkAddress, NetworkInfo
from .models import to_dict
from .http_client import USER_AGENT
from .safety import registrable_domain

MAX_ADDRESSES = 8
MAX_CNAME_HOPS = 8
RIPESTAT = "https://stat.ripe.net/data"


async def evidence_network_snapshot(host: HostTeardown, fetcher: Fetcher,
                                    *, egress_ip: bool = False,
                                    include_ct: bool = False,
                                    include_rdap: bool = True) -> dict[str, Any]:
    """Capture observed network signals with explicit unavailable sources."""
    records: dict[str, list[str]] = {}
    resolver = getattr(fetcher, "resolve_evidence_dns", None)
    if resolver is not None:
        try:
            records = await resolver(host.host)
        except Exception as exc:
            records = {"errors": [f"DNS snapshot: {type(exc).__name__}"]}
    root = registrable_domain(host.host)
    suffix = root.rsplit(".", 1)[-1]
    rdap: dict[str, Any] = {"state": "not-collected-for-this-host" if not include_rdap
                             else "unavailable: unsupported TLD"}
    if include_rdap and suffix in {"com", "net"}:
        response = await fetcher.get(f"https://rdap.verisign.com/{suffix}/v1/domain/{root}")
        rdap = {"state": f"HTTP {response.status}" if response.status else response.error or "unavailable"}
        if response.status == 200:
            try:
                payload = json.loads(response.text)
                rdap = {"state": "observed", "ldhName": payload.get("ldhName"),
                        "status": payload.get("status", [])[:10],
                        "events": payload.get("events", [])[:10],
                        "nameservers": [item.get("ldhName") for item in payload.get("nameservers", [])[:20]]}
            except (ValueError, AttributeError, TypeError):
                rdap = {"state": "invalid response"}
    ct: dict[str, Any] = {"state": "not-collected-for-this-host"}
    if include_ct:
        ct = {}
        urls = {
            "crt.sh": f"https://crt.sh/?q=%25.{root}&output=json",
            "CertSpotter": f"https://api.certspotter.com/v1/issuances?domain={root}&include_subdomains=true&expand=dns_names",
        }
        for source, url in urls.items():
            response = await fetcher.get(url)
            if response.status == 200:
                try:
                    items = json.loads(response.text)
                    ct[source] = {"state": "observed", "count_in_response": len(items),
                                  "sample": items[:20] if isinstance(items, list) else []}
                except (ValueError, TypeError):
                    ct[source] = {"state": "invalid response"}
            else:
                ct[source] = {"state": f"HTTP {response.status}" if response.status else response.error or "unavailable"}
    public_ip: dict[str, str] = {"state": "disabled"}
    if egress_ip:
        response = await fetcher.get("https://api.ipify.org/?format=json")
        try:
            address = json.loads(response.text).get("ip") if response.status == 200 else None
            if address and ipaddress.ip_address(address).is_global:
                public_ip = {"state": "observed", "address": address,
                             "source": "api.ipify.org"}
            else:
                public_ip = {"state": "unavailable"}
        except (ValueError, TypeError, AttributeError):
            public_ip = {"state": "invalid response"}
    try:
        version = importlib.metadata.version("tech-teardown")
    except importlib.metadata.PackageNotFoundError:
        version = "development"
    return {"host": host.host, "dns_records": records,
            "observed_network": to_dict(host.network),
            "tls": host.http.tls,
            "certificate_chain_state": ("verified-chain" if host.http.tls.get("verified_chain_pem")
                                        else "leaf-only" if host.http.tls.get("leaf_pem")
                                        else "unavailable"),
            "rdap": rdap, "ct": ct, "egress_ip": public_ip,
            "user_agent": USER_AGENT, "tool_version": version}


async def resolve_dns(host: str, resolver: Any) -> DnsObservation:
    """Resolve only this host's CNAME chain and addresses with bounded work."""
    result = DnsObservation()
    current = host.rstrip(".").lower()
    seen = {current}
    for hop in range(MAX_CNAME_HOPS):
        try:
            answers = await resolver.resolve(current, "CNAME")
            target = str(next(iter(answers))).rstrip(".").lower()
        except StopIteration:
            break
        except Exception as exc:  # DNS NoAnswer/NXDOMAIN are normal stopping points
            if type(exc).__name__ not in {"NoAnswer", "NXDOMAIN"}:
                result.errors.append(f"CNAME: {type(exc).__name__}")
            break
        if target in seen:
            result.truncated = True
            break
        result.cname_chain.append(target)
        current = target
        seen.add(target)
        if hop == MAX_CNAME_HOPS - 1:
            result.truncated = True

    async def addresses(record_type: str) -> list[str]:
        try:
            answers = await resolver.resolve(current, record_type)
        except Exception as exc:
            if type(exc).__name__ not in {"NoAnswer", "NXDOMAIN"}:
                result.errors.append(f"{record_type}: {type(exc).__name__}")
            return []
        found = []
        for answer in answers:
            try:
                value = ipaddress.ip_address(str(answer)).compressed
                if (record_type == "A" and ":" not in value) or (record_type == "AAAA" and ":" in value):
                    found.append(value)
            except ValueError:
                continue
        return found

    ipv4, ipv6 = await asyncio.gather(addresses("A"), addresses("AAAA"))
    ipv4 = sorted(set(ipv4), key=ipaddress.ip_address)
    ipv6 = sorted(set(ipv6), key=ipaddress.ip_address)
    if ipv4 and ipv6:
        first_v4, first_v6 = ipv4[:4], ipv6[:4]
        remaining = MAX_ADDRESSES - len(first_v4) - len(first_v6)
        all_addresses = first_v4 + ipv4[4:4 + remaining] + first_v6
        remaining = MAX_ADDRESSES - len(all_addresses)
        all_addresses += ipv6[4:4 + remaining]
    else:
        all_addresses = ipv4 + ipv6
    result.truncated |= len(ipv4) + len(ipv6) > MAX_ADDRESSES
    result.addresses = all_addresses[:MAX_ADDRESSES]
    return result


async def _data(fetcher: Fetcher, endpoint: str, resource: str) -> dict[str, Any] | None:
    url = f"{RIPESTAT}/{endpoint}/data.json?resource={quote(resource, safe=':')}"
    response = await fetcher.get(url)
    if response.status != 200:
        return None
    try:
        payload = json.loads(response.text)
    except (json.JSONDecodeError, TypeError):
        return None
    return payload.get("data") if isinstance(payload, dict) and isinstance(payload.get("data"), dict) else None


def _registration(data: dict[str, Any]) -> tuple[str | None, str | None, list[str]]:
    records = data.get("records") or []
    fields: dict[str, str] = {}
    for record in records:
        if not isinstance(record, list):
            continue
        for item in record:
            if isinstance(item, dict) and isinstance(item.get("key"), str) and isinstance(item.get("value"), str):
                fields.setdefault(item["key"].lower(), item["value"].strip())
    holder = next((fields[key] for key in ("org-name", "orgname", "owner", "organisation", "organization")
                   if fields.get(key)), None)
    network_name = fields.get("netname") or fields.get("network name")
    raw_authorities = data.get("authorities")
    authorities = [value for value in raw_authorities if isinstance(value, str)] if isinstance(raw_authorities, list) else []
    return holder, network_name, authorities


def _geo_ip(data: dict[str, Any], address: str) -> GeoIpInfo | None:
    candidates: list[tuple[float, GeoIpInfo]] = []
    resources = data.get("located_resources")
    if not isinstance(resources, list):
        return None
    for resource in resources:
        if not isinstance(resource, dict):
            continue
        network = resource.get("resource")
        if isinstance(network, str):
            try:
                if ipaddress.ip_address(address) not in ipaddress.ip_network(network, strict=False):
                    continue
            except ValueError:
                continue
        locations = resource.get("locations")
        if not isinstance(locations, list):
            continue
        for location in locations:
            if not isinstance(location, dict):
                continue
            country = location.get("country")
            if not (isinstance(country, str) and len(country) == 2 and country.isascii()
                    and country.isalpha()):
                continue
            city = location.get("city")
            city = city.strip() if isinstance(city, str) and city.strip() else None
            if city and city.casefold() in {"?", "unknown", "n/a"}:
                city = None
            lat = location.get("latitude")
            lon = location.get("longitude")
            if not (isinstance(lat, (int, float)) and not isinstance(lat, bool)
                    and isinstance(lon, (int, float)) and not isinstance(lon, bool)
                    and math.isfinite(lat) and math.isfinite(lon)
                    and -90 <= lat <= 90 and -180 <= lon <= 180
                    and (lat, lon) != (0, 0)):
                lat = lon = None
            coverage = location.get("covered_percentage")
            coverage = float(coverage) if isinstance(coverage, (int, float)) and math.isfinite(coverage) else 0.0
            updated = data.get("result_time")
            candidates.append((coverage, GeoIpInfo(
                country_code=country.upper(), city=city, latitude=lat, longitude=lon,
                data_updated_at=updated if isinstance(updated, str) else None,
            )))
    return max(candidates, key=lambda pair: pair[0])[1] if candidates else None


async def collect_network(host: HostTeardown, fetcher: Fetcher) -> NetworkInfo:
    """Attribute DNS answers, never claiming the application origin."""
    network = NetworkInfo(observation="cdn_edge" if host.http.cdn else "observed_endpoint")
    resolver = getattr(fetcher, "resolve_dns", None)
    if resolver is None:
        network.errors.append("DNS resolver unavailable")
        return network
    try:
        network.dns = await resolver(host.host)
    except Exception as exc:
        network.errors.append(f"DNS: {type(exc).__name__}")
        return network
    if not network.dns.addresses:
        network.observation = "unknown"
    network.providers = detect_cname_providers(network.dns.cname_chain)

    async def enrich(address: str) -> NetworkAddress:
        entry = NetworkAddress(address=address)
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return entry
        if not ip.is_global:
            return entry
        route, registration, geo = await asyncio.gather(
            _data(fetcher, "network-info", address),
            _data(fetcher, "whois", address),
            _data(fetcher, "maxmind-geo-lite", address),
        )
        if route is not None:
            prefix = route.get("prefix")
            if isinstance(prefix, str):
                try:
                    if ip in ipaddress.ip_network(prefix, strict=False):
                        entry.prefix = prefix
                except ValueError:
                    pass
            raw_asns = route.get("asns")
            entry.asns = sorted({int(value) for value in (raw_asns if isinstance(raw_asns, list) else [])
                                 if str(value).isdigit() and 0 < int(value) < 4294967296})
            entry.sources.append("ripe_ris")
            for asn in entry.asns:
                overview = await _data(fetcher, "as-overview", f"AS{asn}")
                holder = overview.get("holder") if overview else None
                if isinstance(holder, str):
                    entry.asn_holders[str(asn)] = holder
                else:
                    entry.errors.append(f"AS{asn} holder unavailable")
        else:
            entry.errors.append("network-info unavailable")
        if registration is not None:
            entry.registered_holder, entry.network_name, entry.registry = _registration(registration)
            entry.sources.append("rir_whois")
        else:
            entry.errors.append("whois unavailable")
        if geo is not None:
            entry.geo = _geo_ip(geo, address)
            if entry.geo is not None:
                entry.sources.append("maxmind_geolite2")
        else:
            entry.errors.append("geo-ip unavailable")
        return entry

    network.addresses = list(await asyncio.gather(*(enrich(address) for address in network.dns.addresses)))
    return network
