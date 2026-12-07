"""Convert supported Xray subscription JSON entries to Mihomo configuration."""
from __future__ import annotations

import logging
from typing import Any

import yaml
import ipaddress


logger = logging.getLogger(__name__)


class MihomoConversionError(ValueError):
    """Raised when an Xray configuration cannot be represented safely."""


def _duration_seconds(value: Any, default: float) -> float:
    if value in (None, ""):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().lower()
    factors = (("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0))
    for suffix, factor in factors:
        if text.endswith(suffix):
            return float(text[:-len(suffix)]) * factor
    return float(text)


def _required(value: Any, name: str) -> Any:
    if value is None or value == "":
        raise MihomoConversionError(f"Отсутствует обязательный параметр: {name}")
    return value


def _proxy_from_outbound(outbound: dict[str, Any], fallback_name: str) -> dict[str, Any]:
    protocol = str(outbound.get("protocol", "")).lower()
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    name = str(fallback_name or outbound.get("tag") or "Proxy")
    if protocol == "vless":
        servers = settings.get("vnext") or []
        if len(servers) != 1:
            raise MihomoConversionError(f"{name}: ожидается один VLESS сервер")
        server_data = servers[0]
        user = (server_data.get("users") or [{}])[0]
        security = stream.get("security", "none")
        tls = stream.get("tlsSettings") or {}
        reality = stream.get("realitySettings") or {}
        network = stream.get("network", "tcp")
        result: dict[str, Any] = {
            "name": name, "type": "vless",
            "server": _required(server_data.get("address"), "server"),
            "port": _required(server_data.get("port"), "port"),
            "uuid": _required(user.get("id"), "UUID"),
            "network": network,
        }
        flow = user.get("flow")
        if flow:
            result["flow"] = flow
        if security in {"tls", "reality"}:
            result["tls"] = True
            result["servername"] = (reality if security == "reality" else tls).get("serverName")
            result["client-fingerprint"] = (reality if security == "reality" else tls).get("fingerprint")
            alpn = tls.get("alpn")
            if alpn:
                result["alpn"] = alpn
            if tls.get("allowInsecure"):
                result["skip-cert-verify"] = True
            if security == "reality":
                result["servername"] = _required(result["servername"], "Reality SNI")
                result["reality-opts"] = {
                    "public-key": _required(reality.get("publicKey"), "Reality public-key"),
                    "short-id": str(reality.get("shortId") or ""),
                }
        elif security not in {"", "none", None}:
            raise MihomoConversionError(f"{name}: неподдерживаемая защита {security}")
        if network == "ws":
            ws = stream.get("wsSettings") or {}
            result["ws-opts"] = {"path": ws.get("path") or "/"}
            if ws.get("headers"):
                result["ws-opts"]["headers"] = ws["headers"]
        elif network == "grpc":
            grpc = stream.get("grpcSettings") or {}
            result["grpc-opts"] = {"grpc-service-name": grpc.get("serviceName", "")}
        elif network != "tcp":
            raise MihomoConversionError(f"{name}: неподдерживаемая сеть {network}")
        if security == "tls" and not result.get("servername"):
            raise MihomoConversionError(f"{name}: отсутствует TLS SNI")
        if flow and flow != "xtls-rprx-vision":
            raise MihomoConversionError(f"{name}: неподдерживаемый VLESS flow {flow}")
        return result
    if protocol in {"hysteria2", "hysteria"}:
        server = settings.get("address") or outbound.get("address")
        port = settings.get("port") or outbound.get("port")
        hysteria_settings = stream.get("hysteriaSettings") or {}
        auth = settings.get("password") or settings.get("auth") or settings.get("user") or hysteria_settings.get("auth")
        version = settings.get("version") or hysteria_settings.get("version")
        if protocol == "hysteria" and str(version) != "2":
            raise MihomoConversionError("Only Hysteria2 (version=2) can be converted")
        result = {
            "name": name, "type": "hysteria2", "server": _required(server, "server"),
            "port": _required(port, "port"),
            "password": _required(auth, "Hysteria2 password"),
        }
        tls = stream.get("tlsSettings") or settings.get("tls") or {}
        if isinstance(tls, bool):
            tls = {}
        servername = tls.get("serverName") or settings.get("sni")
        if servername:
            result["sni"] = servername
        if tls.get("fingerprint"):
            result["client-fingerprint"] = tls["fingerprint"]
        alpn = tls.get("alpn")
        if alpn:
            result["alpn"] = alpn
        pinned_fingerprint = tls.get("pinnedPeerCertSha256")
        if pinned_fingerprint:
            result["fingerprint"] = pinned_fingerprint
        obfs = settings.get("obfs") or hysteria_settings.get("obfs") or {}
        if isinstance(obfs, str):
            obfs = {"type": obfs}
        if obfs:
            obfs_type = obfs.get("type") or ("salamander" if obfs.get("password") else "")
            if not obfs_type:
                raise MihomoConversionError(f"{name}: отсутствует тип Hysteria2 obfs")
            result["obfs"] = obfs_type
            obfs_password = obfs.get("password") or settings.get("obfsPassword")
            if obfs_type == "salamander":
                obfs_password = _required(obfs_password, "Hysteria2 obfs-password")
            if obfs_password:
                result["obfs-password"] = obfs_password
        if security := stream.get("security"):
            if security != "tls":
                raise MihomoConversionError(f"{name}: неподдерживаемая Hysteria2 security {security}")
        if tls.get("allowInsecure"):
            result["skip-cert-verify"] = True
        return result
    raise MihomoConversionError(f"{name}: неподдерживаемый протокол {protocol or 'не указан'}")


def _translate_xray_rule(rule: dict[str, Any], tag_map: dict[str, Any]) -> list[str]:
    if rule.get("type", "field") != "field":
        raise MihomoConversionError("Unsupported Xray routing rule type")
    outbound = rule.get("outboundTag") or rule.get("balancerTag")
    protocols = [str(value).lower() for value in rule.get("protocol") or []]
    inbound_tags = rule.get("inboundTag") or []
    if isinstance(inbound_tags, str):
        inbound_tags = [inbound_tags]
    if str(outbound or "").lower() == "dns-out" or "dns" in protocols:
        return []
    if protocols == ["bittorrent"] and str(outbound or "").lower() in {"direct", "freedom", "reject", "block", "blackhole"}:
        logger.warning("Skipping Xray bittorrent protocol rule; Mihomo has no equivalent protocol matcher (target=%s)", outbound)
        return []
    if str(outbound or "").lower() == "metrics_out" or any(
        str(tag).startswith("metrics_") for tag in inbound_tags
    ):
        return []
    # Mihomo resolves DNS through its DNS subsystem; routing port 53 or Xray's
    # dns-out to a proxy is not an equivalent route and must not be copied.
    if str(rule.get("port", "")) == "53" and not rule.get("domain"):
        return []
    if not outbound:
        raise MihomoConversionError("Xray routing rule is missing outboundTag")
    target_value = tag_map.get(str(outbound)) or tag_map.get(str(outbound).lower())
    if not target_value:
        raise MihomoConversionError(f"Cannot map Xray outboundTag: {outbound}")
    target = target_value["name"] if isinstance(target_value, dict) else target_value
    if target == "__MIHOMO_DNS__" or target == "__MIHOMO_LOOPBACK__":
        return []
    if target == "__MIHOMO_AUTO__":
        target = "🚀 Автовыбор"
    elif target == "__MIHOMO_SELECT__":
        target = "🌍 Выбор сервера"
    dimensions: list[list[tuple[str, str]]] = []
    domains: list[tuple[str, str]] = []
    for value in rule.get("domain") or []:
        value = str(value)
        if value.startswith("omain:"):
            logger.warning("Correcting malformed Xray domain matcher prefix: %s", value)
            value = "d" + value
        if value.startswith("full:"):
            domains.append(("DOMAIN", value[5:]))
        elif value.startswith("domain:"):
            domains.append(("DOMAIN-SUFFIX", value[7:]))
        elif value.startswith("keyword:"):
            domains.append(("DOMAIN-KEYWORD", value[8:]))
        elif value.startswith("geosite:"):
            domains.append(("GEOSITE", value[8:]))
        elif value.startswith("regexp:"):
            domains.append(("DOMAIN-REGEX", value[7:]))
        else:
            raise MihomoConversionError(f"Unsupported Xray domain matcher: {value.split(':', 1)[0]}")
    if domains:
        dimensions.append(domains)
    ips: list[tuple[str, str]] = []
    for value in rule.get("ip") or []:
        value = str(value)
        if value.startswith("geoip:"):
            ips.append(("GEOIP", value[6:]))
        elif "/" in value:
            network = ipaddress.ip_network(value, strict=False)
            kind = "IP-CIDR6" if network.version == 6 else "IP-CIDR"
            ips.append((kind, value))
        else:
            try:
                address = ipaddress.ip_address(value)
            except ValueError as exc:
                raise MihomoConversionError(f"Unsupported Xray IP matcher: {value}") from exc
            prefix = 32 if address.version == 4 else 128
            ips.append(("IP-CIDR" if address.version == 4 else "IP-CIDR6", f"{address}/{prefix}"))
    if ips:
        dimensions.append(ips)
    sources = [("SRC-IP-CIDR", str(value)) for value in rule.get("source") or [] if "/" in str(value)]
    if rule.get("source") and len(sources) != len(rule["source"]):
        raise MihomoConversionError("Xray source matcher without CIDR is unsupported")
    if sources:
        dimensions.append(sources)
    if rule.get("port"):
        dimensions.append([("DST-PORT", str(port)) for port in str(rule["port"]).split(",")])
    if rule.get("network"):
        networks = str(rule["network"]).lower().split(",")
        if any(network not in {"tcp", "udp"} for network in networks):
            raise MihomoConversionError("Unsupported Xray network routing condition")
        dimensions.append([("NETWORK", network) for network in networks])
    if protocols:
        raise MihomoConversionError(
            "Xray protocol routing conditions have no equivalent in Mihomo: "
            f"{', '.join(protocols)}"
        )
    allowed = {"type", "outboundTag", "balancerTag", "domain", "ip", "source", "port", "network", "inboundTag", "protocol", "user", "attrs"}
    unsupported = set(rule) - allowed
    if unsupported or rule.get("inboundTag") or rule.get("user") or rule.get("attrs"):
        key = sorted(unsupported or {"inboundTag/protocol/user"})[0]
        raise MihomoConversionError(f"Unsupported Xray routing condition: {key}")
    if not dimensions:
        raise MihomoConversionError("Xray routing rule has no supported conditions")
    from itertools import product
    translated = []
    for combination in product(*dimensions):
        terms = [f"({kind},{value})" for kind, value in combination]
        if len(terms) == 1:
            translated.append(f"{combination[0][0]},{combination[0][1]},{target}")
        else:
            translated.append(f"AND,({','.join(terms)}),{target}")
    return translated


def convert_xray_to_mihomo(configs: list) -> dict:
    """Convert supported Xray subscription objects to an approximate Mihomo configuration."""
    proxies: list[dict[str, Any]] = []
    route_rules: list[str] = []
    tag_maps: list[dict[str, Any]] = []
    proxy_names_by_tag: list[dict[str, str]] = []
    internal_groups: list[dict[str, Any]] = []
    group_names: list[str] = []
    public_proxy_names: list[str] = []
    auto_name = "\U0001f680 \u0410\u0432\u0442\u043e\u0432\u044b\u0431\u043e\u0440"
    select_name = "\U0001f30d \u0412\u044b\u0431\u043e\u0440 \u0441\u0435\u0440\u0432\u0435\u0440\u0430"
    used_names: set[str] = {"DIRECT", "REJECT", auto_name, select_name}

    def unique_name(base: str) -> str:
        candidate = base
        suffix = 2
        while candidate in used_names:
            candidate = f"{base} ({suffix})"
            suffix += 1
        used_names.add(candidate)
        return candidate

    rule_targets: dict[str, str] = {}
    conflicting_rules: set[str] = set()

    for index, config in enumerate(configs or [], 1):
        if not isinstance(config, dict):
            raise MihomoConversionError(f"Configuration {index} must be a JSON object")
        outbounds = config.get("outbounds") or []
        if not outbounds and config.get("protocol"):
            outbounds = [config]
        routing = config.get("routing") or {}
        balancers = [b for b in routing.get("balancers") or [] if isinstance(b, dict) and b.get("tag")]
        observations = config.get("burstObservatory") or {}
        ping = observations.get("pingConfig") or {}
        if observations:
            logger.warning("Xray burstObservatory sampling/expected/maxRTT behavior is not equivalent to Mihomo proxy groups")

        tag_map: dict[str, Any] = {
            "direct": "DIRECT", "freedom": "DIRECT", "block": "REJECT",
            "blackhole": "REJECT", "dns-out": "__MIHOMO_DNS__",
        }
        outbound_by_tag = {str(o.get("tag")): o for o in outbounds if isinstance(o, dict) and o.get("tag")}
        outbound_tags = {
            id(o): str(o.get("tag") or f"__untagged_{index}_{offset}")
            for offset, o in enumerate(outbounds)
            if isinstance(o, dict)
        }
        loopbacks = {
            str(o.get("tag")): o for o in outbounds
            if isinstance(o, dict) and str(o.get("protocol", "")).lower() == "loopback" and o.get("tag")
        }
        virtual_inbounds: set[str] = set()
        for loopback in loopbacks.values():
            inbound_tag = (loopback.get("settings") or {}).get("inboundTag")
            if inbound_tag:
                virtual_inbounds.add(str(inbound_tag))

        def matching_tags(selector: Any) -> list[str]:
            selectors = [str(v) for v in selector or []]
            return [
                str(o.get("tag")) for o in outbounds
                if isinstance(o, dict) and o.get("tag")
                and str(o.get("protocol", "")).lower() not in {"freedom", "blackhole", "dns", "direct", "block", "loopback"}
                and any(str(o.get("tag", "")).startswith(prefix) for prefix in selectors)
            ]

        # Add real proxies only. A loopback is a virtual routing edge, never a proxy.
        local_proxy_by_tag: dict[str, str] = {}
        real_outbounds = [
            o for o in outbounds
            if isinstance(o, dict) and str(o.get("protocol", "")).lower()
            not in {"freedom", "direct", "blackhole", "block", "dns", "loopback"}
        ]
        for outbound in outbounds:
            if not isinstance(outbound, dict):
                continue
            tag = outbound_tags[id(outbound)]
            kind = str(outbound.get("protocol", "")).lower()
            if kind in {"freedom", "direct"}:
                tag_map[tag] = "DIRECT"
            elif kind in {"blackhole", "block"}:
                tag_map[tag] = "REJECT"
            elif kind == "dns":
                tag_map[tag] = "__MIHOMO_DNS__"
            elif kind == "loopback":
                tag_map[tag] = "__MIHOMO_LOOPBACK__"
            else:
                base = str(config.get("remarks") or config.get("remark") or config.get("name") or tag or f"Proxy {index}")
                proxy_name = f"{base} [{outbound.get('tag') or tag}]" if len(real_outbounds) > 1 else base
                proxy = _proxy_from_outbound(outbound, unique_name(proxy_name))
                stream = outbound.get("streamSettings") or {}
                if stream.get("finalmask"):
                    logger.warning("Xray streamSettings.finalmask is not directly supported by Mihomo (%s)", tag)
                if (outbound.get("mux") or {}).get("enabled") is True:
                    logger.warning("Xray mux.enabled is not directly supported by Mihomo (%s)", tag)
                proxies.append(proxy)
                local_proxy_by_tag[tag] = proxy["name"]
                tag_map[tag] = "__MIHOMO_SELECT__"

        # Resolve fallback references recursively across real outbounds, loopbacks and balancers.
        by_balancer = {str(b["tag"]): b for b in balancers}
        loopback_inbound_to_tags: dict[str, list[str]] = {}
        for loop_tag, loopback in loopbacks.items():
            inbound_tag = str((loopback.get("settings") or {}).get("inboundTag") or "")
            if inbound_tag:
                loopback_inbound_to_tags.setdefault(inbound_tag, []).append(loop_tag)

        def resolve_fallback(tag: str, stack: tuple[str, ...] = ()) -> list[str]:
            if tag in stack:
                raise MihomoConversionError(f"Cyclic Xray balancer/loopback reference: {' -> '.join((*stack, tag))}")
            if tag in local_proxy_by_tag:
                return [local_proxy_by_tag[tag]]
            if tag in loopbacks:
                inbound_tag = str((loopbacks[tag].get("settings") or {}).get("inboundTag") or "")
                if not inbound_tag:
                    raise MihomoConversionError(f"Loopback {tag} has no inboundTag")
                linked_rules = [
                    rule for rule in routing.get("rules") or []
                    if isinstance(rule, dict)
                    and inbound_tag in ([rule.get("inboundTag")] if isinstance(rule.get("inboundTag"), str) else list(rule.get("inboundTag") or []))
                ]
                linked_tags = [str(rule.get("balancerTag") or rule.get("outboundTag") or "") for rule in linked_rules]
                linked_tags = [item for item in linked_tags if item]
                if not linked_tags:
                    raise MihomoConversionError(f"Cannot resolve loopback chain for {tag} via inbound {inbound_tag}")
                resolved_members: list[str] = []
                for linked_tag in linked_tags:
                    resolved_members.extend(resolve_fallback(linked_tag, (*stack, tag)))
                return list(dict.fromkeys(resolved_members))
            if tag in by_balancer:
                balancer = by_balancer[tag]
                members: list[str] = []
                for selected in matching_tags(balancer.get("selector")):
                    members.extend(resolve_fallback(selected, (*stack, tag)))
                fallback = balancer.get("fallbackTag")
                if fallback:
                    members.extend(resolve_fallback(str(fallback), (*stack, tag)))
                if not members:
                    raise MihomoConversionError(f"Cannot resolve proxies for Xray balancer: {tag}")
                return list(dict.fromkeys(members))
            # A tag can refer to an untagged outbound only through an invalid reference.
            raise MihomoConversionError(f"Unknown Xray fallbackTag or balancer reference: {tag}")

        catchall_tags: set[str] = set()
        for rule in routing.get("rules") or []:
            if not isinstance(rule, dict) or rule.get("type", "field") != "field":
                continue
            if any(rule.get(key) for key in ("domain", "ip", "source", "port", "inboundTag", "protocol", "user", "attrs")):
                continue
            network = [part.strip().lower() for part in str(rule.get("network") or "").split(",") if part.strip()]
            target_tag = rule.get("balancerTag")
            if target_tag and set(network) == {"tcp", "udp"}:
                catchall_tags.add(str(target_tag))

        tag_group_names: dict[str, str] = {}
        for balancer in balancers:
            tag = str(balancer["tag"])
            selector_tags = matching_tags(balancer.get("selector"))
            member_names: list[str] = []
            for selected in selector_tags:
                member_names.extend(resolve_fallback(selected))
            fallback_tag = balancer.get("fallbackTag")
            if fallback_tag:
                member_names.extend(resolve_fallback(str(fallback_tag), (tag,)))
            member_names = list(dict.fromkeys(member_names))
            if not member_names:
                raise MihomoConversionError(f"Cannot resolve proxies for Xray balancer: {tag}")

            base_group_name = str(config.get("remarks") or config.get("remark") or config.get("name") or tag) if tag in catchall_tags else tag
            group_name = unique_name(base_group_name)
            group_names.append(group_name)
            tag_group_names[tag] = group_name
            strategy = balancer.get("strategy") or {}
            strategy_type = str(strategy.get("type", "")).lower() if isinstance(strategy, dict) else ""
            is_fallback = bool(fallback_tag) or tag in catchall_tags
            if is_fallback:
                group = {
                    "name": group_name, "type": "fallback", "proxies": member_names,
                    "url": str(ping.get("destination") or "https://www.gstatic.com/generate_204"),
                    "interval": max(1, int(_duration_seconds(ping.get("interval"), 10))),
                    "timeout": max(1, int(_duration_seconds(ping.get("timeout"), 3) * 1000)), "lazy": False,
                }
            elif strategy_type in {"leastping", "least-ping", "leastload"}:
                group = {"name": group_name, "type": "url-test", "proxies": member_names,
                         "url": str(ping.get("destination") or "https://www.gstatic.com/generate_204"),
                         "interval": max(1, int(_duration_seconds(ping.get("interval"), 300)))}
            else:
                group = {"name": group_name, "type": "select", "proxies": member_names}
            group["hidden"] = True
            internal_groups.append(group)
            tag_map[tag] = {"name": group_name}

        # Expose only entry-point groups for this source JSON. Balancers used
        # exclusively through another balancer/loopback remain implementation details.
        if catchall_tags:
            public_tags = [str(b["tag"]) for b in balancers if str(b["tag"]) in catchall_tags]
        elif balancers:
            public_tags = []
            for rule in routing.get("rules") or []:
                if not isinstance(rule, dict) or not rule.get("balancerTag"):
                    continue
                rule_inbounds = rule.get("inboundTag") or []
                if isinstance(rule_inbounds, str):
                    rule_inbounds = [rule_inbounds]
                if set(map(str, rule_inbounds)) & virtual_inbounds:
                    continue
                target_tag = str(rule["balancerTag"])
                if target_tag in tag_group_names and target_tag not in public_tags:
                    public_tags.append(target_tag)
            if not public_tags:
                referenced = {
                    str(b.get("fallbackTag"))
                    for b in balancers if b.get("fallbackTag")
                }
                public_tags = [
                    str(b["tag"]) for b in balancers
                    if str(b["tag"]) not in referenced
                ]
        else:
            public_tags = []

        if balancers:
            for public_tag in public_tags:
                public_name = tag_group_names.get(public_tag)
                if public_name and public_name not in public_proxy_names:
                    public_proxy_names.append(public_name)
        else:
            for public_name in local_proxy_by_tag.values():
                if public_name not in public_proxy_names:
                    public_proxy_names.append(public_name)

        # Every configured fallback must resolve, including those not reached by a selector.
        for balancer in balancers:
            if balancer.get("fallbackTag"):
                resolve_fallback(str(balancer["fallbackTag"]), (str(balancer["tag"]),))
        # Remove metadata key from emitted Mihomo groups, retain it for reference only internally.
        tag_maps.append(tag_map)
        proxy_names_by_tag.append(local_proxy_by_tag)

        # Explicit loops ensure cycles in indirect loopback references are surfaced.
        for loop_tag in loopbacks:
            target = str((loopbacks[loop_tag].get("settings") or {}).get("inboundTag") or "")
            if target and target in loopbacks:
                raise MihomoConversionError(f"Cyclic Xray loopback reference: {loop_tag} -> {target}")

    if not proxies:
        raise MihomoConversionError("No supported proxy configurations were found")

    # Proxy names and group references were made unique within their source JSON above.

    # Resolve tags in routing rules; virtual inbound-only rules are consumed by balancer construction.
    for config, tag_map in zip(configs or [], tag_maps):
        routing = config.get("routing") or {}
        loopback_inbounds = {
            str((o.get("settings") or {}).get("inboundTag"))
            for o in config.get("outbounds") or []
            if isinstance(o, dict) and str(o.get("protocol", "")).lower() == "loopback"
            and (o.get("settings") or {}).get("inboundTag")
        }
        for rule in routing.get("rules") or []:
            if not isinstance(rule, dict):
                raise MihomoConversionError("Xray routing rule must be an object")
            inbound_tags = rule.get("inboundTag") or []
            if isinstance(inbound_tags, str):
                inbound_tags = [inbound_tags]
            if set(map(str, inbound_tags)) & loopback_inbounds:
                continue
            network = {part.strip().lower() for part in str(rule.get("network") or "").split(",") if part.strip()}
            if rule.get("balancerTag") and network == {"tcp", "udp"} and not any(
                rule.get(key) for key in ("domain", "ip", "source", "port", "inboundTag", "protocol", "user", "attrs")
            ):
                continue
            for translated in _translate_xray_rule(rule, tag_map):
                condition, target = translated.rsplit(",", 1)
                previous_target = rule_targets.get(condition)
                if previous_target is not None and previous_target != target:
                    conflicting_rules.add(condition)
                elif previous_target is None:
                    rule_targets[condition] = target
                    route_rules.append(translated)
    if conflicting_rules:
        route_rules = [line for line in route_rules if line.rsplit(",", 1)[0] not in conflicting_rules]

    select_group = {
        "name": select_name,
        "type": "select",
        "hidden": False,
        "proxies": list(dict.fromkeys([auto_name, *public_proxy_names])),
    }
    auto_group = {
        "name": auto_name,
        "type": "url-test",
        "hidden": True,
        "proxies": list(dict.fromkeys(public_proxy_names)),
        "url": "https://www.gstatic.com/generate_204",
        "interval": 300,
    }
    groups = [select_group, auto_group, *internal_groups]
    route_rules.append(f"MATCH,{select_name}")
    return {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "info",
        "dns": {"enable": True, "ipv6": False, "enhanced-mode": "fake-ip", "nameserver": ["https://1.1.1.1/dns-query"]},
        "proxies": proxies, "proxy-groups": groups, "rules": route_rules,
    }


def serialize_mihomo_yaml(configs: list) -> str:
    """Convert Xray configs and serialize as Mihomo-compatible Unicode YAML."""
    return yaml.safe_dump(
        convert_xray_to_mihomo(configs),
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
    )
