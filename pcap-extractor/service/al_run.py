import hashlib
import ipaddress
import os
import re
from collections import defaultdict
from dataclasses import dataclass
from threading import RLock
from typing import Iterator

from assemblyline_v4_service.common.base import ServiceBase
from assemblyline_v4_service.common.request import ServiceRequest
from assemblyline_v4_service.common.result import (
    Result,
    ResultJSONSection,
    ResultMemoryDumpSection,
    ResultTableSection,
    ResultTextSection,
    TableRow,
)
from assemblyline_v4_service.common.task import MaxExtractedExceeded

from .extractor import (
    Conversation,
    Extractor,
    UnsupportedCaptureFile,
    bytes_to_human,
    host_ip,
    ip_text,
)
from .rules import DOMAIN, NO_SCORE, SAFELIST, URI, RuleSet

CHUNK_SIZE = 1000
DEBUG = os.getenv("DEBUG", False)
RULES_LOCK = RLock()
BENIGN_TXT = re.compile(
    r"(v=spf1|v=DKIM1|v=DMARC1|v=BIMI1|v=STSv1|v=TLSRPTv1|google-site-verification=|"
    r"MS=|facebook-domain-verification=|apple-domain-verification=|"
    r"atlassian-domain-verification=|docusign=|_globalsign-domain-verification=|"
    r"_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9)",
    re.IGNORECASE,
)


MAX_LISTED_TARGETS = 3
TAG_IP = "network.dynamic.ip"
TAG_DOMAIN = "network.dynamic.domain"
TAG_URI = "network.dynamic.uri"
HEURISTIC_EXTERNAL_HTTP = 1
HEURISTIC_NON_HTTP_PORT = 2


@dataclass(slots=True)
class _Lookups:
    safelisted_tags: dict
    rule_safelisted_domains: dict
    rule_safelisted_uris: dict
    rule_no_score_domains: dict
    rule_no_score_uris: dict


@dataclass(slots=True)
class _Verdict:
    source_local: bool
    destination_local: bool
    src_text: str
    dst_text: str
    safelisted: bool = False
    non_scoring: bool = False
    safelist_reason: str | None = None


class _TagBag:
    """Deduplicating tag collector; section.add_tag scans a list per call (quadratic)."""

    def __init__(self):
        self._tags: dict[str, dict[str, None]] = {}

    def add(self, tag_type: str, value: str):
        if value:
            self._tags.setdefault(tag_type, {})[value] = None

    def update(self, tags: Iterator[tuple[str, str]]):
        for tag_type, value in tags:
            self.add(tag_type, value)

    def as_dict(self) -> dict[str, list[str]]:
        return {tag_type: list(values) for tag_type, values in self._tags.items()}


class _MergedConversations:
    """Conversations over the section limit: one body line each, tags deduplicated."""

    def __init__(self):
        self._lines: list[str] = []
        self._tags = _TagBag()
        self._heuristic: int | None = None

    @staticmethod
    def _line(conv: Conversation, verdict: _Verdict) -> str:
        line = f"{verdict.src_text}:{conv.src_port} -> {verdict.dst_text}:{conv.dst_port}"
        targets = list(conv.uris) or conv.domains
        if targets:
            line += " " + ", ".join(targets[:MAX_LISTED_TARGETS])
            if len(targets) > MAX_LISTED_TARGETS:
                line += f" (+{len(targets) - MAX_LISTED_TARGETS} more)"
        if verdict.safelisted:
            reason = f": {verdict.safelist_reason}" if verdict.safelist_reason else ""
            line += f" [safelisted{reason}]"
        return line

    def add(
        self,
        conv: Conversation,
        verdict: _Verdict,
        tags: Iterator[tuple[str, str]],
        heuristic: int | None,
    ):
        self._lines.append(self._line(conv, verdict))
        self._tags.update(tags)
        if heuristic and (self._heuristic is None or heuristic == HEURISTIC_NON_HTTP_PORT):
            self._heuristic = heuristic

    def section(self) -> ResultTextSection:
        section = ResultTextSection(
            f"Other conversations ({len(self._lines)})",
            body="\n".join(self._lines),
            tags=self._tags.as_dict(),
            auto_collapse=True,
            zeroize_on_tag_safe=True,
        )
        if self._heuristic:
            section.set_heuristic(self._heuristic)
        return section

    def __bool__(self) -> bool:
        return bool(self._lines)


class AssemblylineService(ServiceBase):
    def __init__(self, config=None):
        super().__init__(config)
        self._rules = RuleSet()

    def _load_rules(self) -> None:
        new_rules = RuleSet.from_files(self.rules_list, self.log)
        with RULES_LOCK:
            self._rules = new_rules
        self.log.info("Loaded %d network rules.", len(new_rules))

    def _load_config(self):
        self.local_networks = []
        self._local_ranges: list[tuple[int, int, int]] = []
        self.ignore_ips = []
        self.no_score_domains: set[str] = set()
        self.no_score_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []

        # Local - do not tag IPs from these networks
        local_networks = self.config.get("local_networks", "").split(",")
        if local_networks:
            for network in local_networks:
                parsed = ipaddress.ip_network(network)
                self.local_networks.append(parsed)
                self._local_ranges.append(
                    (parsed.version, int(parsed.network_address), int(parsed.netmask))
                )

        # Ignore - ignore traffic to these IPs
        ignore_ips = self.config.get("ignore_ips", "").split(",")
        for ip in ignore_ips:
            if ip:
                self.ignore_ips.append(ipaddress.ip_address(ip))

        # No score domains - do not set heuristics for these domains
        self.no_score_domains = self.config.get("no_score_domains", "").split(",") or []
        self.no_score_domains = {domain.strip() for domain in self.no_score_domains}
        # No score IPs - do not set heuristics for these IPs
        no_score_ips = self.config.get("no_score_ips", "").split(",") or []
        for ip in no_score_ips:
            if ip:
                self.no_score_ips.append(ipaddress.ip_address(ip))

        self.command_timeout = int(self.config.get("command_timeout", 30))
        self.exfiltration_threshold = int(self.config.get("exfiltration_threshold_mb", 10)) * 10**6
        self.max_conversation_sections = int(self.config.get("max_conversation_sections", 30))
        self.long_domain_threshold = int(self.config.get("long_domain_threshold", 50))
        self.txt_max_length = int(self.config.get("txt_max_length", 150))
        self.txt_queries_threshold = int(self.config.get("txt_queries_threshold", 5))
        self.exfiltration_count_no_score = bool(
            self.config.get("exfiltration_count_no_score", False)
        )

    def start(self):
        self.log.info(f"start() from {self.service_attributes.name} service called")
        self._load_config()

        self.log.info(f"{self.service_attributes.name} service started")

    def _is_local_network(self, ip: ipaddress.IPv4Address) -> bool:
        value, version = int(ip), ip.version
        return any(
            version == net_version and value & mask == network
            for net_version, network, mask in self._local_ranges
        )

    def _read_stream_sample(self, stream_file: str) -> str:
        with open(stream_file, "r") as f:
            return f.read(5000)

    def _exist_safelisted_tags(self, tag_map: dict) -> dict:
        # AL offers no bulk lookup for single values: one request per value, results as sets
        results = defaultdict(set)
        for tag_type, tag_values in tag_map.items():
            for tag_value in tag_values:
                qhash = hashlib.sha256(f"{tag_type}: {tag_value}".encode("utf8")).hexdigest()
                if self.api_interface.lookup_safelist(qhash):
                    results[tag_type].add(tag_value)

        return results

    def _verdict(self, conv: Conversation, lookups: _Lookups) -> _Verdict:
        verdict = _Verdict(
            source_local=self._is_local_network(conv.src_ip),
            destination_local=self._is_local_network(conv.dst_ip),
            src_text=ip_text(conv.src_ip),
            dst_text=ip_text(conv.dst_ip),
        )
        if not verdict.destination_local:
            if verdict.dst_text in lookups.safelisted_tags[TAG_IP]:
                verdict.safelisted = True
            if conv.dst_ip in self.no_score_ips:
                verdict.non_scoring = True

        domains = conv.domains
        if not domains:
            return verdict

        conv_uris = list(conv.uris)
        safelisted_domains = lookups.safelisted_tags[TAG_DOMAIN]
        safelisted_uris = lookups.safelisted_tags[TAG_URI]
        if not verdict.safelisted and all(domain in safelisted_domains for domain in domains):
            verdict.safelisted = True
        if not verdict.safelisted and all(
            domain in lookups.rule_safelisted_domains for domain in domains
        ):
            verdict.safelisted = True
            verdict.safelist_reason = lookups.rule_safelisted_domains[domains[0]]
        if (
            not verdict.safelisted
            and conv_uris
            and all(uri in safelisted_uris for uri in conv_uris)
        ):
            verdict.safelisted = True
        if (
            not verdict.safelisted
            and conv_uris
            and all(uri in lookups.rule_safelisted_uris for uri in conv_uris)
        ):
            verdict.safelisted = True
            verdict.safelist_reason = lookups.rule_safelisted_uris[conv_uris[0]]
        if all(domain in lookups.rule_no_score_domains for domain in domains):
            verdict.non_scoring = True
        if conv_uris and all(uri in lookups.rule_no_score_uris for uri in conv_uris):
            verdict.non_scoring = True
        if any(domain in self.no_score_domains for domain in domains):
            verdict.non_scoring = True
        return verdict

    def _host_tag(self, host: str) -> tuple[str, str] | None:
        if ip := host_ip(host):
            return None if self._is_local_network(ip) else (TAG_IP, ip_text(ip))
        return TAG_DOMAIN, host

    def _tags(self, conv: Conversation, verdict: _Verdict) -> Iterator[tuple[str, str]]:
        if not verdict.source_local:
            yield TAG_IP, verdict.src_text
        if not verdict.destination_local:
            yield TAG_IP, verdict.dst_text
        hosts = conv.hosts
        for host, uri in zip(hosts, conv.uris):
            if tag := self._host_tag(host):
                yield tag
            yield TAG_URI, uri
        for domain in conv.domains:
            if domain not in hosts and (tag := self._host_tag(domain)):
                yield tag

    @staticmethod
    def _heuristic(
        conv: Conversation,
        verdict: _Verdict,
        score_non_http_port: bool,
        score_external_http: bool,
    ) -> int | None:
        if verdict.safelisted or verdict.non_scoring:
            return None
        if not conv.is_http and score_non_http_port:
            return HEURISTIC_NON_HTTP_PORT
        if (not verdict.source_local or not verdict.destination_local) and score_external_http:
            return HEURISTIC_EXTERNAL_HTTP
        return None

    def _conversation_section(
        self,
        conv: Conversation,
        verdict: _Verdict,
        heuristic: int | None,
        request: ServiceRequest,
        extractor: Extractor,
        extract_streams: bool,
    ) -> ResultTextSection:
        tags = _TagBag()
        tags.update(self._tags(conv, verdict))
        section = ResultTextSection(
            f"{conv.protocol.upper()} {conv.description}",
            tags=tags.as_dict(),
            auto_collapse=True,
            zeroize_on_tag_safe=True,
        )
        section.add_line(
            f"{verdict.src_text}:{conv.src_port} -> {verdict.dst_text}:{conv.dst_port}"
        )
        section.add_line(f"TCP stream ID: {conv.stream_id}")

        if verdict.safelisted:
            reason = (
                f" (matched rule: {verdict.safelist_reason})" if verdict.safelist_reason else ""
            )
            section.add_line(f"Skipping data extractions for the safelisted conversation{reason}")
            return section

        if heuristic:
            section.set_heuristic(heuristic)

        if extract_streams:
            if stream_file := extractor.extract_stream(conv):
                flow_section = ResultMemoryDumpSection("Data flow sample")
                flow_section.add_line(self._read_stream_sample(stream_file))
                section.add_subsection(flow_section)
                request.add_supplementary(
                    stream_file,
                    os.path.basename(stream_file),
                    f"Data flow with {conv.description}",
                )
            else:
                section.add_line("No data flow sample available, try increase limits")

        if DEBUG:
            details = ResultJSONSection("Conversation debugging details")
            details.set_json(conv.data or [])
            section.add_subsection(details)
        return section

    def execute(self, request: ServiceRequest) -> None:
        result = Result()
        request.result = result
        request.set_service_context(self.get_tool_version())

        main_section = ResultTextSection("Extracting network communication")
        tcp_section = ResultTextSection("TCP conversations")

        max_packets = int(request.get_param("max_packets_analyzed") or 0)
        extract_files = bool(request.get_param("extract_files"))
        extract_streams = bool(request.get_param("extract_streams"))
        score_external_http = bool(request.get_param("score_external_http"))
        score_non_http_port = bool(request.get_param("score_non_http_port"))

        extractor = Extractor(
            request.file_path,
            base_logger=self.log,
            timeout=self.command_timeout,
            ignore_ips=self.ignore_ips,
            max_packets=max_packets,
        )
        try:
            extractor.extract()
        except UnsupportedCaptureFile:
            self.log.warning(
                "%s is not a capture file tshark understands, returning empty result",
                request.file_path,
            )
            return

        # Treat stream as safelisted if:
        # 1) all IPs are safelisted, or
        # 2) all domains are safelisted, or
        # 3) all URIs are safelisted.
        # Check in the service to avoid unnecessary data extraction from PCAP.
        ips, domains, uris = extractor.get_iocs()
        safelisted_tags = self._exist_safelisted_tags(
            {
                "network.dynamic.domain": domains,
                "network.dynamic.ip": ips,
                "network.dynamic.uri": uris,
            }
        )
        with RULES_LOCK:
            rules = self._rules
        rule_safelisted_domains = rules.match_all(SAFELIST, DOMAIN, domains)
        rule_safelisted_uris = rules.match_all(SAFELIST, URI, uris)
        rule_no_score_domains = rules.match_all(NO_SCORE, DOMAIN, domains)
        rule_no_score_uris = rules.match_all(NO_SCORE, URI, uris)
        lookups = _Lookups(
            safelisted_tags,
            rule_safelisted_domains,
            rule_safelisted_uris,
            rule_no_score_domains,
            rule_no_score_uris,
        )
        safelisted_tcp_streams = []
        non_scoring_tcp_streams = []
        merged = _MergedConversations()

        tcp_section.add_line(f"Found {len(extractor.conversations)} TCP conversations")
        for index, conv in enumerate(extractor.conversations):
            verdict = self._verdict(conv, lookups)
            heuristic = self._heuristic(conv, verdict, score_non_http_port, score_external_http)
            if self.max_conversation_sections and index >= self.max_conversation_sections:
                merged.add(conv, verdict, self._tags(conv, verdict), heuristic)
            else:
                tcp_section.add_subsection(
                    self._conversation_section(
                        conv, verdict, heuristic, request, extractor, extract_streams
                    )
                )

            if verdict.safelisted:
                safelisted_tcp_streams.append(conv.stream_id)
            elif verdict.non_scoring:
                non_scoring_tcp_streams.append(conv.stream_id)
        if merged:
            tcp_section.add_subsection(merged.section())

        if extract_files:
            try:
                for file in extractor.get_files(safelisted_tcp_streams):
                    request.add_extracted(file, os.path.basename(file), "File extracted from PCAP")
                for message in extractor.get_websocket_messages(safelisted_tcp_streams):
                    request.add_extracted(
                        message, os.path.basename(message), "WebSocket message from PCAP"
                    )
            except MaxExtractedExceeded:
                self.log.warning("Exceeded max extracted files")

        excluded_streams = list(safelisted_tcp_streams)
        stats_title = "IP statistics (excl. safelisted)"
        if not self.exfiltration_count_no_score:
            excluded_streams += non_scoring_tcp_streams
            stats_title = "IP statistics (excl. safelisted and no-score)"
        stats_section = ResultTextSection(stats_title)

        total_sent = 0
        stats_lines = []
        for conv in extractor.stats_excluding(excluded_streams):
            if ip_text(conv.dst_ip) in safelisted_tags[TAG_IP]:
                continue
            if not self.exfiltration_count_no_score and conv.dst_ip in self.no_score_ips:
                continue
            if not conv.bytes_sent and not conv.bytes_received:
                continue
            stats_lines.append(
                f"Remote {ip_text(conv.dst_ip)}: sent: {conv.sent_human}, "
                f"received: {conv.received_human}"
            )
            total_sent += conv.bytes_sent
        stats_section.add_lines(stats_lines)

        if self.exfiltration_threshold and total_sent > self.exfiltration_threshold:
            stats_section.set_heuristic(3)
            stats_section.add_line(
                f"Total data sent: {bytes_to_human(total_sent)} exceeded the exfiltration warning threshold."
            )

        dns_section = ResultTableSection("DNS queries")
        dns_tags = _TagBag()
        for query in extractor.dns_queries:
            if (
                query.name in safelisted_tags["network.dynamic.domain"]
                or query.name in rule_safelisted_domains
            ):
                continue
            dns_section.add_row(
                TableRow(
                    Record=query.record_type,
                    Query=query.name,
                    Answer="\n".join(query.answers) if query.answered else "no answer",
                )
            )
            dns_tags.add(TAG_DOMAIN, query.name)
            for ip in query.ips:
                dns_tags.add("network.static.ip", ip)
            for domain in query.domains:
                dns_tags.add("network.static.domain", domain)
        dns_section.tags.update(dns_tags.as_dict())

        txt_section = ResultTextSection("Suspicious TXT records")
        txt_queries = [
            query
            for query in extractor.dns_queries
            if query.record_type == "TXT"
            and query.name not in safelisted_tags["network.dynamic.domain"]
            and query.name not in rule_safelisted_domains
        ]
        if self.txt_max_length:
            for query in txt_queries:
                for text in query.texts:
                    if len(text) > self.txt_max_length and not BENIGN_TXT.match(text):
                        txt_section.add_line(
                            f"{query.name}: TXT record of {len(text)} chars: {text[:100]}..."
                        )
        if self.txt_queries_threshold and len(txt_queries) > self.txt_queries_threshold:
            txt_section.add_line(
                f"{len(txt_queries)} different TXT queries (threshold: {self.txt_queries_threshold})"
            )
        if txt_section.body:
            txt_section.set_heuristic(5)
            main_section.add_subsection(txt_section)

        long_domains_section = ResultTextSection("Long dynamic domains")
        long_domain_tags = _TagBag()
        long_domain_lines = []
        if self.long_domain_threshold:
            for domain in sorted(domains):
                if (
                    len(domain) <= self.long_domain_threshold
                    or domain in safelisted_tags["network.dynamic.domain"]
                    or domain in rule_safelisted_domains
                    or domain in rule_no_score_domains
                    or domain in self.no_score_domains
                ):
                    continue
                long_domain_lines.append(f"{domain} ({len(domain)} chars)")
                long_domain_tags.add(TAG_DOMAIN, domain)
            long_domains_section.add_lines(long_domain_lines)
            long_domains_section.tags.update(long_domain_tags.as_dict())
            if long_domains_section.body:
                long_domains_section.set_heuristic(4)

        if dns_section.body:
            main_section.add_subsection(dns_section)
        if long_domains_section.body:
            main_section.add_subsection(long_domains_section)
        if tcp_section.subsections:
            main_section.add_subsection(tcp_section)
        if stats_section.body:
            main_section.add_subsection(stats_section)
        if main_section.subsections:
            result.add_section(main_section)

    def get_tool_version(self) -> str | None:
        return f"tshark: {Extractor.tshark_version()}"
