import hashlib
import ipaddress
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Iterable, Iterator

DEBUG = os.getenv("DEBUG", False)

TSHARK_PATH = "/usr/bin/tshark"
# Assuming tshark uses proper SI units
UNITS_TABLE = {
    "bytes": 1,
    "byte": 1,
    "B": 1,
    "kB": 1000,
    "MB": 1000**2,
    "GB": 1000**3,
    "TB": 1000**4,
}

IMPORTANT_PROTOCOLS = ("websocket", "http2", "http", "tls", "tcp", "udp")
URI_PROTOCOLS = ("http", "http2", "websocket")

_NUMBER = re.compile(r"\d+(?:\.\d+)?")

IP_STATS_TITLE = "IPv4 Conversations"
TCP_STATS_TITLE = "TCP Conversations"

DNS_RECORD_TYPES = {
    "1": "A",
    "2": "NS",
    "5": "CNAME",
    "6": "SOA",
    "10": "NULL",
    "12": "PTR",
    "13": "HINFO",
    "15": "MX",
    "16": "TXT",
    "28": "AAAA",
    "33": "SRV",
    "35": "NAPTR",
    "64": "SVCB",
    "65": "HTTPS",
    "255": "ANY",
    "257": "CAA",
}
_DNS_IP_FIELDS = (
    "dns_a",
    "dns_aaaa",
    "dns_svcb_svcparam_ipv4hint_ip",
    "dns_svcb_svcparam_ipv6hint_ip",
)
_DNS_DOMAIN_FIELDS = (
    "dns_cname",
    "dns_ns",
    "dns_mx_mail_exchange",
    "dns_ptr_domain_name",
    "dns_srv_target",
    "dns_soa_mname",
    "dns_soa_rname",
    "dns_svcb_targetname",
    "dns_naptr_replacement",
)
_DNS_EMPTY_DOMAINS = ("", "<Root>")
_DNS_RESPONSE_FLAGS = ("true", "1")

UNSUPPORTED_CAPTURE_FORMAT_MSG = "isn't a capture file in a format TShark understands"


class UnsupportedCaptureFile(RuntimeError):
    pass


_FIELDS_TO_EXTRACT = [
    "tcp.stream",
    "frame.protocols",
    "ip.src",
    "tcp.srcport",
    "ip.dst",
    "tcp.dstport",
    "http.host",
    "http.request.uri",
    "http2.streamid",
    "http2.header.name",
    "http2.header.value",
    "tls.handshake.extensions_server_name",
    "dns.flags.response",
    "dns.qry.name",
    "dns.qry.type",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
    "dns.ns",
    "dns.mx.mail_exchange",
    "dns.ptr.domain_name",
    "dns.srv.target",
    "dns.txt",
    "dns.soa.mname",
    "dns.soa.rname",
    "dns.svcb.targetname",
    "dns.svcb.svcparam.ipv4hint.ip",
    "dns.svcb.svcparam.ipv6hint.ip",
    "dns.caa.tag",
    "dns.caa.value",
    "dns.naptr.replacement",
]
# Only the last frame of a fragmented message carries the reassembled payload
_WEBSOCKET_MESSAGE_FIELDS = [
    "tcp.stream",
    "websocket.payload.text",
    "data.data",
]
TSHARK_ANALYSIS_COMMAND = [
    "-T",
    "ek",
]
for f in _FIELDS_TO_EXTRACT:
    TSHARK_ANALYSIS_COMMAND += ["-e", f]


@lru_cache(maxsize=4096)
def _frame_info(frame_protocols: str) -> tuple[bool, str]:
    """Return (has TLS layer, most specific important protocol or '')."""
    layers = frame_protocols.split(":")
    top = next((p for p in reversed(layers[1:]) if p in IMPORTANT_PROTOCOLS), "")
    return "tls" in layers, top


# Shared, bounded: the same few IPs repeat across thousands of conversations
_ip_address = lru_cache(maxsize=65536)(ipaddress.ip_address)
ip_text = lru_cache(maxsize=65536)(str)


@lru_cache(maxsize=65536)
def host_ip(host: str) -> ipaddress._IPAddressBase | None:
    """Return the IP if an HTTP host (optionally with a port) is an IP literal."""
    if host.startswith("["):
        candidate = host[1:].split("]")[0]
    elif host.count(":") == 1:
        candidate = host.split(":")[0]
    else:
        candidate = host
    if ":" not in candidate and not candidate.replace(".", "").isdigit():
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def bytes_to_human(size: int) -> str:
    units = ["B", "kB", "MB", "GB", "TB"]
    selected_unit = "B"
    for unit in units:
        if size < 1000:
            selected_unit = unit
            break
        size /= 1000

    return f"{size:.2f} {selected_unit}"


@dataclass(slots=True)
class ConversationStat:
    src_ip: ipaddress._IPAddressBase
    dst_ip: ipaddress._IPAddressBase

    bytes_sent: int = 0
    bytes_received: int = 0
    src_port: int = None
    dst_port: int = None

    @property
    def sent_human(self) -> str:
        return bytes_to_human(self.bytes_sent)

    @property
    def received_human(self) -> str:
        return bytes_to_human(self.bytes_received)


@dataclass(slots=True)
class DnsQuery:
    name: str
    record_type: str
    ips: dict[str, None] = field(default_factory=dict)
    domains: dict[str, None] = field(default_factory=dict)
    texts: dict[str, None] = field(default_factory=dict)

    @property
    def answered(self) -> bool:
        return bool(self.ips or self.domains or self.texts)

    @property
    def answers(self) -> list[str]:
        return [*self.ips, *self.domains, *self.texts]


@dataclass(slots=True)
class Conversation:
    src_ip: ipaddress._IPAddressBase
    dst_ip: ipaddress._IPAddressBase
    src_port: int = None
    dst_port: int = None
    protocol: str = ""
    stream_id: int = None
    tls: bool = False

    requests: dict[tuple[str, str], None] = field(default_factory=dict)
    snis: list[str] = field(default_factory=list)
    http2_substreams: int = 0

    data: list[dict | None] = field(default_factory=list)

    def add_request(self, host: str, path: str):
        self.requests[(host, path)] = None

    @property
    def hosts(self) -> list[str]:
        return [host for host, _ in self.requests]

    @property
    def paths(self) -> list[str]:
        return [path for _, path in self.requests]

    @property
    def domains(self) -> list[str]:
        domains = list(dict.fromkeys(self.hosts))
        for sni in self.snis:
            if sni not in domains:
                domains.append(sni)
        return domains

    @property
    def is_http(self) -> bool:
        return self.dst_port in [80, 443] or self.src_port in [80, 443]

    @property
    def follow_filter(self) -> str:
        return f"{self.src_ip}:{self.src_port},{self.dst_ip}:{self.dst_port}"

    @property
    def schema(self) -> str:
        secure = self.tls or self.dst_port == 443
        if self.protocol == "websocket":
            return "wss" if secure else "ws"
        return "https" if secure else "http"

    @property
    def uris(self) -> Iterable[str]:
        if self.protocol in URI_PROTOCOLS:
            for host, path in self.requests:
                yield f"{self.schema}://{host}{path}"
        return []

    @property
    def description(self) -> str:
        base = f"-> {self.dst_ip}:{self.dst_port}"
        if self.protocol in URI_PROTOCOLS and self.requests:
            host, path = next(iter(self.requests))
            return f"{base} {host}{path[:10]}..."
        return base

    @classmethod
    def from_dict(cls, data: dict):
        if "layers" in data:
            data = data["layers"]
        tcp_stream = data.get("tcp_stream", [])[0]
        protocol = data.get("frame_protocols", [""])[0].split(":")[-1]

        conv = cls(
            _ip_address(data.get("ip_src", [""])[0]),
            _ip_address(data.get("ip_dst", [""])[0]),
            int(data.get("tcp_srcport", [0])[0]),
            int(data.get("tcp_dstport", [0])[0]),
            stream_id=int(tcp_stream),
            protocol=protocol,
            tls=_frame_info(data.get("frame_protocols", [""])[0])[0],
            data=[data] if DEBUG else [],
        )

        if protocol == "http2":
            headers = data.get("http2_header_name", [])
            values = data.get("http2_header_value", [])
            try:
                conv.add_request(
                    values[headers.index(":authority")], values[headers.index(":path")]
                )
            except (ValueError, IndexError):
                pass

        elif protocol == "http":
            conv.add_request(data.get("http_host", [""])[0], data.get("http_request_uri", [""])[0])

        for sni in data.get("tls_handshake_extensions_server_name", []):
            if sni not in conv.snis:
                conv.snis.append(sni)

        return conv

    def update(self, data: dict):
        if "layers" in data:
            data = data["layers"]
        if DEBUG:
            self.data.append(data)
        tls, protocol = _frame_info(data.get("frame_protocols", [""])[0])
        self.tls = self.tls or tls
        if protocol and (
            self.protocol not in IMPORTANT_PROTOCOLS
            or IMPORTANT_PROTOCOLS.index(protocol) < IMPORTANT_PROTOCOLS.index(self.protocol)
        ):
            self.protocol = protocol

        if protocol == "http2":
            headers = data.get("http2_header_name", [])
            values = data.get("http2_header_value", [])
            try:
                self.add_request(
                    values[headers.index(":authority")], values[headers.index(":path")]
                )
            except (ValueError, IndexError):
                pass

            substream_id = data.get("http2_streamid", [0])[0]
            self.http2_substreams = max(self.http2_substreams, int(substream_id))

        elif protocol == "http":
            if "http_host" in data:
                self.add_request(
                    data.get("http_host", [""])[0], data.get("http_request_uri", [""])[0]
                )

        for sni in data.get("tls_handshake_extensions_server_name", []):
            if sni not in self.snis:
                self.snis.append(sni)


class Extractor:
    def __init__(
        self,
        pcap_path: str,
        base_logger: logging.Logger = None,
        timeout: int = 20,
        ignore_ips: list[ipaddress._IPAddressBase] = None,
        max_packets: int = 0,  # 0 means no limit
    ) -> None:
        self.pcap_path = pcap_path
        self.tshark_path = TSHARK_PATH
        self.logger = (
            base_logger.getChild("extractor") if base_logger else logging.getLogger(__name__)
        )
        self.timeout = timeout
        self.ignore_ips = ignore_ips or []
        self.max_packets = max_packets
        self._conversations = {}
        self._dns_queries: dict[tuple[str, str], DnsQuery] = {}
        self._stats: list[ConversationStat] = []
        self._tcp_stats: list[ConversationStat] = []

    def _ignored_filter(self) -> list[str]:
        if not self.ignore_ips:
            return ""
        return f"ip.addr not in {{{','.join([str(ip) for ip in self.ignore_ips])}}}"

    def _full_command(self, command: list[str], no_packets_output: bool) -> list[str]:
        full_command = [
            self.tshark_path,
            "-r",
            self.pcap_path,
        ]
        if self.max_packets:
            full_command += ["-c", str(self.max_packets)]
        if no_packets_output:
            full_command.append("-q")
        full_command += command
        self.logger.debug("Executing tshark command: %s", full_command)
        return full_command

    def _check_exit(self, returncode: int, stderr: str, full_command: list[str]):
        if returncode == 0:
            return
        self.logger.error("Error executing tshark command: %s", stderr)
        if returncode == 137:
            raise RuntimeError("Memory limit exceeded")
        if UNSUPPORTED_CAPTURE_FORMAT_MSG in (stderr or ""):
            raise UnsupportedCaptureFile(stderr)
        raise RuntimeError("Error %d executing tshark command: %s", returncode, full_command)

    def stream(self, command: list[str], no_packets_output=True) -> Iterator[str]:
        """Yield tshark stdout line by line, so the output is never held in memory."""
        full_command = self._full_command(command, no_packets_output)
        timed_out = threading.Event()
        with tempfile.TemporaryFile("w+") as stderr:
            process = subprocess.Popen(
                full_command,
                stdout=subprocess.PIPE,
                stderr=stderr,
                text=True,
                shell=False,
                env={**os.environ, "LC_ALL": "C"},
            )

            def _kill():
                timed_out.set()
                process.kill()

            timer = threading.Timer(self.timeout, _kill)
            timer.start()
            try:
                for line in process.stdout:
                    if timed_out.is_set():
                        break
                    yield line
                returncode = process.wait()
            finally:
                timer.cancel()
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()
            if timed_out.is_set():
                raise subprocess.TimeoutExpired(full_command, self.timeout)
            stderr.seek(0)
            self._check_exit(returncode, stderr.read(10_000), full_command)

    def execute(
        self,
        command: list[str],
        out_file: str = None,
        no_packets_output=True,
    ) -> str:
        kwargs = {}
        if out_file:
            kwargs["stdout"] = open(out_file, "a")
        full_command = self._full_command(command, no_packets_output)
        result = subprocess.run(
            full_command,
            capture_output=True if not out_file else False,
            text=True,
            timeout=self.timeout,
            shell=False,
            env={**os.environ, "LC_ALL": "C"},
            **kwargs,
        )
        self._check_exit(result.returncode, result.stderr, full_command)
        return result.stdout if not out_file else out_file

    def _parse_dns(self, layers: dict):
        names = layers.get("dns_qry_name", [])
        if not names:
            return
        types = layers.get("dns_qry_type", [])
        queries = []
        for index, name in enumerate(names):
            code = types[index] if index < len(types) else ""
            record_type = DNS_RECORD_TYPES.get(code, f"TYPE{code}" if code else "UNKNOWN")
            query = self._dns_queries.get((name, record_type))
            if query is None:
                query = self._dns_queries[(name, record_type)] = DnsQuery(name, record_type)
            queries.append(query)

        if layers.get("dns_flags_response", [""])[0].lower() not in _DNS_RESPONSE_FLAGS:
            return
        query = queries[0]
        for field_name in _DNS_IP_FIELDS:
            query.ips.update(dict.fromkeys(layers.get(field_name, [])))
        for field_name in _DNS_DOMAIN_FIELDS:
            domains = layers.get(field_name, [])
            query.domains.update(dict.fromkeys(d for d in domains if d not in _DNS_EMPTY_DOMAINS))
        query.texts.update(dict.fromkeys(layers.get("dns_txt", [])))
        caa = zip(layers.get("dns_caa_tag", []), layers.get("dns_caa_value", []))
        query.texts.update(dict.fromkeys(f"{tag} {value}" for tag, value in caa))

    def _parse_conversation_line(self, line: str):
        data = json.loads(line)
        layers = data.get("layers", {})
        self._parse_dns(layers)
        tcp_stream = layers.get("tcp_stream", [])
        if not tcp_stream:
            return
        conv_id = int(tcp_stream[0])
        if ("tcp", conv_id) in self._conversations:
            self._conversations[("tcp", conv_id)].update(data)
            return
        conv = Conversation.from_dict(data)
        self._conversations[("tcp", conv.stream_id)] = conv

    def _calculate_bytes(self, size_str: str, unit: str) -> int:
        try:
            size = int(size_str)
        except ValueError:
            size = float(size_str)
        if unit not in UNITS_TABLE:
            self.logger.error("Unknown unit: %s", unit)
            return -1
        return int(size * UNITS_TABLE[unit])

    def _get_conv_size(self, line):
        sent_size_parts = []
        sent_unit = None
        received_size_parts = []
        received_unit = None
        ignore_frames = True
        for part in line.split():
            if not part:
                continue
            if _NUMBER.fullmatch(part):
                if ignore_frames:
                    ignore_frames = False
                    continue
                if not received_unit:
                    received_size_parts.append(part)
                else:
                    sent_size_parts.append(part)
            elif not received_unit:
                received_unit = part
                ignore_frames = True
            else:
                sent_unit = part

            if sent_unit:
                break

        sent = self._calculate_bytes("".join(sent_size_parts), sent_unit)
        received = self._calculate_bytes("".join(received_size_parts), received_unit)
        return sent, received

    def _parse_stats_block(self, line_iter: Iterable[str], target: list, with_ports: bool):
        for _ in range(2):
            next(line_iter)
        columns_lengths = [len(col) for col in next(line_iter).split("|")]

        for line in line_iter:
            if line.startswith("="):
                break
            first_col = line[: columns_lengths[0]]
            sent, received = self._get_conv_size(line[columns_lengths[0] :])

            src, dst = (part.strip() for part in first_col.split("<->"))
            src_port = dst_port = None
            if with_ports:
                src, src_port = src.rsplit(":", 1)
                dst, dst_port = dst.rsplit(":", 1)
                src_port, dst_port = int(src_port), int(dst_port)
            target.append(
                ConversationStat(
                    _ip_address(src),
                    _ip_address(dst),
                    sent,
                    received,
                    src_port,
                    dst_port,
                )
            )

    def _parse_conversation_stats(self, line_iter: Iterable[str]):
        for line in line_iter:
            title = line.strip()
            if title == IP_STATS_TITLE:
                self._parse_stats_block(line_iter, self._stats, with_ports=False)
            elif title == TCP_STATS_TITLE:
                self._parse_stats_block(line_iter, self._tcp_stats, with_ports=True)

    def extract(self):
        lines = self.stream(
            TSHARK_ANALYSIS_COMMAND
            + [
                "-Y",
                " and ".join(filter(None, ["(tcp or dns)", self._ignored_filter()])),
                "-z",
                f"conv,ip,{self._ignored_filter()}",
                "-z",
                f"conv,tcp,{self._ignored_filter()}",
            ],
            no_packets_output=False,
        )
        for line in lines:
            if line.startswith("="):
                break
            if line.startswith('{"index":'):
                continue
            self._parse_conversation_line(line)

        self._parse_conversation_stats(lines)

    def extract_stream(self, conv: Conversation) -> str:
        if not conv.protocol:
            self.logger.error("No stream protocol found for %s", conv.description)
            return None

        out_file = tempfile.mktemp(prefix=f"{conv.protocol}_")
        if conv.protocol in ["http2"]:
            substream = 0
            # TODO: configurable limit
            while substream <= min(10, conv.http2_substreams):
                self.execute(
                    [
                        "-z",
                        f"follow,{conv.protocol},ascii,{conv.stream_id},{substream}",
                    ],
                    out_file=out_file,
                )
                substream += 1
        elif conv.protocol == "websocket":
            self.execute(
                ["-z", f"follow,websocket,ascii,{conv.stream_id}"],
                out_file=out_file,
            )
        else:
            self.execute(
                ["-z", f"follow,{conv.protocol},ascii,{conv.follow_filter}"],
                out_file=out_file,
            )

        return out_file

    @property
    def conversations(self) -> Iterable[Conversation]:
        return self._conversations.values()

    @property
    def dns_queries(self) -> list[DnsQuery]:
        return list(self._dns_queries.values())

    @property
    def dns_domains(self) -> list[str]:
        return list(dict.fromkeys(query.name for query in self._dns_queries.values()))

    @property
    def stats(self) -> Iterable[ConversationStat]:
        return self._stats

    def stats_excluding(self, stream_ids: Iterable[int]) -> list[ConversationStat]:
        stream_ids = list(stream_ids)
        stats = list(self._stats)
        if not stream_ids:
            return stats

        tcp_by_endpoints = {}
        for tcp_stat in self._tcp_stats:
            endpoints = frozenset(
                ((tcp_stat.src_ip, tcp_stat.src_port), (tcp_stat.dst_ip, tcp_stat.dst_port))
            )
            tcp_by_endpoints.setdefault(endpoints, tcp_stat)
        position_by_pair = {}
        for position, stat in enumerate(stats):
            position_by_pair.setdefault((stat.src_ip, stat.dst_ip), position)
            position_by_pair.setdefault((stat.dst_ip, stat.src_ip), position)

        copied = set()
        for stream_id in stream_ids:
            conv = self._conversations.get(("tcp", stream_id))
            if not conv:
                continue
            tcp_stat = tcp_by_endpoints.get(
                frozenset(((conv.src_ip, conv.src_port), (conv.dst_ip, conv.dst_port)))
            )
            if not tcp_stat:
                continue
            position = position_by_pair.get((tcp_stat.src_ip, tcp_stat.dst_ip))
            if position is None:
                continue
            if position not in copied:
                stats[position] = replace(stats[position])
                copied.add(position)
            stat = stats[position]
            if stat.src_ip == tcp_stat.src_ip:
                sent, received = tcp_stat.bytes_sent, tcp_stat.bytes_received
            else:
                sent, received = tcp_stat.bytes_received, tcp_stat.bytes_sent
            stat.bytes_sent = max(0, stat.bytes_sent - sent)
            stat.bytes_received = max(0, stat.bytes_received - received)
        return stats

    def get_files(self, skip_streams: list = None) -> Iterable[str]:
        out_dir = tempfile.mkdtemp(prefix="extracted_")

        filters = [self._ignored_filter()]
        if skip_streams:
            filters.append(f"tcp.stream not in {{{','.join([str(s) for s in skip_streams])}}}")

        params = ["-2"]
        if display_filter := " and ".join(filter(None, filters)):
            params += ["-R", display_filter]
        for proto in ["dicom", "ftp-data", "http", "imf", "smb", "tftp"]:
            params.append("--export-objects")
            params.append(f"{proto},{out_dir}")
        self.execute(params)
        for file in os.listdir(out_dir):
            yield os.path.join(out_dir, file)

    def get_websocket_messages(self, skip_streams: list = None) -> Iterable[str]:
        """Yield files with unmasked, reassembled messages."""
        filters = ["websocket", self._ignored_filter()]
        if skip_streams:
            filters.append(f"tcp.stream not in {{{','.join([str(s) for s in skip_streams])}}}")

        command = ["-T", "ek", "-Y", " and ".join(filter(None, filters))]
        for field_name in _WEBSOCKET_MESSAGE_FIELDS:
            command += ["-e", field_name]

        out_dir = tempfile.mkdtemp(prefix="websocket_")
        seen = set()
        for line in self.stream(command, no_packets_output=False):
            if line.startswith('{"index":'):
                continue
            layers = json.loads(line).get("layers", {})
            stream = layers.get("tcp_stream", ["0"])[0]
            messages = [
                (text.encode(), "txt") for text in layers.get("websocket_payload_text", [])
            ] + [(bytes.fromhex(blob), "bin") for blob in layers.get("data_data", [])]
            for payload, extension in messages:
                digest = hashlib.sha256(payload).hexdigest()
                if not payload or digest in seen:
                    continue
                seen.add(digest)
                path = os.path.join(out_dir, f"stream{stream}_{digest[:16]}.{extension}")
                with open(path, "wb") as f:
                    f.write(payload)
                yield path

    def get_iocs(self) -> tuple[set[str], set[str], set[str]]:
        ips, domains, uris = set(), set(self.dns_domains), set()
        for conv in self.conversations:
            ips.add(str(conv.dst_ip))
            if conv.domains:
                domains.update(conv.domains)
            if conv.hosts:
                uris.update(conv.uris)
        return ips, domains, uris

    @lru_cache(maxsize=1)
    @staticmethod
    def tshark_version() -> str:
        result = subprocess.run([TSHARK_PATH, "-v"], capture_output=True, text=True)
        result = result.stdout.splitlines()
        fields = result[0].split()
        return fields[2]
