import ipaddress
import json
import pathlib
import random
import subprocess
from dataclasses import replace

import pytest
from service.extractor import (
    UNSUPPORTED_CAPTURE_FORMAT_MSG,
    Conversation,
    ConversationStat,
    Extractor,
    UnsupportedCaptureFile,
)


def _layer(
    tcp_stream=0,
    protocols="eth:ethertype:ip:tcp:tls",
    src="10.0.0.1",
    dst="93.184.216.34",
    sport="40000",
    dport="443",
    http_host=None,
    http_uri=None,
    sni=None,
):
    layers = {
        "tcp_stream": [str(tcp_stream)],
        "frame_protocols": [protocols],
        "ip_src": [src],
        "tcp_srcport": [sport],
        "ip_dst": [dst],
        "tcp_dstport": [dport],
    }
    if http_host is not None:
        layers["http_host"] = [http_host]
        layers["http_request_uri"] = [http_uri or "/"]
    if sni is not None:
        layers["tls_handshake_extensions_server_name"] = sni if isinstance(sni, list) else [sni]
    return {"layers": layers}


def _dns_layer(name):
    return {"layers": {"dns_qry_name": [name], "dns_flags_response": ["False"]}}


class TestConversationFromDict:
    def test_from_dict_sni_only_sets_domain(self):
        conv = Conversation.from_dict(_layer(sni="sni.example.com"))

        assert conv.snis == ["sni.example.com"]
        assert conv.hosts == []
        assert conv.domains == ["sni.example.com"]

    def test_from_dict_no_sni_leaves_domain_unset(self):
        conv = Conversation.from_dict(_layer(protocols="eth:ethertype:ip:tcp"))

        assert conv.snis == []
        assert conv.domains == []

    def test_from_dict_multiple_snis_all_kept(self):
        conv = Conversation.from_dict(_layer(sni=["first.example.com", "second.example.net"]))

        assert conv.snis == ["first.example.com", "second.example.net"]
        assert conv.domains == ["first.example.com", "second.example.net"]

    def test_from_dict_duplicate_snis_deduplicated(self):
        conv = Conversation.from_dict(_layer(sni=["dup.example.com", "dup.example.com"]))

        assert conv.snis == ["dup.example.com"]

    def test_from_dict_http_and_sni_same_domain_is_deduplicated(self):
        conv = Conversation.from_dict(
            _layer(
                protocols="eth:ethertype:ip:tcp:http",
                dport="80",
                http_host="example.com",
                sni="example.com",
            )
        )

        assert conv.domains == ["example.com"]

    def test_from_dict_http_and_sni_different_domains_both_kept(self):
        conv = Conversation.from_dict(
            _layer(
                protocols="eth:ethertype:ip:tcp:http",
                dport="80",
                http_host="cdn.example.com",
                sni="front-domain.example.net",
            )
        )

        assert conv.domains == ["cdn.example.com", "front-domain.example.net"]


class TestConversationUpdate:
    def test_update_keeps_sni_from_first_packet(self):
        conv = Conversation.from_dict(_layer(sni="first.example.com"))

        conv.update(_layer(protocols="eth:ethertype:ip:tcp"))

        assert conv.snis == ["first.example.com"]

    def test_update_sets_sni_from_later_packet(self):
        conv = Conversation.from_dict(_layer(protocols="eth:ethertype:ip:tcp"))

        conv.update(_layer(sni="later.example.com"))

        assert conv.snis == ["later.example.com"]

    def test_update_accumulates_distinct_snis_across_packets(self):
        conv = Conversation.from_dict(_layer(sni="first.example.com"))

        conv.update(_layer(sni="second.example.net"))

        assert conv.snis == ["first.example.com", "second.example.net"]
        assert conv.domains == ["first.example.com", "second.example.net"]

    def test_update_ignores_repeated_sni(self):
        conv = Conversation.from_dict(_layer(sni="first.example.com"))

        conv.update(_layer(sni="first.example.com"))

        assert conv.snis == ["first.example.com"]


class TestConversationUris:
    def test_uris_empty_for_tls_only_conversation_with_sni(self):
        conv = Conversation.from_dict(_layer(sni="sni.example.com"))

        assert list(conv.uris) == []


DATA_DIR = pathlib.Path(__file__).parent / "data"
WEBSOCKET_CAPTURES = [
    pytest.param("websocket.pcap", "ws://127.0.0.1:8765/chat", False, id="plain"),
    pytest.param("websocket-tls.pcapng", "wss://127.0.0.1:8766/chat", True, id="tls"),
]
WEBSOCKET_MESSAGES = {
    b"hello websocket",
    b"\x00\x01binary-payload\xff",
    b"fragment-one|fragment-two|fragment-three",
    b"\x01\x02frag-\x03\x04bin-\xfe\xff",
}


class TestConversationWebsocket:
    @pytest.mark.parametrize(
        "layers, port, scheme",
        [
            ("eth:ethertype:ip:tcp", "8765", "ws"),
            ("eth:ethertype:ip:tcp:tls", "8766", "wss"),
        ],
    )
    def test_upgrade_then_frame_gives_websocket_uri(self, layers, port, scheme):
        conv = Conversation.from_dict(
            _layer(
                protocols=f"{layers}:http",
                dport=port,
                http_host=f"example.com:{port}",
                http_uri="/chat",
            )
        )
        conv.update(_layer(protocols=f"{layers}:http:websocket:data", dport=port))

        assert conv.protocol == "websocket"
        assert list(conv.uris) == [f"{scheme}://example.com:{port}/chat"]

    def test_tls_on_non_standard_port_gives_https(self):
        conv = Conversation.from_dict(
            _layer(
                protocols="eth:ethertype:ip:tcp:tls:http",
                dport="8443",
                http_host="example.com",
                http_uri="/",
            )
        )

        assert list(conv.uris) == ["https://example.com/"]


class TestExtractorWebsocket:
    @pytest.mark.parametrize("name, uri, tls", WEBSOCKET_CAPTURES)
    def test_conversation_detected_with_uri(self, name, uri, tls):
        extractor = Extractor(str(DATA_DIR / name))
        extractor.extract()

        (conv,) = extractor.conversations
        assert conv.protocol == "websocket"
        assert conv.tls is tls
        assert list(conv.uris) == [uri]

    @pytest.mark.parametrize("name, uri, tls", WEBSOCKET_CAPTURES)
    def test_messages_extracted_unmasked_reassembled_and_deduplicated(self, name, uri, tls):
        extractor = Extractor(str(DATA_DIR / name))

        contents = [pathlib.Path(p).read_bytes() for p in extractor.get_websocket_messages()]

        assert sorted(contents) == sorted(WEBSOCKET_MESSAGES)

    @pytest.mark.parametrize("name, uri, tls", WEBSOCKET_CAPTURES)
    def test_skipped_stream_yields_no_messages(self, name, uri, tls):
        extractor = Extractor(str(DATA_DIR / name))

        assert list(extractor.get_websocket_messages(skip_streams=[0])) == []

    @pytest.mark.parametrize("name, uri, tls", WEBSOCKET_CAPTURES)
    def test_stream_contains_messages(self, name, uri, tls):
        extractor = Extractor(str(DATA_DIR / name))
        extractor.extract()
        (conv,) = extractor.conversations

        stream = pathlib.Path(extractor.extract_stream(conv)).read_text(errors="replace")

        assert "hello websocket" in stream


class TestConversationRequests:
    def test_repeated_request_is_stored_once(self):
        conv = Conversation.from_dict(
            _layer(protocols="eth:ethertype:ip:tcp:http", dport="80", http_host="a.com")
        )
        for _ in range(3):
            conv.update(
                _layer(protocols="eth:ethertype:ip:tcp:http", dport="80", http_host="a.com")
            )
        conv.update(
            _layer(
                protocols="eth:ethertype:ip:tcp:http",
                dport="80",
                http_host="a.com",
                http_uri="/other",
            )
        )

        assert list(conv.uris) == ["http://a.com/", "http://a.com/other"]
        assert conv.domains == ["a.com"]


def _fake_tshark(tmp_path, script: str) -> str:
    path = tmp_path / "tshark"
    path.write_text(f"#!/bin/sh\n{script}\n")
    path.chmod(0o755)
    return str(path)


class TestExtractorStream:
    def _extractor(self, tmp_path, script, timeout=20):
        extractor = Extractor("/nonexistent.pcap", timeout=timeout)
        extractor.tshark_path = _fake_tshark(tmp_path, script)
        return extractor

    def test_yields_lines(self, tmp_path):
        extractor = self._extractor(tmp_path, "printf 'a\\nb\\n'")

        assert list(extractor.stream([])) == ["a\n", "b\n"]

    def test_unsupported_format_raises_after_output(self, tmp_path):
        extractor = self._extractor(
            tmp_path,
            f'echo "x {UNSUPPORTED_CAPTURE_FORMAT_MSG}" >&2; exit 2',
        )

        with pytest.raises(UnsupportedCaptureFile):
            list(extractor.stream([]))

    def test_other_error_raises_runtime_error(self, tmp_path):
        extractor = self._extractor(tmp_path, "echo out; exit 3")

        with pytest.raises(RuntimeError):
            list(extractor.stream([]))

    def test_timeout_raises_without_yielding_truncated_line(self, tmp_path):
        extractor = self._extractor(tmp_path, "printf 'one\\npart'; sleep 10", timeout=1)
        seen = []

        with pytest.raises(subprocess.TimeoutExpired):
            for line in extractor.stream([]):
                seen.append(line)

        assert seen == ["one\n"]

    def test_abandoned_stream_kills_tshark(self, tmp_path):
        extractor = self._extractor(tmp_path, "echo one; sleep 30", timeout=60)
        lines = extractor.stream([])

        assert next(lines) == "one\n"
        lines.close()


class TestExtractorExecute:
    def test_unrecognized_format_raises_unsupported_capture_file(self, mocker):
        extractor = Extractor("/not-a-pcap")
        mocker.patch(
            "service.extractor.subprocess.run",
            return_value=mocker.Mock(
                returncode=2,
                stderr='tshark: The file "/not-a-pcap" isn\'t a capture file in a format '
                "TShark understands.\n",
                stdout="",
            ),
        )

        with pytest.raises(UnsupportedCaptureFile):
            extractor.execute(["-T", "ek"])

    def test_other_tshark_error_raises_runtime_error(self, mocker):
        extractor = Extractor("/not-a-pcap")
        mocker.patch(
            "service.extractor.subprocess.run",
            return_value=mocker.Mock(returncode=1, stderr="some other failure", stdout=""),
        )

        with pytest.raises(RuntimeError):
            extractor.execute(["-T", "ek"])


class TestExtractorGetIocs:
    def test_get_iocs_includes_sni_only_domain(self):
        extractor = Extractor("/nonexistent.pcap")
        conv = Conversation.from_dict(_layer(sni="sni-only.example.com", dst="1.2.3.4"))
        extractor._conversations[("tcp", conv.stream_id)] = conv

        ips, domains, uris = extractor.get_iocs()

        assert ips == {"1.2.3.4"}
        assert domains == {"sni-only.example.com"}
        assert uris == set()

    def test_get_iocs_includes_dns_domains(self):
        extractor = Extractor("/nonexistent.pcap")
        extractor._parse_conversation_line(json.dumps(_dns_layer("a.example.com")))

        ips, domains, uris = extractor.get_iocs()

        assert (ips, domains, uris) == (set(), {"a.example.com"}, set())


class TestExtractorDns:
    def test_dns_names_collected_and_deduplicated(self):
        extractor = Extractor("/nonexistent.pcap")
        for name in ["a.example.com", "b.example.com", "a.example.com"]:
            extractor._parse_conversation_line(json.dumps(_dns_layer(name)))

        assert extractor.dns_domains == ["a.example.com", "b.example.com"]
        assert list(extractor.conversations) == []


class TestExtractorDnsResponses:
    @pytest.fixture
    def extractor(self):
        return Extractor("/nonexistent.pcap")

    def _feed(self, extractor, **layers):
        extractor._parse_conversation_line(json.dumps({"layers": layers}))

    @pytest.mark.parametrize("query_flag, response_flag", [("False", "True"), ("0", "1")])
    def test_response_answers_attached_to_query(self, extractor, query_flag, response_flag):
        base = {"dns_qry_name": ["example.com"], "dns_qry_type": ["1"]}
        self._feed(extractor, **base, dns_flags_response=[query_flag])
        self._feed(
            extractor,
            **base,
            dns_flags_response=[response_flag],
            dns_a=["1.1.1.1", "2.2.2.2", "1.1.1.1"],
        )

        (query,) = extractor.dns_queries
        assert (query.record_type, list(query.ips)) == ("A", ["1.1.1.1", "2.2.2.2"])

    def test_cname_answer_stored_as_domain(self, extractor):
        self._feed(
            extractor,
            dns_qry_name=["www.example.com"],
            dns_qry_type=["5"],
            dns_flags_response=["True"],
            dns_cname=["example.com"],
        )

        assert list(extractor.dns_queries[0].domains) == ["example.com"]

    @pytest.mark.parametrize("query_flag", ["False", "0"])
    def test_query_without_response_has_no_answers(self, extractor, query_flag):
        self._feed(
            extractor, dns_qry_name=["a.com"], dns_qry_type=["16"], dns_flags_response=[query_flag]
        )

        assert extractor.dns_queries[0].answered is False

    def test_unknown_record_type_named_by_code(self, extractor):
        self._feed(extractor, dns_qry_name=["a.com"], dns_qry_type=["99"])

        assert extractor.dns_queries[0].record_type == "TYPE99"

    def test_real_capture_with_multiple_record_types(self):
        extractor = Extractor(str(pathlib.Path(__file__).parent / "data" / "dns-record-types.pcap"))
        extractor.extract()

        types = {(q.record_type, q.name) for q in extractor.dns_queries}
        assert {("MX", "gmail.com"), ("CNAME", "www.github.com"), ("TXT", "example.com")} <= types


def _stats_text(tcp_first: bool) -> list[str]:
    width = 50
    header = [
        " " * width + "|       <-      | |       ->      | |     Total     |",
        " " * width + "| Frames  Bytes | | Frames  Bytes | | Frames  Bytes |",
    ]

    def block(title, pair):
        row = f"{pair:<{width}}" + "   5 5000 bytes     6 3000 bytes     11 8000 bytes"
        return [title, "Filter:<No Filter>", *header, row, "=" * 20]

    ip_block = block("IPv4 Conversations", "10.0.0.1 <-> 1.2.3.4")
    tcp_block = block("TCP Conversations", "10.0.0.1:40000 <-> 1.2.3.4:443")
    tcp_block[-2] = tcp_block[-2].replace("5000", "2000").replace("3000", "1000")
    blocks = [tcp_block, ip_block] if tcp_first else [ip_block, tcp_block]
    lines = []
    for b in blocks:
        lines += ["=" * 20] + b
    return lines


class TestExtractorStats:
    @pytest.mark.parametrize("tcp_first", [True, False])
    def test_parses_ip_and_tcp_blocks_in_any_order(self, tcp_first):
        extractor = Extractor("/nonexistent.pcap")
        lines = iter(_stats_text(tcp_first)[1:])

        extractor._parse_conversation_stats(lines)

        assert [(s.bytes_received, s.bytes_sent) for s in extractor.stats] == [(5000, 3000)]
        assert [(s.src_port, s.dst_port) for s in extractor._tcp_stats] == [(40000, 443)]

    @pytest.mark.parametrize(
        "excluded, expected_sent",
        [([], 3000), ([0], 2000), ([99], 3000)],
    )
    def test_stats_excluding_subtracts_stream_bytes(self, excluded, expected_sent):
        extractor = Extractor("/nonexistent.pcap")
        extractor._parse_conversation_stats(iter(_stats_text(True)[1:]))
        conv = Conversation.from_dict(_layer(tcp_stream=0, dst="1.2.3.4"))
        extractor._conversations[("tcp", conv.stream_id)] = conv

        result = extractor.stats_excluding(excluded)

        assert result[0].bytes_sent == expected_sent
        assert extractor.stats[0].bytes_sent == 3000

    def test_stats_excluding_handles_reversed_stream_orientation(self):
        extractor = Extractor("/nonexistent.pcap")
        extractor._parse_conversation_stats(iter(_stats_text(True)[1:]))
        conv = Conversation.from_dict(
            _layer(tcp_stream=0, src="1.2.3.4", sport="443", dst="10.0.0.1", dport="40000")
        )
        extractor._conversations[("tcp", conv.stream_id)] = conv

        result = extractor.stats_excluding([0])

        assert (result[0].bytes_sent, result[0].bytes_received) == (2000, 3000)

    def test_stats_excluding_clamps_at_zero(self):
        extractor = Extractor("/nonexistent.pcap")
        extractor._parse_conversation_stats(iter(_stats_text(True)[1:]))
        extractor.stats[0].bytes_sent = 500
        conv = Conversation.from_dict(_layer(tcp_stream=0, dst="1.2.3.4"))
        extractor._conversations[("tcp", conv.stream_id)] = conv

        assert extractor.stats_excluding([0])[0].bytes_sent == 0


class TestExtractorIgnoredFilter:
    @pytest.mark.parametrize(
        "ignore_ips, expected",
        [
            ([], "(tcp or dns)"),
            (
                [ipaddress.ip_address("192.168.0.1")],
                "(tcp or dns) and ip.addr not in {192.168.0.1}",
            ),
        ],
    )
    def test_display_filter_has_no_dangling_operator(self, mocker, ignore_ips, expected):
        extractor = Extractor("/nonexistent.pcap", ignore_ips=ignore_ips)
        mock_stream = mocker.patch.object(extractor, "stream", return_value=iter([]))

        extractor.extract()

        command = mock_stream.call_args.args[0]
        assert command[command.index("-Y") + 1] == expected

    def test_get_files_without_filters_omits_display_filter(self, mocker):
        extractor = Extractor("/nonexistent.pcap")
        mock_execute = mocker.patch.object(extractor, "execute", return_value="")

        list(extractor.get_files())

        assert "-R" not in mock_execute.call_args.args[0]


def _reference_stats_excluding(extractor, stream_ids):
    stats = [replace(stat) for stat in extractor._stats]
    for stream_id in stream_ids:
        conv = extractor._conversations.get(("tcp", stream_id))
        if not conv:
            continue
        endpoints = {(conv.src_ip, conv.src_port), (conv.dst_ip, conv.dst_port)}
        tcp_stat = next(
            (
                t
                for t in extractor._tcp_stats
                if {(t.src_ip, t.src_port), (t.dst_ip, t.dst_port)} == endpoints
            ),
            None,
        )
        if not tcp_stat:
            continue
        for stat in stats:
            if (stat.src_ip, stat.dst_ip) == (tcp_stat.src_ip, tcp_stat.dst_ip):
                sent, received = tcp_stat.bytes_sent, tcp_stat.bytes_received
            elif (stat.src_ip, stat.dst_ip) == (tcp_stat.dst_ip, tcp_stat.src_ip):
                sent, received = tcp_stat.bytes_received, tcp_stat.bytes_sent
            else:
                continue
            stat.bytes_sent = max(0, stat.bytes_sent - sent)
            stat.bytes_received = max(0, stat.bytes_received - received)
            break
    return stats


class TestExtractorStatsExcludingEquivalence:
    @pytest.mark.parametrize("seed", range(20))
    def test_matches_straightforward_implementation(self, seed):
        rng = random.Random(seed)
        ips = [ipaddress.ip_address(f"10.0.0.{i}") for i in range(1, 5)]
        extractor = Extractor("/nonexistent.pcap")
        for _ in range(rng.randint(1, 8)):
            src, dst = rng.sample(ips, 2)
            extractor._stats.append(
                ConversationStat(src, dst, rng.randint(0, 5000), rng.randint(0, 5000))
            )
        for stream_id in range(rng.randint(1, 12)):
            src, dst = rng.sample(ips, 2)
            sport, dport = rng.choice([40000, 40001]), rng.choice([80, 443])
            extractor._conversations[("tcp", stream_id)] = Conversation(
                src, dst, sport, dport, stream_id=stream_id
            )
            extractor._tcp_stats.append(
                ConversationStat(
                    rng.choice([src, dst]),
                    rng.choice([src, dst, ips[0]]),
                    rng.randint(0, 3000),
                    rng.randint(0, 3000),
                    rng.choice([sport, dport]),
                    rng.choice([sport, dport]),
                )
            )
        excluded = [rng.randint(0, 14) for _ in range(rng.randint(0, 10))]

        assert extractor.stats_excluding(excluded) == _reference_stats_excluding(
            extractor, excluded
        )
