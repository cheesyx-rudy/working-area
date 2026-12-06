import base64
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mix_parser as mix


class MixParserTests(unittest.TestCase):
    def test_text_uri_keeps_full_location_fragment(self):
        uri = "vless://11111111-1111-1111-1111-111111111111@node.example:443?security=tls&sni=node.example#🇦🇱 Албания test"
        records = mix._extract_records(uri + "\n")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][1], "🇦🇱 Албания test")
        self.assertEqual(records[0][0]["protocol"], "vless")

    def test_base64_source(self):
        uri = "trojan://secret@node.example:443?sni=node.example#🇺🇸 США"
        encoded = base64.b64encode(uri.encode()).decode()
        records = mix._extract_records(encoded)
        self.assertEqual(len(records), 1)
        self.assertEqual(mix._country(records[0][1]), "США")

    def test_country_flag_name_and_tld(self):
        self.assertEqual(mix._country("🇳🇬 Nigeria"), "Нигерия")
        self.assertEqual(mix._country("Россия | project"), "Россия")
        self.assertEqual(mix._country("node", "gateway.de"), "Германия")

    def test_vmess(self):
        payload = {"v":"2", "ps":"🇺🇦 Украина", "add":"ua.example", "port":"443", "id":"11111111-1111-1111-1111-111111111111", "aid":"0", "net":"ws", "host":"cdn.example", "path":"/ws", "tls":"tls"}
        encoded = base64.b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        out, label, host = mix._parse_uri("vmess://" + encoded)
        self.assertEqual(out["protocol"], "vmess")
        self.assertEqual(out["streamSettings"]["network"], "ws")
        self.assertEqual(label, "🇺🇦 Украина")
        self.assertEqual(host, "ua.example")

    def test_xray_json_profile(self):
        source = [{"remarks":"🇫🇮 Финляндия | test", "outbounds":[
            {"tag":"proxy-1", "protocol":"vless", "settings":{"vnext":[{"address":"fi.example","port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}, "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"fi.example"}}},
            {"tag":"direct", "protocol":"freedom", "settings":{}}
        ]}]
        records = mix._records_from_object(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(mix._country(records[0][1], records[0][2]), "Финляндия")

    def test_mihomo_yaml_proxy(self):
        source = """proxies:\n  - name: 🇩🇪 Германия\n    type: vless\n    server: de.example\n    port: 443\n    uuid: 11111111-1111-1111-1111-111111111111\n    tls: true\n"""
        records = mix._extract_records(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0][0]["protocol"], "vless")
        self.assertEqual(mix._country(records[0][1]), "Германия")

    def test_profile_shell_and_tagging(self):
        template = {"outbounds":[{"tag":"direct","protocol":"freedom","settings":{}},{"tag":"block","protocol":"blackhole"}], "burstObservatory":{"pingConfig":{},"subjectSelector":[]}, "routing":{"balancers":[{"tag":"balancer","selector":["proxy"],"strategy":{"type":"leastPing"}}]}}
        uri = "vless://11111111-1111-1111-1111-111111111111@node.example:443?security=tls&sni=node.example#🇺🇸 США"
        record = mix._parse_uri(uri)
        profile = mix._profile(template, "Автовыбор | vlessforu", [record[0]])
        self.assertEqual(profile["remarks"], "Автовыбор | vlessforu")
        self.assertEqual(profile["outbounds"][0]["tag"], "proxy-1")
        self.assertEqual(profile["outbounds"][1]["tag"], "direct")

    def test_sourcet_txt_parser_groups_multiple_urls(self):
        text = """# project one
[vlessforu]
https://example.com/one
https://example.com/two

[happcluchi]
https://example.org/sub

[vlessforu]
https://example.com/three
"""
        sources = mix._parse_source_text(text)
        self.assertEqual([x["name"] for x in sources], ["vlessforu", "happcluchi"])
        self.assertEqual(sources[0]["urls"], [
            "https://example.com/one",
            "https://example.com/two",
            "https://example.com/three",
        ])

    def test_sourcet_txt_requires_project_header(self):
        with self.assertRaisesRegex(ValueError, "project name"):
            mix._parse_source_text("https://example.com/sub")

    def test_sourcet_txt_rejects_malformed_lines(self):
        with self.assertRaisesRegex(ValueError, "full http"):
            mix._parse_source_text("[project]\nnot-a-url")


if __name__ == "__main__":
    unittest.main()
