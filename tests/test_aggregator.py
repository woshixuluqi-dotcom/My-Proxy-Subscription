import base64
import json
import unittest

import yaml
import aggregator


class ParserTests(unittest.TestCase):
    def test_vless_reality_roundtrip_and_clash(self):
        uri=("vless://11111111-2222-4333-8444-555555555555@example.com:443?"
             "encryption=none&security=reality&pbk=PUBKEY123&sid=abcd&fp=chrome"
             "&type=tcp&flow=xtls-rprx-vision&sni=www.example.com&alpn=h2%2Chttp%2F1.1#Reality")
        n=aggregator.parse_uri(uri)
        self.assertEqual(n["security"],"reality")
        self.assertEqual(n["reality-opts"]["public-key"],"PUBKEY123")
        again=aggregator.parse_uri(aggregator.make_uri(n))
        self.assertEqual(again["security"],"reality")
        self.assertEqual(again["reality-opts"]["short-id"],"abcd")
        clash=aggregator.to_clash(n)
        self.assertEqual(clash["reality-opts"]["public-key"],"PUBKEY123")
        self.assertEqual(clash["client-fingerprint"],"chrome")
        self.assertEqual(clash["alpn"],["h2","http/1.1"])

    def test_vmess_preserves_transport_fields(self):
        obj={"v":"2","ps":"vmess-test","add":"example.com","port":"443",
             "id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto",
             "net":"ws","type":"none","tls":"tls","host":"cdn.example.com",
             "path":"/ws","sni":"cdn.example.com","fp":"chrome","skip-cert-verify":True}
        uri="vmess://"+base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
        n=aggregator.parse_uri(uri)
        again=aggregator.parse_uri(aggregator.make_uri(n))
        self.assertEqual(again["network"],"ws")
        self.assertEqual(again["host"],"cdn.example.com")
        self.assertTrue(again["insecure"])
        clash=aggregator.to_clash(n)
        self.assertEqual(clash["ws-opts"]["path"],"/ws")
        self.assertTrue(clash["skip-cert-verify"])

    def test_shadowsocks_sip002(self):
        auth=base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:password123").decode().rstrip("=")
        n=aggregator.parse_uri("ss://"+auth+"@ss.example.com:8388#SS")
        self.assertEqual(n["cipher"],"chacha20-ietf-poly1305")
        self.assertEqual(n["password"],"password123")
        self.assertEqual(aggregator.parse_uri(aggregator.make_uri(n))["password"],"password123")

    def test_trojan_grpc(self):
        uri="trojan://secret@example.com:443?security=tls&type=grpc&serviceName=proxy#Trojan"
        n=aggregator.parse_uri(uri)
        self.assertEqual(n["params"]["serviceName"],"proxy")
        self.assertEqual(aggregator.to_clash(n)["grpc-opts"]["grpc-service-name"],"proxy")

    def test_fingerprint_ignores_display_name(self):
        a=aggregator.parse_uri("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&type=tcp#one")
        b=aggregator.parse_uri("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&type=tcp#two")
        self.assertEqual(aggregator.fingerprint(a),aggregator.fingerprint(b))

    def test_vmess_generated_from_clash_source(self):
        doc={"proxies":[{"name":"vmess-yaml","type":"vmess","server":"example.com","port":443,
             "uuid":"11111111-2222-4333-8444-555555555555","alterId":0,"cipher":"auto",
             "tls":True,"network":"ws","ws-opts":{"path":"/ws","headers":{"Host":"cdn.example.com"}}}]}
        n=aggregator.parse_clash(yaml.safe_dump(doc))[0]
        uri=aggregator.make_uri(n)
        parsed=aggregator.parse_uri(uri)
        self.assertEqual(parsed["server"],"example.com")
        self.assertEqual(parsed["network"],"ws")
        self.assertEqual(parsed["host"],"cdn.example.com")

    def test_ipv6_uri_is_bracketed_on_export(self):
        n={"type":"vless","name":"IPv6","server":"2001:db8::1","port":443,
           "uuid":"11111111-2222-4333-8444-555555555555","network":"tcp","security":"tls",
           "tls":True,"params":{"security":"tls","type":"tcp"}}
        uri=aggregator.make_uri(n)
        self.assertIn("@[2001:db8::1]:443",uri)
        parsed=aggregator.parse_uri(uri)
        self.assertEqual(parsed["server"],"2001:db8::1")

    def test_clash_yaml_roundtrip(self):
        n=aggregator.parse_uri("vless://11111111-2222-4333-8444-555555555555@example.com:443?security=tls&type=ws&host=cdn.example.com&path=%2Fws#WS")
        doc={"proxies":[aggregator.to_clash(n)]}
        parsed=aggregator.parse_clash(yaml.safe_dump(doc))
        self.assertEqual(parsed[0]["path"],"/ws")
        self.assertEqual(parsed[0]["host"],"cdn.example.com")


if __name__=="__main__":
    unittest.main()
