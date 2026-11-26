"""Safe outbound transport with injected resolver/transport: nothing here touches the network."""
import json
import socket
import unittest

from sentinel.foundation.errors import ApiError
from sentinel.foundation.outbound import OutboundClient, ResponseTooLarge, address_problem
from tests.support import AppEnv, FakeResolver, FakeTransport

PUBLIC = "93.184.216.34"


class AddressTests(unittest.TestCase):
    def test_address_classes(self):
        cases = {
            PUBLIC: None, "2606:4700::1111": None,
            "127.0.0.1": "loopback_address", "::1": "loopback_address",
            "10.1.2.3": "private_address", "192.168.0.1": "private_address", "172.16.5.4": "private_address",
            "fd00::1": "private_address", "100.64.1.1": "private_address",
            "169.254.169.254": "link_local_address", "fe80::1": "link_local_address",
            "224.0.0.1": "multicast_address", "ff02::1": "multicast_address",
            "0.0.0.0": "unspecified_address", "::": "unspecified_address",
            "240.0.0.1": "private_address", "192.0.2.1": "private_address",  # both in ipaddress' non-global tables
            "::ffff:127.0.0.1": "loopback_address", "::ffff:10.0.0.1": "private_address",
            "2002:0a00:0001::1": "private_address",  # 6to4 embedding 10.0.0.1
            "64:ff9b::a9fe:a9fe": "link_local_address",  # NAT64 embedding 169.254.169.254
            "not-an-ip": "invalid_address",
        }
        for ip, want in cases.items():
            with self.subTest(ip=ip):
                self.assertEqual(address_problem(ip), want)


class OutboundTests(unittest.TestCase):
    def setUp(self):
        self.resolver = FakeResolver({"api.example.com": [PUBLIC], "other.example.com": [PUBLIC],
                                      "internal.example.com": ["10.0.0.5"], "mixed.example.com": [PUBLIC, "127.0.0.1"],
                                      "mapped.example.com": ["::ffff:192.168.1.1"]})
        self.transport = FakeTransport()
        self.env = AppEnv(serve=False, resolver=self.resolver, transport=self.transport).__enter__()
        self.ctx = self.env.ctx
        self.out = self.ctx.outbound

    def tearDown(self):
        self.env.__exit__(None, None, None)

    def enable(self):
        self.ctx.settings.set("network.outbound_enabled", True)

    def blocked(self, url, reason, **kw):
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", url, purpose="test", **kw)
        self.assertEqual(cm.exception.code, "outbound_blocked", cm.exception.message)
        self.assertEqual(cm.exception.details["reason"], reason)

    def test_disabled_by_default(self):
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/x", purpose="test")
        self.assertEqual(cm.exception.code, "feature_unavailable")
        self.assertEqual(self.resolver.calls, [])
        self.assertEqual(self.transport.sent, [])
        self.assertFalse(self.ctx.features.snapshot()["network.outbound"]["enabled"])

    def test_success_pins_validated_ip_and_audits_without_query(self):
        self.enable()
        self.transport.responses = [(200, {"content-type": "application/json"}, b'{"ok":true}')]
        r = self.out.request("GET", "https://api.example.com/v1/files/abc?apikey=SECRET123&x=1", purpose="intel.lookup",
                             headers={"Authorization": "Bearer SECRET-TOKEN-VALUE"})
        self.assertEqual((r.status, r.body), (200, b'{"ok":true}'))
        req = self.transport.sent[0]
        self.assertEqual((req.ip, req.host, req.port, req.scheme), (PUBLIC, "api.example.com", 443, "https"))
        self.assertEqual(req.headers["Host"], "api.example.com")
        items, _ = self.ctx.audit.list(category="outbound")
        self.assertEqual(len(items), 1)
        d = items[0]["details"]
        self.assertEqual((d["purpose"], d["host"], d["path"], d["status"], d["bytes_received"]),
                         ("intel.lookup", "api.example.com", "/v1/files/abc", 200, 11))
        dump = str(self.ctx.db.query("SELECT * FROM audit"))
        self.assertNotIn("SECRET", dump)
        self.assertNotIn("apikey", dump)

    def test_policy_rejections(self):
        self.enable()
        self.blocked("http://api.example.com/", "non_https")
        self.blocked("ftp://api.example.com/", "non_https")
        self.blocked("https://127.0.0.1/", "loopback_address")
        self.blocked("https://[::1]/", "loopback_address")
        self.blocked("https://169.254.169.254/latest/meta-data", "link_local_address")
        self.blocked("https://internal.example.com/", "private_address")
        self.blocked("https://mapped.example.com/", "private_address")
        self.blocked("https://mixed.example.com/", "loopback_address")  # any bad address rejects the host
        self.blocked("https://nxdomain.example.com/", "resolution_failed")
        self.blocked("https://user:pw@api.example.com/", "credentials_in_url")
        self.blocked("https://localhost/", "resolution_failed")
        self.assertEqual(self.transport.sent, [])
        outcomes = [i["outcome"] for i in self.ctx.audit.list(category="outbound", limit=200)[0]]
        self.assertIn("blocked:private_address", outcomes)

    def test_rebinding_uses_pinned_address(self):
        """A resolver that answers public first and private later cannot redirect the connection."""
        self.enable()
        self.resolver.table["rebind.example.com"] = [[PUBLIC], ["127.0.0.1"]]
        self.out.request("GET", "https://rebind.example.com/", purpose="test")
        self.assertEqual(self.transport.sent[0].ip, PUBLIC)
        self.assertEqual(len(self.resolver.calls), 1)  # resolved once, connection pinned to the validated IP
        self.blocked("https://rebind.example.com/", "loopback_address")  # next request re-resolves and is rejected

    def test_redirects_revalidated_and_capped(self):
        self.enable()
        self.transport.responses = [(302, {"location": "https://internal.example.com/x"}, b"")]
        self.blocked("https://api.example.com/", "private_address")
        self.transport.responses = [(302, {"location": "http://other.example.com/x"}, b"")]
        self.blocked("https://api.example.com/", "non_https")
        self.transport.responses = [(301, {"location": "/a"}, b"")] * 4
        self.blocked("https://api.example.com/", "redirect_limit", max_redirects=3)
        self.transport.sent.clear()
        self.transport.responses = [(307, {"location": "https://other.example.com/b"}, b"")]
        with self.assertRaises(ApiError) as cm:
            self.out.request("POST", "https://api.example.com/a", purpose="test", body=b"{}")
        self.assertEqual(cm.exception.details["reason"], "cross_host_redirect_with_body")
        self.assertEqual(len(self.transport.sent), 1)  # the body never reached the second host
        self.transport.sent.clear()
        self.transport.responses = [(302, {"location": "https://other.example.com/b"}, b""), (200, {}, b"done")]
        r = self.out.request("GET", "https://api.example.com/a", purpose="test",
                             headers={"Authorization": "Bearer abcdefgh123", "Key": "k1", "Auth-Key": "k2", "Accept": "application/json"})
        self.assertEqual((r.status, r.body, r.url), (200, b"done", "https://other.example.com/b"))
        second = self.transport.sent[1]
        self.assertEqual((second.method, second.host), ("GET", "other.example.com"))
        self.assertEqual({k for k in second.headers if k != "Host"}, {"Accept"})  # only allowlisted headers follow

    def test_other_port_is_another_origin_and_site_local_ipv6_blocked(self):
        self.enable()
        self.transport.responses = [(307, {"location": "https://api.example.com:8443/b"}, b"")]
        with self.assertRaises(ApiError) as cm:
            self.out.request("POST", "https://api.example.com/a", purpose="test", body=b"{}",
                             headers={"Authorization": "Bearer abcdefgh123"})
        self.assertEqual(cm.exception.details["reason"], "cross_host_redirect_with_body")
        self.assertEqual(len(self.transport.sent), 1)
        self.transport.sent.clear()
        self.transport.responses = [(302, {"location": "https://api.example.com:8443/b"}, b""), (200, {}, b"ok")]
        self.out.request("GET", "https://api.example.com/a", purpose="test",
                         headers={"Authorization": "Bearer abcdefgh123", "Accept": "application/json"})
        second = self.transport.sent[1]
        self.assertEqual((second.port, {k for k in second.headers if k != "Host"}), (8443, {"Accept"}))
        self.assertEqual(address_problem("fec0::1"), "private_address")
        self.blocked("https://[fec0::1]/", "private_address")

    def test_invalid_header_is_typed_and_never_echoed(self):
        self.enable()
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="test", headers={"Authorization": "Bearer SECRET-1\r\nX: 1"})
        self.assertEqual((cm.exception.code, cm.exception.details), ("upstream_error", {"error": "invalid_header", "header": "Authorization"}))
        self.assertEqual(self.transport.sent, [])
        self.transport.responses = [ValueError("Invalid header value b'Bearer SECRET-2'")]  # as http.client reports it
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="test", headers={"Authorization": "Bearer SECRET-2"})
        self.assertEqual(cm.exception.code, "upstream_error")
        self.assertNotIn("SECRET", cm.exception.message + json.dumps(cm.exception.to_dict()))

    def test_size_and_time_caps(self):
        self.enable()
        self.transport.responses = [(200, {}, b"x" * 101)]
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="test", max_bytes=100)
        self.assertEqual(cm.exception.code, "payload_too_large")
        self.transport.responses = [ResponseTooLarge()]
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="test")
        self.assertEqual(cm.exception.code, "payload_too_large")
        self.transport.responses = [socket.timeout()]
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="test")
        self.assertEqual(cm.exception.code, "upstream_timeout")
        self.transport.responses = [ConnectionResetError()]
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="test")
        self.assertEqual(cm.exception.code, "upstream_error")

    def test_configured_local_only_for_registered_loopback(self):
        self.enable()
        self.blocked("http://127.0.0.1:11434/api/chat", "local_endpoint_not_configured", policy="configured_local")
        with self.assertRaises(ValueError):
            self.out.allow_local_endpoint("http://192.168.1.10:11434")
        self.out.allow_local_endpoint("http://127.0.0.1:11434")
        self.out.request("POST", "http://127.0.0.1:11434/api/chat", purpose="ai.local", policy="configured_local", body=b"{}")
        self.assertEqual((self.transport.sent[-1].ip, self.transport.sent[-1].scheme), ("127.0.0.1", "http"))
        self.blocked("http://127.0.0.1:11434/api/chat", "non_https")  # the public policy still refuses it
        self.blocked("http://127.0.0.1:8765/api/live", "local_endpoint_not_configured", policy="configured_local")
        self.out.allow_local_endpoint("http://localhost:1234")
        self.out.request("GET", "http://localhost:1234/v1/models", purpose="ai.local", policy="configured_local")
        self.assertEqual(self.transport.sent[-1].ip, "127.0.0.1")
        self.assertEqual(self.resolver.calls, [])  # localhost is never resolved through DNS
        self.ctx.settings.set("network.outbound_enabled", False)  # loopback providers are not internet egress
        self.out.request("GET", "http://localhost:1234/v1/models", purpose="ai.local", policy="configured_local")
        with self.assertRaises(ApiError) as cm:
            self.out.request("GET", "https://api.example.com/", purpose="test")
        self.assertEqual(cm.exception.code, "feature_unavailable")
        reserved = OutboundClient(self.ctx.settings, self.ctx.audit, reserved_local_ports=(8765,))
        with self.assertRaises(ValueError):
            reserved.allow_local_endpoint("http://127.0.0.1:8765")


if __name__ == "__main__":
    unittest.main()
