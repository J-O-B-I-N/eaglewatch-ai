import json
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import psutil

from monitoring import port_monitor
from security import anomaly_detector
from security.anomaly_detector import (
    detect_network_anomalies,
    detect_process_anomalies,
)


def endpoint(protocol, address, port, process="demo", **extra):
    return {
        "protocol": protocol,
        "local_address": address,
        "port": port,
        "status": "LISTEN" if protocol == "TCP" else "BOUND",
        "pid": 100,
        "process": process,
        **extra,
    }


def tcp(address, port=8080, process="demo", **extra):
    return endpoint("TCP", address, port, process, **extra)


def udp(address, port=161, process="demo", remote_connected=False):
    return endpoint(
        "UDP", address, port, process, remote_connected=remote_connected
    )


class NetworkDetectionTestCase(unittest.TestCase):
    def setUp(self):
        # Keep results independent of the test machine's kernel settings.
        patcher = patch.object(
            anomaly_detector,
            "get_ephemeral_port_range",
            return_value=(32768, 60999),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def single_alert(self, *ports):
        alerts = detect_network_anomalies(list(ports))
        self.assertEqual(len(alerts), 1, alerts)
        return alerts[0]


class TcpExposureTests(NetworkDetectionTestCase):
    def test_ipv4_wildcard_keeps_existing_alert_fields(self):
        alert = self.single_alert(tcp("0.0.0.0", 22, "sshd"))
        self.assertEqual(alert["type"], "NETWORK_EXPOSURE")
        self.assertEqual(alert["severity"], "WARNING")
        self.assertEqual(alert["port"], 22)
        self.assertEqual(alert["process"], "sshd")
        self.assertTrue(alert["message"].startswith(
            "TCP service is listening on all IPv4 interfaces. "
            "Review whether this exposure is necessary."
        ))

    def test_ipv6_wildcard(self):
        alert = self.single_alert(tcp("::"))
        self.assertEqual(alert["severity"], "WARNING")
        self.assertIn("listening on all IPv6 interfaces", alert["message"])

    def test_specific_non_loopback_addresses(self):
        for address in (
            "192.168.1.20", "10.0.2.15", "172.16.0.5",
            "fd00::20", "fe80::1%eth0", "::ffff:192.168.1.20",
        ):
            with self.subTest(address=address):
                alert = self.single_alert(tcp(address))
                self.assertIn(
                    "a specific non-loopback address", alert["message"]
                )
                self.assertNotIn("all IPv", alert["message"])

    def test_ipv4_mapped_wildcard_means_all_ipv4_interfaces(self):
        alert = self.single_alert(tcp("::ffff:0.0.0.0"))
        self.assertEqual(alert["severity"], "WARNING")
        self.assertIn("listening on all IPv4 interfaces", alert["message"])
        self.assertNotIn("IPv6", alert["message"])

    def test_tcp_in_ephemeral_range_still_alerts(self):
        self.single_alert(tcp("0.0.0.0", 45000))

    def test_loopback_is_ignored(self):
        for address in (
            "127.0.0.1", "127.0.0.53", "::1", "::ffff:127.0.0.1",
        ):
            with self.subTest(address=address):
                self.assertEqual(detect_network_anomalies([tcp(address)]), [])

    def test_invalid_addresses_are_ignored(self):
        for address in ("", "not-an-address", None):
            with self.subTest(address=address):
                self.assertEqual(detect_network_anomalies([tcp(address)]), [])

    def test_no_endpoints(self):
        self.assertEqual(detect_network_anomalies([]), [])


class UdpExposureTests(NetworkDetectionTestCase):
    def test_unconnected_udp_is_informational(self):
        cases = {
            "0.0.0.0": "all IPv4 interfaces",
            "::": "all IPv6 interfaces",
            "192.168.1.20": "a specific non-loopback address",
        }
        for address, location in cases.items():
            with self.subTest(address=address):
                alert = self.single_alert(udp(address))
                self.assertEqual(alert["type"], "NETWORK_EXPOSURE")
                self.assertEqual(alert["protocol"], "UDP")
                self.assertEqual(alert["severity"], "INFO")
                self.assertIn(f"bound on {location}", alert["message"])
                self.assertNotIn("is listening", alert["message"])

    def test_connected_udp_client_is_ignored(self):
        self.assertEqual(
            detect_network_anomalies([udp("10.0.2.15", 123, remote_connected=True)]),
            [],
        )

    def test_dhcp_clients_are_ignored(self):
        for address, port in (
            ("10.0.2.15", 68), ("0.0.0.0", 68), ("fe80::1%eth0", 546),
        ):
            for connected in (True, False):
                with self.subTest(address=address, connected=connected):
                    self.assertEqual(
                        detect_network_anomalies([
                            udp(address, port, "Unknown", connected)
                        ]),
                        [],
                    )

    def test_dhcp_server_is_not_mistaken_for_a_client(self):
        self.single_alert(udp("0.0.0.0", 67, "dnsmasq"))

    def test_ephemeral_range_boundaries(self):
        for port, expected in ((32767, 1), (32768, 0), (60999, 0), (61000, 1)):
            with self.subTest(port=port):
                self.assertEqual(
                    len(detect_network_anomalies([udp("0.0.0.0", port)])),
                    expected,
                )

    def test_loopback_is_ignored(self):
        for address in ("127.0.0.1", "::1"):
            with self.subTest(address=address):
                self.assertEqual(detect_network_anomalies([udp(address)]), [])


class DeduplicationTests(NetworkDetectionTestCase):
    def test_same_service_on_several_addresses_alerts_once(self):
        alert = self.single_alert(
            tcp("::", 80, "nginx"),
            tcp("0.0.0.0", 80, "nginx"),
            tcp("0.0.0.0", 80, "nginx"),
        )
        self.assertIn(
            "all IPv4 interfaces and all IPv6 interfaces", alert["message"]
        )

    def test_loopback_binding_does_not_hide_exposed_binding(self):
        self.single_alert(tcp("127.0.0.1", 80), tcp("192.168.1.20", 80))

    def test_unknown_processes_on_one_port_share_an_alert(self):
        """Known limitation: unidentified owners cannot be told apart."""
        alert = self.single_alert(
            tcp("0.0.0.0", 80, "Unknown"),
            tcp("192.168.1.20", 80, "Unknown"),
        )
        self.assertEqual(alert["process"], "Unknown")
        self.assertIn(
            "all IPv4 interfaces and a specific non-loopback address",
            alert["message"],
        )

    def test_unknown_processes_stay_separate_by_port_and_protocol(self):
        alerts = detect_network_anomalies([
            tcp("0.0.0.0", 53, "Unknown"),
            udp("0.0.0.0", 53, "Unknown"),
            tcp("0.0.0.0", 80, "Unknown"),
        ])
        self.assertEqual(len(alerts), 3)

    def test_different_services_stay_separate(self):
        alerts = detect_network_anomalies([
            tcp("0.0.0.0", 53, "dnsmasq"),
            udp("0.0.0.0", 53, "dnsmasq"),
            tcp("0.0.0.0", 80, "dnsmasq"),
            tcp("192.168.1.20", 53, "other"),
        ])
        self.assertEqual(len(alerts), 4)


class WordingTests(NetworkDetectionTestCase):
    def test_alerts_never_claim_external_access(self):
        alerts = detect_network_anomalies([tcp("0.0.0.0"), udp("::")])
        self.assertEqual(len(alerts), 2)
        for alert in alerts:
            self.assertIn(
                "External accessibility has not been confirmed.",
                alert["message"],
            )
            self.assertNotIn("internet", alert["message"].lower())


class OlderReportTests(NetworkDetectionTestCase):
    def test_tcp_detection_works_without_new_field(self):
        port = tcp("0.0.0.0")
        self.assertNotIn("remote_connected", port)
        self.single_alert(port)

    def test_udp_without_usable_field_is_not_guessed(self):
        self.assertEqual(
            detect_network_anomalies([endpoint("UDP", "0.0.0.0", 161)]), []
        )
        self.assertEqual(
            detect_network_anomalies([udp("0.0.0.0", remote_connected=None)]),
            [],
        )


class EphemeralRangeTests(unittest.TestCase):
    def read_range(self, **behaviour):
        with patch.object(anomaly_detector, "EPHEMERAL_RANGE_FILE") as file:
            file.read_text.configure_mock(**behaviour)
            return anomaly_detector.get_ephemeral_port_range()

    def test_reads_system_range(self):
        self.assertEqual(
            self.read_range(return_value="20000\t30000\n"), (20000, 30000)
        )

    def test_falls_back_to_default(self):
        for behaviour in (
            {"side_effect": OSError}, {"return_value": "unexpected"},
        ):
            with self.subTest(behaviour=behaviour):
                self.assertEqual(
                    self.read_range(**behaviour), (32768, 60999)
                )


class ProcessDetectionTests(unittest.TestCase):
    def test_existing_process_thresholds_are_unchanged(self):
        def process(cpu, memory):
            return {
                "name": "demo", "pid": 1,
                "cpu_percent": cpu, "memory_mb": memory,
            }

        self.assertEqual(detect_process_anomalies([process(80, 1024)]), [])
        self.assertEqual(
            [a["type"] for a in detect_process_anomalies([process(81, 1025)])],
            ["HIGH_CPU", "HIGH_MEMORY"],
        )


class PortMonitorTests(unittest.TestCase):
    def scan(self, *connections):
        with patch.object(
            port_monitor.psutil, "net_connections", return_value=connections
        ):
            return port_monitor.scan_ports()

    @staticmethod
    def connection(kind, local, remote, status):
        return SimpleNamespace(
            type=kind, status=status, pid=None,
            laddr=SimpleNamespace(ip=local[0], port=local[1]),
            raddr=SimpleNamespace(ip=remote[0], port=remote[1]) if remote else (),
        )

    def test_records_connection_state_but_not_remote_address(self):
        results = self.scan(
            self.connection(
                socket.SOCK_DGRAM, ("10.0.2.15", 68), ("10.0.2.2", 67),
                psutil.CONN_NONE,
            ),
            self.connection(
                socket.SOCK_DGRAM, ("0.0.0.0", 161), None, psutil.CONN_NONE
            ),
        )
        self.assertEqual(
            [item["remote_connected"] for item in results], [True, False]
        )
        self.assertNotIn("10.0.2.2", json.dumps(results).replace("10.0.2.15", ""))
        for item in results:
            self.assertEqual(set(item), {
                "protocol", "local_address", "port", "status", "pid",
                "process", "remote_connected",
            })

    def test_tcp_listen_and_udp_bound_remain_distinct(self):
        results = self.scan(
            self.connection(
                socket.SOCK_STREAM, ("0.0.0.0", 22), None, psutil.CONN_LISTEN
            ),
            self.connection(
                socket.SOCK_STREAM, ("10.0.2.15", 50000), ("192.0.2.1", 443),
                psutil.CONN_ESTABLISHED,
            ),
            self.connection(
                socket.SOCK_DGRAM, ("0.0.0.0", 161), None, psutil.CONN_NONE
            ),
        )
        self.assertEqual(
            [(item["protocol"], item["status"]) for item in results],
            [("TCP", "LISTEN"), ("UDP", "BOUND")],
        )


if __name__ == "__main__":
    unittest.main()
