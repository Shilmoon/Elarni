"""The Windows VPN acceptance check's ports stay its own between two cases."""
import socket
import unittest
import unittest.mock

import windows_ports

# netsh's reply in English and in Russian.
ENGLISH = '\nProtocol tcp Dynamic Port Range\n---------------------------------\nStart Port      : 49152\nNumber of Ports : 16384\n\n'
RUSSIAN = '\nДиапазон динамических портов протокола tcp\n---------------------------------\nНачальный порт  : 1024\nЧисло портов    : 13977\n\n'


class WindowsPorts(unittest.TestCase):
    def test_reads_the_dynamic_range(self):
        self.assertEqual(windows_ports.dynamic_range(ENGLISH), range(49152, 65536))
        self.assertEqual(windows_ports.dynamic_range(RUSSIAN), range(1024, 15001))

    def test_picks_no_port_windows_hands_out_or_reserves(self):
        dynamic = [range(49152, 65536), range(1024, 48000)]
        for _ in range(50):
            self.assertIn(windows_ports.lasting_port(dynamic), range(48000, 49152))

    def test_looks_further_when_an_own_dynamic_range_takes_the_usual_ports(self):
        for start in (32000, 10000):
            self.assertIn(windows_ports.lasting_port([range(start, 65536), range(49152, 65536)]), range(1024, start))

    def test_takes_a_free_port_where_the_dynamic_range_leaves_none(self):
        everything = [range(1024, 65535), range(49152, 65536)]
        self.assertIn(windows_ports.lasting_port(everything), range(32000, 49152))
        with socket.socket() as holder:
            holder.bind(('127.0.0.1', 0))
            with self.assertRaises(RuntimeError):
                windows_ports.lasting_port(everything, [holder.getsockname()[1]])

    def test_skips_a_port_that_is_taken_for_tcp_or_udp(self):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, kind) as holder:
                holder.bind(('127.0.0.1', 0))
                taken = holder.getsockname()[1]
                with self.assertRaises(RuntimeError):
                    windows_ports.lasting_port([], [taken])

    def test_gives_a_port_once(self):
        port = windows_ports.lasting_port([])
        with self.assertRaises(RuntimeError):
            windows_ports.lasting_port([], [port])

    def test_reports_the_ports_of_a_core_that_did_not_start_or_switch(self):
        config = '{"inbounds": [{"protocol": "tun"}, {"protocol": "socks", "port": 40000}]}'
        with unittest.mock.patch.object(windows_ports, 'port_report', 'port {}'.format):
            for error in ('vpn_core_failed_10013', 'vpn_core_failed'):
                self.assertEqual(windows_ports.start_report(error, config), 'port 40000')
            self.assertEqual(windows_ports.start_report('vpn_reload_restart', config), '')


if __name__ == '__main__':
    unittest.main()
