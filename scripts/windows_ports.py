"""The loopback ports of the Windows VPN acceptance check.

It closes a port and opens it again in every case, for minutes. Meanwhile Windows can reserve a port of its
dynamic range (its NAT for Hyper-V and Docker takes blocks of 100; GitHub's machines have some) or give it
to another program, and the core's start then fails with vpn_core_failed_10013. Neither reaches the ports below.
"""
import json
import random
import re
import socket
import subprocess

# Below Windows' default dynamic range, above the ports the Dart and Go tests pick; the others only where
# an own dynamic range takes all of these.
CANDIDATES = (range(32000, 49152), range(1024, 65536))
_given = set()


def netsh(*arguments):
    return subprocess.run(['netsh.exe', 'int', 'ipv4', 'show', *arguments], capture_output=True, text=True, errors='replace', timeout=20).stdout


def dynamic_range(text):
    """The ports of netsh's `show dynamicport` reply, whatever its language."""
    start, count = (int(value) for value in re.findall(r':\s*(\d+)', text)[:2])
    return range(start, start + count)


def bind_error(kind, port):
    with socket.socket(socket.AF_INET, kind) as listener:
        try:
            listener.bind(('127.0.0.1', port))
        except OSError as error:
            return error
    return None


def lasting_port(dynamic=None, *candidates):
    """A port free for TCP and UDP, one that Windows does not hand out or reserve by itself if any; another one each time."""
    if dynamic is None:
        dynamic = [dynamic_range(netsh('dynamicport', protocol)) for protocol in ('tcp', 'udp')]
    for ports in candidates or CANDIDATES:
        ports = [port for port in ports if port not in _given and not any(port in taken for taken in dynamic)]
        random.shuffle(ports)
        for port in ports:
            if not bind_error(socket.SOCK_STREAM, port) and not bind_error(socket.SOCK_DGRAM, port):
                _given.add(port)
                return port
    if any(dynamic):  # They can cover every port, as 1024-65534 does; then a free one is the best there is.
        return lasting_port([], *candidates)
    raise RuntimeError('No free port')


def port_report(port):
    """What keeps the port from a core that could not start: a reserved range, a socket, or nothing any more."""
    sockets = subprocess.run(['netstat.exe', '-ano'], capture_output=True, text=True, errors='replace', timeout=20).stdout
    return '\n'.join([f'port {port}: TCP bind {bind_error(socket.SOCK_STREAM, port) or "works"}',
                      *(line.strip() for line in sockets.splitlines() if re.search(rf':{port}\s', line)),
                      netsh('dynamicport', 'tcp').strip(), netsh('excludedportrange', 'protocol=tcp').strip()])


def start_report(error, config):
    """What keeps the ports of a core that could not start; empty for any other failure. A failed switch names no number."""
    if not error.startswith('vpn_core_failed'):
        return ''
    return '\n'.join(port_report(inbound['port']) for inbound in json.loads(config)['inbounds'] if inbound.get('port'))
