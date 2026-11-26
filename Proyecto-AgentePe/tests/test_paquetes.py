"""El sensor interpreta paquetes reales de Scapy y los entrega al motor."""

import pytest

scapy = pytest.importorskip('scapy.all')
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether

from sensor.sensor import Sensor


def real(paquete):
    """Reconstruye el paquete desde sus bytes, como lo entrega una captura."""
    return Ether(bytes(paquete))


@pytest.fixture
def sensor(monkeypatch):
    s = Sensor('127.0.0.1', 1, token='ficticio', huella='00')
    llamadas = []
    for nombre in ('analizar_mac', 'analizar_arp', 'analizar_tcp_syn', 'analizar_syn_flood', 'registrar_synack',
                   'analizar_tcp_sigiloso', 'completar_handshake', 'analizar_udp', 'analizar_dhcp', 'analizar_dns',
                   'analizar_icmp_eco'):
        monkeypatch.setattr(s.motor, nombre, lambda *a, n=nombre: llamadas.append((n, a)))
    return s, llamadas


def _nombres(llamadas):
    return [n for n, _ in llamadas if n != 'analizar_mac']


def test_banderas_tcp(sensor):
    s, llamadas = sensor
    for flags in ('S', 'SA', '', 'F', 'FPU', 'A', 'PA', 'FA', 'R'):
        s.procesar_paquete(real(Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=4000, dport=80, flags=flags)))
    assert _nombres(llamadas) == ['analizar_tcp_syn', 'analizar_syn_flood', 'registrar_synack',
                                  'analizar_tcp_sigiloso', 'analizar_tcp_sigiloso', 'analizar_tcp_sigiloso',
                                  'completar_handshake', 'completar_handshake']
    tecnicas = [a[3] for n, a in llamadas if n == 'analizar_tcp_sigiloso']
    assert tecnicas == ['NULL', 'FIN', 'Xmas']


def test_udp_dns_dhcp_icmp_ipv6_y_arp(sensor):
    s, llamadas = sensor
    s.procesar_paquete(real(Ether() / IP(src='10.0.0.1', dst='8.8.8.8') / UDP(sport=5353, dport=53) /
                       DNS(rd=1, qd=DNSQR(qname='abc.ejemplo.com', qtype='TXT'))))
    s.procesar_paquete(real(Ether(src='66:66:66:00:00:66') / IP(src='10.0.0.66', dst='255.255.255.255') / UDP(sport=67, dport=68) /
                       BOOTP(op=2) / DHCP(options=[('message-type', 'offer'), ('server_id', '10.0.0.66'), 'end'])))
    s.procesar_paquete(real(Ether() / IP(src='10.0.0.1', dst='10.0.0.9') / ICMP(type=8)))
    s.procesar_paquete(real(Ether() / IP(src='10.0.0.1', dst='10.0.0.9') / ICMP(type=0)))
    s.procesar_paquete(real(Ether() / IPv6(src='fe80::1', dst='fe80::2') / ICMPv6EchoRequest()))
    s.procesar_paquete(real(Ether() / IPv6(src='fe80::1', dst='fe80::2') / TCP(dport=22, flags='S')))
    s.procesar_paquete(real(Ether() / ARP(op=2, psrc='10.0.0.1', hwsrc='aa:bb:cc:dd:ee:ff')))
    dns = next(a for n, a in llamadas if n == 'analizar_dns')
    dhcp = next(a for n, a in llamadas if n == 'analizar_dhcp')
    assert dns == ('10.0.0.1', 'abc.ejemplo.com.', 'TXT')
    assert dhcp == ('10.0.0.66', '66:66:66:00:00:66', 'OFFER')
    assert [a for n, a in llamadas if n == 'analizar_icmp_eco'] == [('10.0.0.1', '10.0.0.9'), ('fe80::1', 'fe80::2')]
    assert ('analizar_tcp_syn', ('fe80::1', 'fe80::2', 22)) in llamadas
    assert ('analizar_arp', ('10.0.0.1', 'aa:bb:cc:dd:ee:ff')) in llamadas
    assert sum(n == 'analizar_mac' for n, _ in llamadas) == 7


def test_demo_genera_todos_los_tipos(monkeypatch):
    from sensor.detection_engine import TIPOS_ATAQUE
    s = Sensor('127.0.0.1', 1, token='ficticio', huella='00')
    monkeypatch.setattr(s.detener, 'wait', lambda segundos: False)
    s.demo_simulada()
    assert {a['tipo'] for a in s.cola} == set(TIPOS_ATAQUE)
    assert all(a['severidad'] == TIPOS_ATAQUE[a['tipo']] for a in s.cola)
