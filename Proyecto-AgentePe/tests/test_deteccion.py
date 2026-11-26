import statistics
import pytest
from sensor.detection_engine import MotorDeteccion


@pytest.fixture
def motor(monkeypatch):
    reloj = [100.0]
    monkeypatch.setattr('sensor.detection_engine.time.monotonic', lambda: reloj[0])
    alertas = []
    return MotorDeteccion(lambda *a: alertas.append(a)), alertas, reloj


def test_escaneo_umbral_y_debajo(motor):
    m, alertas, _ = motor
    for puerto in range(1, 20):
        m.analizar_tcp_syn('a', 'b', puerto)
    assert not alertas
    m.analizar_tcp_syn('a', 'b', 19)
    assert not alertas
    m.analizar_tcp_syn('a', 'b', 20)
    assert [(a[0], a[4]) for a in alertas] == [('Escaneo de puertos', 'ALTA')]


def test_escaneo_fuera_ventana(motor):
    m, alertas, reloj = motor
    for puerto in range(1, 20):
        m.analizar_tcp_syn('a', 'b', puerto)
    reloj[0] += 10.1
    m.analizar_tcp_syn('a', 'b', 20)
    assert not alertas


def test_arp_cambio_y_sin_cambio(motor):
    m, alertas, _ = motor
    m.analizar_arp('a', 'AA:BB:CC:DD:EE:01')
    m.analizar_arp('a', 'aa:bb:cc:dd:ee:01')
    assert not alertas
    m.analizar_arp('a', 'aa:bb:cc:dd:ee:02')
    assert [(a[0], a[4]) for a in alertas] == [('ARP Spoofing', 'ALTA')]


def test_syn_umbral_y_destino(motor):
    m, alertas, _ = motor
    for i in range(99):
        m.analizar_syn_flood(str(i), 'destino')
    m.analizar_syn_flood('otro', 'distinto')
    assert not alertas
    m.analizar_syn_flood('ultimo', 'destino')
    assert [(a[0], a[4]) for a in alertas] == [('SYN Flood', 'CRITICA')]


def test_syn_fuera_segundo(motor):
    m, alertas, reloj = motor
    for _ in range(99):
        m.analizar_syn_flood('a', 'b')
    reloj[0] += 1
    m.analizar_syn_flood('a', 'b')
    assert not alertas


def test_anomalia_muestras_y_limite_estricto(motor):
    m, alertas, _ = motor
    m.muestras_trafico.extend([10, 12, 10, 12, 10, 12, 10])
    m._evaluar_anomalia(1000)
    assert not alertas
    m.muestras_trafico.append(12)
    limite = statistics.mean(m.muestras_trafico) + 3 * statistics.stdev(m.muestras_trafico)
    m._evaluar_anomalia(limite - 0.1)
    m._evaluar_anomalia(limite)
    assert not alertas
    m._evaluar_anomalia(limite + 0.1)
    assert [(a[0], a[4]) for a in alertas] == [('Anomalia estadistica', 'MEDIA')]


def test_anomalia_historia_sin_muestra_actual(motor):
    m, alertas, _ = motor
    for _ in range(8):
        m.registrar_paquete_para_anomalia(10)
    assert not alertas
    m.registrar_paquete_para_anomalia(11)
    assert alertas[0][0] == 'Anomalia estadistica'


def test_malware_pertenencia_diccionario(motor):
    m, alertas, _ = motor
    m.analizar_tcp_syn('a', 'b', 31336)
    assert not alertas
    m.analizar_tcp_syn('a', 'b', 31337)
    assert [(a[0], a[4]) for a in alertas] == [('Trafico a puerto de malware', 'CRITICA')]


def test_antirruido_tres_segundos(motor):
    m, alertas, reloj = motor
    m.analizar_tcp_syn('a', 'b', 31337)
    reloj[0] += 2.999
    m.analizar_tcp_syn('a', 'b', 31337)
    assert len(alertas) == 1
    reloj[0] = 103
    m.analizar_tcp_syn('a', 'b', 31337)
    assert len(alertas) == 2


def test_aplicar_parametros(motor):
    m, alertas, _ = motor
    m.aplicar_parametros({'UMBRAL_PUERTOS': '2', 'UMBRAL_SYN': 2, 'VENTANA_ESCANEO': 5, 'MIN_MUESTRAS': 3, 'SIGMA_ANOMALIA': 1.5})
    m.analizar_tcp_syn('a', 'b', 1)
    assert not alertas
    m.analizar_tcp_syn('a', 'b', 2)
    assert len(alertas) == 1 and m.MIN_MUESTRAS == 3 and m.SIGMA_ANOMALIA == 1.5
    with pytest.raises(ValueError):
        m.aplicar_parametros({'UMBRAL_SYN': 0})
    assert m.UMBRAL_SYN == 2


def test_tablas_acotadas_con_origenes_falsificados(motor):
    m, alertas, _ = motor
    m.MAX_ENTRADAS = 50
    for i in range(1000):
        origen = f'10.{i // 256}.{i % 256}.1'
        m.analizar_tcp_syn(origen, 'servidor', 80)
        m.analizar_syn_flood(origen, f'destino-{i}')
        m.analizar_arp(origen, f'00:00:00:00:{i // 256:02x}:{i % 256:02x}')
    assert len(m.intentos_puertos) <= 50
    assert len(m.syn_por_destino) <= 50
    assert len(m.mapa_arp) <= 50
    assert len(m.ultima_alerta) <= 50


def test_limpieza_de_entradas_vencidas(motor):
    m, _, reloj = motor
    for i in range(30):
        m.analizar_tcp_syn(f'origen-{i}', 'b', 22)
        m.analizar_syn_flood(f'origen-{i}', f'destino-{i}')
    reloj[0] += m.VENTANA_ESCANEO + 2
    m.analizar_tcp_syn('nuevo', 'b', 22)
    assert list(m.intentos_puertos) == [('nuevo', 'b')]
    assert not m.syn_por_destino


def test_limite_conserva_la_deteccion(motor):
    m, alertas, _ = motor
    m.MAX_ENTRADAS = 5
    for puerto in range(1, 21):
        m.analizar_tcp_syn('atacante', 'victima', puerto)
    assert [a[0] for a in alertas] == ['Escaneo de puertos']


def _tipos(alertas):
    return [a[0] for a in alertas]


def test_syn_flood_con_handshakes_completos_no_alerta(motor):
    m, alertas, _ = motor
    for i in range(150):
        m.analizar_syn_flood('cliente', '10.0.0.5', 40000 + i, 443)
        m.registrar_synack('10.0.0.5')
        m.completar_handshake('cliente', '10.0.0.5', 40000 + i, 443)
    assert not alertas


def test_syn_flood_semiabiertas_alerta_con_detalle(motor):
    m, alertas, _ = motor
    for i in range(100):
        m.analizar_syn_flood(f'203.0.113.{i}', '10.0.0.5', 50000 + i, 80)
        m.registrar_synack('10.0.0.5')
    assert _tipos(alertas) == ['SYN Flood']
    assert 'sin completar el handshake (100%)' in alertas[0][3] and '99 SYN-ACK' in alertas[0][3]


def test_syn_flood_respeta_la_proporcion(motor):
    m, alertas, _ = motor
    m.aplicar_parametros({'PROPORCION_SEMIABIERTAS': 0.5})
    for i in range(100):
        m.analizar_syn_flood('c', 'srv', 1000 + i, 80)
        if i % 2:
            m.completar_handshake('c', 'srv', 1000 + i, 80)
    assert _tipos(alertas) == ['SYN Flood']


def test_escaneo_sigiloso_null_fin_xmas(motor):
    m, alertas, _ = motor
    for puerto, tecnica in zip(range(1, 5), ('NULL', 'FIN', 'Xmas', 'NULL')):
        m.analizar_tcp_sigiloso('a', 'b', puerto, tecnica)
    assert not alertas
    m.analizar_tcp_sigiloso('a', 'b', 5, 'FIN')
    assert _tipos(alertas) == ['Escaneo sigiloso'] and 'FIN, NULL, Xmas' in alertas[0][3]


def test_escaneo_horizontal_solo_red_interna(motor):
    m, alertas, _ = motor
    for i in range(30):
        m.analizar_tcp_syn('192.168.1.5', f'8.8.{i}.8', 443)
    assert not alertas
    for i in range(15):
        m.analizar_tcp_syn('192.168.1.5', f'192.168.1.{100 + i}', 445)
    assert _tipos(alertas) == ['Escaneo horizontal'] and 'puerto 445' in alertas[0][3]


def test_udp_flood_y_escaneo_udp(motor):
    m, alertas, _ = motor
    for i in range(999):
        m.analizar_udp('x', 'victima', 40000, 9999)
    assert not alertas
    m.analizar_udp('x', 'victima', 40000, 9999)
    assert _tipos(alertas) == ['UDP Flood']
    for puerto in range(1, 21):
        m.analizar_udp('escaner', 'equipo', 53000, puerto)
    assert _tipos(alertas)[-1] == 'Escaneo UDP'


def test_respuestas_de_servicios_no_son_escaneo_udp(motor):
    m, alertas, _ = motor
    for puerto in range(50000, 50100):
        m.analizar_udp('8.8.8.8', 'cliente', 53, puerto)
    assert not alertas


def test_icmp_flood_y_ping_sweep(motor):
    m, alertas, _ = motor
    for _ in range(100):
        m.analizar_icmp_eco('a', 'victima')
    assert _tipos(alertas) == ['ICMP Flood']
    for i in range(15):
        m.analizar_icmp_eco('b', f'192.168.1.{i}')
    assert _tipos(alertas)[-1] == 'Ping Sweep'


def test_dhcp_aprende_el_primero_y_alerta_el_segundo(motor):
    m, alertas, _ = motor
    m.analizar_dhcp('192.168.1.1', 'AA:BB:CC:00:00:01', 'OFFER')
    m.analizar_dhcp('192.168.1.1', 'AA:BB:CC:00:00:01', 'ACK')
    assert not alertas
    m.analizar_dhcp('192.168.1.66', '66:66:66:00:00:66', 'OFFER')
    assert _tipos(alertas) == ['DHCP Spoofing'] and '192.168.1.66' in alertas[0][3]


def test_dhcp_lista_autorizada(monkeypatch):
    monkeypatch.setattr('sensor.detection_engine.time.monotonic', lambda: 100.0)
    alertas = []
    m = MotorDeteccion(lambda *a: alertas.append(a), servidores_dhcp=['192.168.1.1'])
    m.analizar_dhcp('192.168.1.2', 'aa:aa:aa:aa:aa:aa', 'OFFER')
    assert _tipos(alertas) == ['DHCP Spoofing']


def test_mac_flooding_tras_aprendizaje(motor):
    m, alertas, reloj = motor
    for i in range(60):
        m.analizar_mac(f'02:00:00:00:00:{i:02x}')
    assert not alertas
    reloj[0] += 31
    for i in range(50):
        m.analizar_mac(f'02:00:00:00:01:{i:02x}')
    assert _tipos(alertas) == ['MAC Flooding']


def test_mac_multicast_y_repetidas_se_ignoran(motor):
    m, alertas, reloj = motor
    reloj[0] += 31
    for _ in range(100):
        m.analizar_mac('02:00:00:00:00:01')
        m.analizar_mac('01:00:5e:00:00:01')
    assert not alertas and len(m.macs_conocidas) == 1


def test_dns_tunneling(motor):
    m, alertas, _ = motor
    import secrets
    for _ in range(9):
        m.analizar_dns('pc', f'{secrets.token_hex(24)}.exfil.com.', 'A')
    assert not alertas
    m.analizar_dns('pc', f'{secrets.token_hex(24)}.exfil.com.', 'A')
    assert _tipos(alertas) == ['DNS Tunneling'] and alertas[0][2] == 'exfil.com'


def test_dns_normal_no_alerta(motor):
    m, alertas, _ = motor
    for nombre in ['www.google.com', 'mail.ucsm.edu.pe', 'cdn.jsdelivr.net', 'login.microsoftonline.com'] * 20:
        m.analizar_dns('pc', nombre, 'A')
    assert not alertas


def test_parametros_nuevos_validados(motor):
    m, _, _ = motor
    with pytest.raises(ValueError, match='entre 0 y 1'):
        m.aplicar_parametros({'PROPORCION_SEMIABIERTAS': 1.5})
    with pytest.raises(ValueError, match='entero'):
        m.aplicar_parametros({'UMBRAL_UDP': 10.5})
    m.aplicar_parametros({'PROPORCION_SEMIABIERTAS': '0.6', 'UMBRAL_DNS': '4'})
    assert m.PROPORCION_SEMIABIERTAS == 0.6 and m.UMBRAL_DNS == 4
