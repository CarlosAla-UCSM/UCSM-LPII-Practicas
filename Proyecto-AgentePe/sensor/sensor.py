"""Sensor de captura pasiva, cola en memoria y canal cifrado autenticado."""

import argparse
import hmac
import json
import socket
import sys
import threading
import time
from collections import deque
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import config
from crypto import hybrid_crypto as hc
from sensor.detection_engine import APRENDIZAJE_MAC, TECNICAS_SIGILOSAS, TIPOS_ATAQUE, MotorDeteccion

enviar_con_longitud = hc.enviar_con_longitud
recibir_con_longitud = hc.recibir_con_longitud
_recv_exacto = hc._recv_exacto


class ErrorSeguridad(Exception):
    """Un fallo de identidad no se resuelve reintentando a ciegas."""


def listar_interfaces():
    from scapy.all import conf
    print(f"{'Nombre (usar en --iface)':<26} {'IPv4':<16} {'MAC':<18} Descripción")
    for iface in conf.ifaces.values():
        if iface.is_valid():
            print(f"{iface.name:<26} {iface.ip or '-':<16} {iface.mac or '-':<18} {iface.description}")


class Sensor:
    def __init__(self, ip_servidor, puerto, token=None, huella=None, confiar_primera_vez=False):
        self.ip_servidor = ip_servidor
        self.confiar_primera_vez = confiar_primera_vez
        self.puerto = puerto
        self.token = config.TOKEN_SENSOR if token is None else token
        self.huella = config.HUELLA_SERVIDOR if huella is None else huella
        self.sock = None
        self.clave_aes = None
        self.motor = MotorDeteccion(self.on_alerta, servidores_dhcp=config.DHCP_AUTORIZADOS)
        self.cola = deque(maxlen=1000)
        self.condicion = threading.Condition()
        self.detener = threading.Event()
        self.conectado = threading.Event()
        self.desconectado = threading.Event()
        self.hilo = None
        self.receptor = None
        self.error_fatal = None
        self.secuencia = 0
        self.confirmada = 0
        self._paquetes = 0
        self._contador_lock = threading.Lock()

    def _enviar(self, mensaje):
        enviar_con_longitud(self.sock, hc.cifrar_gcm(self.clave_aes, json.dumps(mensaje, ensure_ascii=False).encode('utf-8')))

    def _leer(self):
        paquete = recibir_con_longitud(self.sock)
        if paquete is None:
            raise ConnectionError('El servidor cerró la conexión.')
        mensaje = json.loads(hc.descifrar_gcm(self.clave_aes, paquete))
        if not isinstance(mensaje, dict):
            raise ValueError('Mensaje inválido.')
        return mensaje

    def conectar(self):
        """Un intento completo de handshake, identidad y registro."""
        if not self.token.strip():
            raise ErrorSeguridad('[!] AGENTE_TOKEN_SENSOR no puede estar vacío.')
        sock = socket.create_connection((self.ip_servidor, self.puerto), timeout=5)
        self.sock = sock
        try:
            publica = hc.importar_clave_publica(recibir_con_longitud(sock))
            reto = recibir_con_longitud(sock)
            if reto is None or len(reto) != 16:
                raise ValueError('Reto del servidor inválido.')
            recibida = hc.huella_clave_publica(publica)
            normalizar = lambda valor: ''.join(valor.lower().replace(':', '').split())
            if self.huella:
                if not hmac.compare_digest(normalizar(self.huella).encode(), normalizar(recibida).encode()):
                    raise ErrorSeguridad('[!] Huella del servidor no coincide: posible ataque de intermediario')
            elif self.confiar_primera_vez:
                print('[!] ADVERTENCIA: identidad del servidor sin verificar (--confiar-primera-vez). Copie esta huella a AGENTE_HUELLA_SERVIDOR tras comprobarla por un canal confiable:')
                print(f'    {recibida}')
            else:
                raise ErrorSeguridad('[!] Falta AGENTE_HUELLA_SERVIDOR: no se enviará el token a un servidor sin verificar.\n'
                                     f'    Huella recibida: {recibida}\n'
                                     '    Compárela con la que muestra el servidor al iniciar y cópiela en .env, '
                                     'o use --confiar-primera-vez solo en un laboratorio aislado.')
            self.clave_aes = hc.generar_clave_aes()
            enviar_con_longitud(sock, hc.cifrar_clave_sesion(publica, self.clave_aes))
            self.secuencia = 1
            self.confirmada = 0
            self._enviar({'tipo_msg': 'registro', 'token': self.token, 'reto': reto.hex(),
                          'sensor_id': socket.gethostname(), 'secuencia': self.secuencia})
            respuesta = self._leer()
            if respuesta.get('tipo_msg') == 'rechazado':
                raise ErrorSeguridad('[!] Sensor rechazado: token inválido. Revise AGENTE_TOKEN_SENSOR.')
            if respuesta.get('tipo_msg') != 'parametros':
                raise ValueError('Respuesta de registro inválida.')
            self.motor.aplicar_parametros(respuesta['valores'])
            print(f"[+] Parámetros recibidos: {respuesta['valores']}")
            sock.settimeout(None)
            self.desconectado.clear()
            self.conectado.set()
            print(f'[+] Sensor autenticado y conectado a {self.ip_servidor}:{self.puerto}. RSA-2048 + AES-256-GCM.')
        except BaseException:
            self._cerrar_conexion()
            raise

    def iniciar(self):
        if self.hilo and self.hilo.is_alive():
            return
        self.hilo = threading.Thread(target=self._gestionar_conexion, name='canal-sensor', daemon=True)
        self.hilo.start()

    def _recibir(self):
        try:
            while not self.detener.is_set():
                mensaje = self._leer()
                if mensaje.get('tipo_msg') == 'parametros':
                    self.motor.aplicar_parametros(mensaje['valores'])
                    print(f"[+] Parámetros recibidos: {mensaje['valores']}")
                elif mensaje.get('tipo_msg') == 'confirmacion':
                    secuencia = mensaje.get('secuencia')
                    if type(secuencia) is not int or secuencia != self.secuencia:
                        raise ValueError('Confirmación inválida.')
                    with self.condicion:
                        self.confirmada = secuencia
                        self.condicion.notify_all()
                else:
                    raise ValueError('Mensaje del servidor inválido.')
        except Exception:
            pass
        finally:
            self.desconectado.set()
            self.conectado.clear()
            with self.condicion:
                self.condicion.notify_all()

    def _gestionar_conexion(self):
        espera = 2
        intento = 0
        while not self.detener.is_set():
            intento += 1
            print(f'[*] Intento de conexión {intento} a {self.ip_servidor}:{self.puerto}...')
            try:
                self.conectar()
                espera = 2
                self.receptor = threading.Thread(target=self._recibir, name='receptor-parametros', daemon=True)
                self.receptor.start()
                while not self.detener.is_set() and not self.desconectado.is_set():
                    with self.condicion:
                        if not self.cola:
                            self.condicion.wait(timeout=0.25)
                            continue
                        alerta = self.cola[0]
                        self.secuencia += 1
                        secuencia = self.secuencia
                    self._enviar(dict(alerta, tipo_msg='alerta', secuencia=secuencia))
                    with self.condicion:
                        recibida = self.condicion.wait_for(
                            lambda: self.confirmada == secuencia or self.desconectado.is_set() or self.detener.is_set(), timeout=10)
                        if not recibida or self.confirmada != secuencia:
                            raise ConnectionError('No se recibió confirmación de persistencia.')
                        if self.cola and self.cola[0] is alerta:
                            self.cola.popleft()
                        self.condicion.notify_all()
                    print(f"  [ALERTA-{alerta['severidad']}] {alerta['tipo']} [guardada en el servidor]")
            except ErrorSeguridad as exc:
                self.error_fatal = str(exc)
                print(self.error_fatal)
                self.detener.set()
            except Exception:
                if not self.detener.is_set():
                    print('[!] Canal no disponible; las alertas se conservan en la cola.')
            finally:
                self._cerrar_conexion()
                if self.receptor:
                    self.receptor.join(timeout=2)
            if not self.detener.is_set():
                print(f'[*] Reintentando conexión en {espera} s...')
                self.detener.wait(espera)
                espera = min(espera * 2, 30)

    def on_alerta(self, tipo, origen, destino, detalle, severidad):
        alerta = dict(tipo=tipo, origen=origen, destino=destino, detalle=detalle, severidad=severidad)
        with self.condicion:
            if len(self.cola) == self.cola.maxlen:
                print('[!] Cola llena (1000): se descarta la alerta más antigua.')
            self.cola.append(alerta)
            self.condicion.notify_all()

    def esperar_envio(self, timeout=None):
        limite = None if timeout is None else time.monotonic() + timeout
        with self.condicion:
            while self.cola and not self.detener.is_set():
                if limite is not None and time.monotonic() >= limite:
                    return False
                self.condicion.wait(timeout=0.2)
            return not self.cola

    TIPOS_DNS = {1: "A", 10: "NULL", 16: "TXT", 28: "AAAA"}
    MENSAJES_DHCP = {2: "OFFER", 5: "ACK"}

    def procesar_paquete(self, pkt):
        from scapy.layers.dhcp import DHCP
        from scapy.layers.dns import DNS, DNSQR
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
        from scapy.layers.l2 import ARP, Ether
        with self._contador_lock:
            self._paquetes += 1
        if pkt.haslayer(Ether):
            self.motor.analizar_mac(pkt[Ether].src)
        if pkt.haslayer(ARP):
            if pkt[ARP].op == 2:
                self.motor.analizar_arp(pkt[ARP].psrc, pkt[ARP].hwsrc)
            return
        red = pkt[IP] if pkt.haslayer(IP) else pkt[IPv6] if pkt.haslayer(IPv6) else None
        if red is None:
            return
        origen, destino = red.src, red.dst
        if pkt.haslayer(TCP):
            self._procesar_tcp(origen, destino, pkt[TCP])
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            self.motor.analizar_udp(origen, destino, udp.sport, udp.dport)
            if pkt.haslayer(DHCP) and udp.sport == 67:
                opciones = {o[0]: o[1] for o in pkt[DHCP].options if isinstance(o, tuple) and len(o) >= 2}
                tipo = opciones.get("message-type")
                mensaje = self.MENSAJES_DHCP.get(tipo) or (tipo.upper() if tipo in ("offer", "ack") else None)
                if mensaje:
                    mac = pkt[Ether].src if pkt.haslayer(Ether) else "desconocida"
                    self.motor.analizar_dhcp(str(opciones.get("server_id", origen)), mac, mensaje)
            if pkt.haslayer(DNS) and pkt[DNS].qr == 0 and pkt.haslayer(DNSQR):
                consulta = pkt[DNSQR]
                nombre = consulta.qname.decode("utf-8", "replace") if isinstance(consulta.qname, bytes) else str(consulta.qname)
                self.motor.analizar_dns(origen, nombre, self.TIPOS_DNS.get(consulta.qtype, str(consulta.qtype)))
        elif (pkt.haslayer(ICMP) and pkt[ICMP].type == 8) or pkt.haslayer(ICMPv6EchoRequest):
            self.motor.analizar_icmp_eco(origen, destino)

    def _procesar_tcp(self, origen, destino, tcp):
        flags = int(tcp.flags) & 0x3F
        if flags & 0x02 and not flags & 0x10:
            self.motor.analizar_tcp_syn(origen, destino, tcp.dport)
            self.motor.analizar_syn_flood(origen, destino, tcp.sport, tcp.dport)
        elif flags & 0x12 == 0x12:
            self.motor.registrar_synack(origen)
        elif flags in TECNICAS_SIGILOSAS:
            self.motor.analizar_tcp_sigiloso(origen, destino, tcp.dport, TECNICAS_SIGILOSAS[flags])
        elif flags & 0x10 and not flags & 0x07:
            self.motor.completar_handshake(origen, destino, tcp.sport, tcp.dport)

    def _muestrear_trafico(self):
        while not self.detener.wait(1):
            with self._contador_lock:
                cantidad, self._paquetes = self._paquetes, 0
            self.motor.registrar_paquete_para_anomalia(cantidad)

    def capturar_real(self, iface):
        from scapy.all import sniff
        print(f"[*] Capturando en '{iface}' (Ctrl+C para detener). Requiere Npcap y permisos de Administrador en Windows.")
        muestreador = threading.Thread(target=self._muestrear_trafico, daemon=True)
        muestreador.start()
        try:
            while not self.detener.is_set():
                sniff(iface=iface, prn=self.procesar_paquete, store=False, timeout=1)
        except (PermissionError, OSError, RuntimeError, ValueError) as exc:
            raise RuntimeError('No se pudo capturar. Revise --listar, los permisos y Npcap (Windows) o libpcap (Linux).') from exc

    def demo_simulada(self):
        m = self.motor
        atacante = '192.168.1.99'
        pasos = [
            lambda: [m.analizar_tcp_syn(atacante, '192.168.1.10', p) for p in range(1, m.UMBRAL_PUERTOS + 1)],
            lambda: (m.analizar_arp('192.168.1.1', 'aa:bb:cc:dd:ee:01'), m.analizar_arp('192.168.1.1', '66:66:66:66:66:66')),
            lambda: [m.analizar_syn_flood(f'203.0.113.{i % 250}', '192.168.1.20', 40000 + i, 80) for i in range(m.UMBRAL_SYN)],
            self._demo_anomalia,
            lambda: m.analizar_tcp_syn(atacante, '192.168.1.15', 31337),
            lambda: [m.analizar_tcp_sigiloso(atacante, '192.168.1.11', p, 'Xmas') for p in range(20, 20 + m.UMBRAL_SIGILOSO)],
            lambda: [m.analizar_tcp_syn(atacante, f'192.168.1.{100 + i}', 445) for i in range(m.UMBRAL_HOSTS)],
            lambda: [m.analizar_udp(atacante, '192.168.1.12', 53000, p) for p in range(1, m.UMBRAL_PUERTOS + 1)],
            lambda: [m.analizar_udp('198.51.100.7', '192.168.1.21', 50000 + i % 1000, 9999) for i in range(m.UMBRAL_UDP)],
            lambda: [m.analizar_icmp_eco('198.51.100.8', '192.168.1.22') for _ in range(m.UMBRAL_ICMP)],
            lambda: [m.analizar_icmp_eco('192.168.1.98', f'192.168.1.{150 + i}') for i in range(m.UMBRAL_HOSTS)],
            self._demo_dhcp,
            self._demo_mac,
            self._demo_dns,
        ]
        print(f'[*] Modo DEMOSTRACION: generando los {len(pasos)} ataques de forma simulada.')
        for paso in pasos:
            paso()
            if self.detener.wait(1):
                return
        print('[*] Ataques generados. Esperando el envío de la cola; Ctrl+C para salir.')

    def _demo_anomalia(self):
        self.motor.muestras_trafico.clear()
        for _ in range(self.motor.MIN_MUESTRAS):
            self.motor.registrar_paquete_para_anomalia(500)
        self.motor.registrar_paquete_para_anomalia(2000)

    def _demo_dhcp(self):
        legitimo = next(iter(self.motor.dhcp_autorizados), '192.168.1.1')
        self.motor.analizar_dhcp(legitimo, 'aa:bb:cc:dd:ee:01', 'OFFER')
        self.motor.analizar_dhcp('192.168.1.66', '66:66:66:00:00:66', 'OFFER')

    def _demo_mac(self):
        self.motor.inicio -= APRENDIZAJE_MAC
        for i in range(self.motor.UMBRAL_MAC):
            self.motor.analizar_mac(f'02:de:00:00:{i // 256:02x}:{i % 256:02x}')

    def _demo_dns(self):
        import secrets
        for _ in range(self.motor.UMBRAL_DNS):
            self.motor.analizar_dns('192.168.1.30', f'{secrets.token_hex(24)}.tunel-demo.com', 'TXT')

    def _cerrar_conexion(self):
        self.conectado.clear()
        self.desconectado.set()
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()

    def cerrar(self):
        self.detener.set()
        self._cerrar_conexion()
        with self.condicion:
            self.condicion.notify_all()
        if self.hilo and self.hilo is not threading.current_thread():
            self.hilo.join(timeout=6)


def main():
    parser = argparse.ArgumentParser(description='Agente PE - Sensor')
    parser.add_argument('--servidor', default=config.SERVIDOR_IP, help='IP del servidor central')
    parser.add_argument('--puerto', type=int, default=config.SERVIDOR_PUERTO)
    parser.add_argument('--iface', default=config.INTERFAZ or 'Wi-Fi', help='Interfaz: argumento, AGENTE_INTERFAZ o Wi-Fi')
    parser.add_argument('--demo', action='store_true', help=f'Genera los {len(TIPOS_ATAQUE)} ataques de forma simulada')
    parser.add_argument('--listar', action='store_true', help='Lista las interfaces disponibles')
    parser.add_argument('--confiar-primera-vez', action='store_true',
                        help='Permite conectar sin AGENTE_HUELLA_SERVIDOR (solo laboratorio aislado)')
    args = parser.parse_args()
    if args.listar:
        listar_interfaces()
        return
    sensor = Sensor(args.servidor, args.puerto, confiar_primera_vez=args.confiar_primera_vez)
    try:
        sensor.iniciar()
        if args.demo:
            sensor.demo_simulada()
            sensor.esperar_envio()
        else:
            sensor.capturar_real(args.iface)
        if sensor.error_fatal:
            raise SystemExit(1)
    except KeyboardInterrupt:
        print('\n[*] Sensor detenido por el usuario.')
    except RuntimeError as exc:
        raise SystemExit(f'[!] {exc}') from None
    finally:
        sensor.cerrar()
        if sensor.cola:
            print(f'[!] Se cierra con {len(sensor.cola)} alertas pendientes en memoria; se perderán al salir.')


if __name__ == '__main__':
    main()
