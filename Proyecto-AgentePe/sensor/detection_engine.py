"""Motor de detección, independiente de la red y de PostgreSQL."""

import ipaddress
import math
import statistics
import threading
import time
from collections import Counter, OrderedDict, defaultdict, deque

PARAMETROS_DEFECTO = {
    "UMBRAL_PUERTOS": 20, "VENTANA_ESCANEO": 10, "UMBRAL_SYN": 100,
    "SIGMA_ANOMALIA": 3, "MIN_MUESTRAS": 8,
    "PROPORCION_SEMIABIERTAS": 0.8, "UMBRAL_SIGILOSO": 5, "UMBRAL_HOSTS": 15,
    "UMBRAL_UDP": 1000, "UMBRAL_ICMP": 100, "UMBRAL_MAC": 50, "UMBRAL_DNS": 10,
}
PARAMETROS_DECIMALES = {"SIGMA_ANOMALIA", "PROPORCION_SEMIABIERTAS"}
TIPOS_ATAQUE = {
    "Escaneo de puertos": "ALTA", "ARP Spoofing": "ALTA",
    "SYN Flood": "CRITICA", "Anomalia estadistica": "MEDIA",
    "Trafico a puerto de malware": "CRITICA",
    "Escaneo sigiloso": "ALTA", "Escaneo horizontal": "ALTA", "Escaneo UDP": "ALTA",
    "UDP Flood": "CRITICA", "ICMP Flood": "ALTA", "Ping Sweep": "MEDIA",
    "DHCP Spoofing": "CRITICA", "MAC Flooding": "ALTA", "DNS Tunneling": "ALTA",
}
NOMBRES_PARAMETROS = {
    "UMBRAL_PUERTOS": "Umbral de puertos", "VENTANA_ESCANEO": "Ventana de escaneo",
    "UMBRAL_SYN": "Umbral SYN", "SIGMA_ANOMALIA": "Sigma de anomalía",
    "MIN_MUESTRAS": "Mínimo de muestras", "PROPORCION_SEMIABIERTAS": "Proporción de conexiones semiabiertas",
    "UMBRAL_SIGILOSO": "Umbral de escaneo sigiloso", "UMBRAL_HOSTS": "Umbral de equipos",
    "UMBRAL_UDP": "Umbral UDP", "UMBRAL_ICMP": "Umbral ICMP", "UMBRAL_MAC": "Umbral de MAC nuevas",
    "UMBRAL_DNS": "Umbral DNS",
}
TECNICAS_SIGILOSAS = {0x00: "NULL", 0x01: "FIN", 0x29: "Xmas"}
VENTANA_DNS = 60
APRENDIZAJE_MAC = 30
EXPIRACION_HANDSHAKE = 30


def validar_parametros(parametros):
    resultado = {}
    for clave, valor in parametros.items():
        if clave not in PARAMETROS_DEFECTO:
            raise ValueError(f"Parámetro desconocido: {clave}.")
        try:
            numero = float(valor)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"El parámetro {clave} debe ser numérico.") from exc
        if not math.isfinite(numero) or numero <= 0:
            raise ValueError(f"El parámetro {clave} debe ser mayor que cero y finito.")
        if clave not in PARAMETROS_DECIMALES:
            if not numero.is_integer():
                raise ValueError(f"El parámetro {clave} debe ser un entero.")
            numero = int(numero)
        if clave == "MIN_MUESTRAS" and not 2 <= numero <= 100:
            raise ValueError("MIN_MUESTRAS debe estar entre 2 y 100.")
        if clave == "PROPORCION_SEMIABIERTAS" and numero > 1:
            raise ValueError("PROPORCION_SEMIABIERTAS debe estar entre 0 y 1.")
        resultado[clave] = numero
    return resultado


def entropia(texto):
    if not texto:
        return 0.0
    total = len(texto)
    return -sum(n / total * math.log2(n / total) for n in Counter(texto).values())


def es_privada(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


class MotorDeteccion:
    # Límite de entradas por tabla: un atacante con IP falsificadas no debe agotar la memoria del sensor.
    MAX_ENTRADAS = 10000
    PUERTOS_MALWARE = {
        31337: "Back Orifice", 12345: "NetBus", 12346: "NetBus",
        20034: "NetBus 2 Pro", 27374: "SubSeven", 1243: "SubSeven",
        6667: "IRC (posible botnet)", 4444: "Metasploit / Shell inverso",
        5554: "Sasser", 9996: "Gusano Sasser",
    }

    def __init__(self, callback_alerta=None, servidores_dhcp=()):
        self.callback_alerta = callback_alerta
        self._lock = threading.RLock()
        self.aplicar_parametros(PARAMETROS_DEFECTO)
        self.intentos_puertos = defaultdict(deque)
        self.syn_por_destino = defaultdict(deque)
        self.completados = defaultdict(deque)
        self.synack = defaultdict(deque)
        self.horizontal = defaultdict(deque)
        self.sigiloso = defaultdict(deque)
        self.udp_tasa = defaultdict(deque)
        self.udp_puertos = defaultdict(deque)
        self.icmp_tasa = defaultdict(deque)
        self.ping_destinos = defaultdict(deque)
        self.dns_sospechosas = defaultdict(deque)
        self.pendientes = OrderedDict()
        self.mapa_arp = {}
        self.macs_conocidas = OrderedDict()
        self.nuevas_mac = deque()
        self.dhcp_autorizados = {s.strip() for s in servidores_dhcp if s.strip()}
        self.dhcp_aprender = not self.dhcp_autorizados
        self.muestras_trafico = deque(maxlen=100)
        self.ultima_alerta = {}
        self.inicio = time.monotonic()
        self._ultima_limpieza = self.inicio

    def aplicar_parametros(self, parametros):
        valores = validar_parametros(parametros)
        with self._lock:
            for clave, valor in valores.items():
                setattr(self, clave, valor)

    # ------------------------------------------------------------ tablas acotadas

    def _tablas(self):
        v = self.VENTANA_ESCANEO
        return ((self.intentos_puertos, v), (self.syn_por_destino, 1), (self.completados, 1), (self.synack, 1),
                (self.horizontal, v), (self.sigiloso, v), (self.udp_tasa, 1), (self.udp_puertos, v),
                (self.icmp_tasa, 1), (self.ping_destinos, v), (self.dns_sospechosas, VENTANA_DNS))

    @staticmethod
    def _acotar(tabla, limite):
        while len(tabla) > limite:
            del tabla[next(iter(tabla))]

    def _limpiar(self, ahora):
        if ahora - self._ultima_limpieza < 1:
            return
        self._ultima_limpieza = ahora
        for tabla, ventana in self._tablas():
            for clave in [c for c, cola in tabla.items() if not cola or cola[-1][0] <= ahora - ventana]:
                del tabla[clave]
        for clave in [c for c, momento in self.ultima_alerta.items() if ahora - momento >= 3]:
            del self.ultima_alerta[clave]
        while self.pendientes and next(iter(self.pendientes.values()))[0] < ahora - EXPIRACION_HANDSHAKE:
            self.pendientes.popitem(last=False)

    def _cola(self, tabla, clave, ahora):
        self._limpiar(ahora)
        if clave not in tabla:
            self._acotar(tabla, self.MAX_ENTRADAS - 1)
        return tabla[clave]

    def _registrar(self, tabla, clave, ahora, ventana, valor=None):
        cola = self._cola(tabla, clave, ahora)
        cola.append((ahora, valor))
        while cola and cola[0][0] <= ahora - ventana:
            cola.popleft()
        return cola

    @staticmethod
    def _vigentes(tabla, clave, ahora, ventana):
        cola = tabla.get(clave)
        if not cola:
            return 0
        while cola and cola[0][0] <= ahora - ventana:
            cola.popleft()
        return len(cola)

    @staticmethod
    def _distintos(cola):
        return {valor for _, valor in cola}

    def _emitir(self, tipo, origen, destino, detalle, severidad):
        clave = (tipo, origen, destino)
        ahora = time.monotonic()
        if clave in self.ultima_alerta and ahora - self.ultima_alerta[clave] < 3:
            return
        self.ultima_alerta.pop(clave, None)
        self.ultima_alerta[clave] = ahora
        self._acotar(self.ultima_alerta, self.MAX_ENTRADAS)
        if self.callback_alerta:
            self.callback_alerta(tipo, origen, destino, detalle, severidad)

    # ------------------------------------------------------------ TCP

    def analizar_tcp_syn(self, origen, destino, puerto):
        with self._lock:
            ahora = time.monotonic()
            puertos = self._distintos(self._registrar(self.intentos_puertos, (origen, destino), ahora,
                                                      self.VENTANA_ESCANEO, puerto))
            if len(puertos) >= self.UMBRAL_PUERTOS:
                self._emitir("Escaneo de puertos", origen, destino,
                             f"{len(puertos)} puertos diferentes en {self.VENTANA_ESCANEO} segundos", "ALTA")
            if es_privada(destino):
                equipos = self._distintos(self._registrar(self.horizontal, (origen, puerto), ahora,
                                                          self.VENTANA_ESCANEO, destino))
                if len(equipos) >= self.UMBRAL_HOSTS:
                    self._emitir("Escaneo horizontal", origen, f"Puerto {puerto}",
                                 f"{len(equipos)} equipos de la red interna en el puerto {puerto} "
                                 f"en {self.VENTANA_ESCANEO} segundos", "ALTA")
            if puerto in self.PUERTOS_MALWARE:
                self._emitir("Trafico a puerto de malware", origen, destino,
                             f"Puerto {puerto}: {self.PUERTOS_MALWARE[puerto]}", "CRITICA")

    def analizar_tcp_sigiloso(self, origen, destino, puerto, tecnica):
        with self._lock:
            ahora = time.monotonic()
            cola = self._registrar(self.sigiloso, (origen, destino), ahora, self.VENTANA_ESCANEO, (puerto, tecnica))
            puertos = {p for _, (p, _) in cola}
            if len(puertos) >= self.UMBRAL_SIGILOSO:
                tecnicas = ", ".join(sorted({t for _, (_, t) in cola}))
                self._emitir("Escaneo sigiloso", origen, destino,
                             f"Técnica {tecnicas}: {len(puertos)} puertos en {self.VENTANA_ESCANEO} segundos", "ALTA")

    def analizar_syn_flood(self, origen, destino, puerto_origen=None, puerto_destino=None):
        """SYN Flood: muchos SYN por segundo cuyo handshake, en su mayoría, nunca se completa."""
        with self._lock:
            ahora = time.monotonic()
            if puerto_origen is not None:
                clave = (origen, puerto_origen, destino, puerto_destino)
                self.pendientes.pop(clave, None)
                self.pendientes[clave] = (ahora, destino)
                self._acotar(self.pendientes, self.MAX_ENTRADAS)
            syn = len(self._registrar(self.syn_por_destino, destino, ahora, 1))
            if syn < self.UMBRAL_SYN:
                return
            completas = self._vigentes(self.completados, destino, ahora, 1)
            respuestas = self._vigentes(self.synack, destino, ahora, 1)
            semiabiertas = max(0, syn - completas)
            if semiabiertas / syn >= self.PROPORCION_SEMIABIERTAS:
                self._emitir("SYN Flood", origen, destino,
                             f"{syn} solicitudes SYN por segundo hacia {destino}; {semiabiertas} sin completar "
                             f"el handshake ({semiabiertas * 100 // syn}%); {respuestas} SYN-ACK del servidor", "CRITICA")

    def registrar_synack(self, servidor):
        with self._lock:
            self._registrar(self.synack, servidor, time.monotonic(), 1)

    def completar_handshake(self, origen, destino, puerto_origen, puerto_destino):
        """ACK final del cliente: la conexión deja de estar semiabierta."""
        with self._lock:
            if self.pendientes.pop((origen, puerto_origen, destino, puerto_destino), None) is not None:
                self._registrar(self.completados, destino, time.monotonic(), 1)

    # ------------------------------------------------------------ UDP e ICMP

    def analizar_udp(self, origen, destino, puerto_origen, puerto_destino):
        with self._lock:
            ahora = time.monotonic()
            tasa = len(self._registrar(self.udp_tasa, destino, ahora, 1))
            if tasa >= self.UMBRAL_UDP:
                self._emitir("UDP Flood", origen, destino, f"{tasa} paquetes UDP por segundo hacia {destino}", "CRITICA")
            # Las respuestas de servicios (DNS, NTP, QUIC) salen de puertos bajos hacia puertos efímeros.
            if puerto_origen is not None and puerto_origen < 1024:
                return
            puertos = self._distintos(self._registrar(self.udp_puertos, (origen, destino), ahora,
                                                      self.VENTANA_ESCANEO, puerto_destino))
            if len(puertos) >= self.UMBRAL_PUERTOS:
                self._emitir("Escaneo UDP", origen, destino,
                             f"{len(puertos)} puertos UDP diferentes en {self.VENTANA_ESCANEO} segundos", "ALTA")

    def analizar_icmp_eco(self, origen, destino):
        with self._lock:
            ahora = time.monotonic()
            tasa = len(self._registrar(self.icmp_tasa, destino, ahora, 1))
            if tasa >= self.UMBRAL_ICMP:
                self._emitir("ICMP Flood", origen, destino, f"{tasa} solicitudes de eco ICMP por segundo hacia {destino}", "ALTA")
            equipos = self._distintos(self._registrar(self.ping_destinos, origen, ahora, self.VENTANA_ESCANEO, destino))
            if len(equipos) >= self.UMBRAL_HOSTS:
                self._emitir("Ping Sweep", origen, "Varios equipos",
                             f"Ping a {len(equipos)} equipos distintos en {self.VENTANA_ESCANEO} segundos", "MEDIA")

    # ------------------------------------------------------------ capa 2, DHCP y DNS

    def analizar_arp(self, ip, mac):
        with self._lock:
            mac = mac.lower()
            anterior = self.mapa_arp.get(ip)
            if anterior and anterior != mac:
                self._emitir("ARP Spoofing", ip, "Red local",
                             f"La IP {ip} cambió de MAC: {anterior} -> {mac}", "ALTA")
            if anterior is None:
                self._acotar(self.mapa_arp, self.MAX_ENTRADAS - 1)
            self.mapa_arp[ip] = mac

    def analizar_mac(self, mac):
        with self._lock:
            mac = mac.lower()
            if mac in self.macs_conocidas or int(mac[:2], 16) & 1:
                return
            ahora = time.monotonic()
            self.macs_conocidas[mac] = ahora
            self._acotar(self.macs_conocidas, self.MAX_ENTRADAS)
            self.nuevas_mac.append(ahora)
            while self.nuevas_mac and self.nuevas_mac[0] <= ahora - self.VENTANA_ESCANEO:
                self.nuevas_mac.popleft()
            # Al iniciar, todas las MAC son nuevas: se aprende la red antes de alertar.
            if ahora - self.inicio >= APRENDIZAJE_MAC and len(self.nuevas_mac) >= self.UMBRAL_MAC:
                self._emitir("MAC Flooding", "Red local", "Switch",
                             f"{len(self.nuevas_mac)} direcciones MAC nuevas en {self.VENTANA_ESCANEO} segundos", "ALTA")

    def analizar_dhcp(self, servidor, mac, mensaje):
        with self._lock:
            if servidor in self.dhcp_autorizados:
                return
            if self.dhcp_aprender:
                self.dhcp_autorizados.add(servidor)
                self.dhcp_aprender = False
                return
            autorizados = ", ".join(sorted(self.dhcp_autorizados))
            self._emitir("DHCP Spoofing", servidor, "Red local",
                         f"Servidor DHCP no autorizado {servidor} ({mac.lower()}) envió {mensaje}; autorizados: {autorizados}",
                         "CRITICA")

    def analizar_dns(self, origen, nombre, tipo_consulta):
        """Nombres largos, aleatorios o consultas TXT/NULL repetidas hacia un mismo dominio."""
        with self._lock:
            nombre = nombre.rstrip(".").lower()
            etiquetas = [e for e in nombre.split(".") if e]
            if len(etiquetas) < 2:
                return
            dominio = ".".join(etiquetas[-2:])
            subdominio = "".join(etiquetas[:-2])
            sospechosa = (max(map(len, etiquetas)) >= 40 or len(nombre) >= 100
                          or (len(subdominio) >= 24 and entropia(subdominio) >= 3.5)
                          or tipo_consulta in ("TXT", "NULL"))
            if not sospechosa:
                return
            ahora = time.monotonic()
            nombres = self._distintos(self._registrar(self.dns_sospechosas, (origen, dominio), ahora, VENTANA_DNS, nombre))
            if len(nombres) >= self.UMBRAL_DNS:
                self._emitir("DNS Tunneling", origen, dominio,
                             f"{len(nombres)} consultas sospechosas a {dominio} en {VENTANA_DNS} segundos "
                             f"(nombre más largo: {max(map(len, nombres))} caracteres, "
                             f"entropía {entropia(subdominio):.2f}, tipo {tipo_consulta})", "ALTA")

    # ------------------------------------------------------------ anomalía

    def registrar_paquete_para_anomalia(self, cantidad=1):
        """Recibe el total de paquetes de un intervalo de un segundo."""
        with self._lock:
            self._evaluar_anomalia(cantidad)
            self.muestras_trafico.append(cantidad)

    def _evaluar_anomalia(self, valor_actual):
        with self._lock:
            if len(self.muestras_trafico) < self.MIN_MUESTRAS:
                return
            media = statistics.mean(self.muestras_trafico)
            desviacion = statistics.stdev(self.muestras_trafico)
            limite = media + self.SIGMA_ANOMALIA * desviacion
            if valor_actual > limite:
                self._emitir("Anomalia estadistica", "Red", "N/A",
                             f"Valor={valor_actual}, media={media:.2f}, sigma={desviacion:.2f}, límite={limite:.2f}", "MEDIA")
