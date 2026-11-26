import socket
import threading
import time

import pytest
from crypto import hybrid_crypto as hc
from sensor.sensor import Sensor, ErrorSeguridad
from servidor.servidor import ServidorNIDS
from sensor.detection_engine import PARAMETROS_DEFECTO


class Memoria:
    destino = 'sustituto en memoria (sin PostgreSQL)'

    def __init__(self):
        self.alertas = []
        self.parametros = PARAMETROS_DEFECTO.copy()

    def leer_parametros(self):
        return self.parametros.copy()

    def guardar_alerta(self, *alerta):
        self.alertas.append(alerta)


def esperar(condicion, segundos=7):
    limite = time.monotonic() + segundos
    while time.monotonic() < limite:
        if condicion():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def servidor(tmp_path):
    db = Memoria()
    s = ServidorNIDS(db=db, host='127.0.0.1', puerto=0, token='TokenFicticio', ruta_clave=tmp_path / 'rsa.pem')
    hilo = threading.Thread(target=s.iniciar, daemon=True)
    hilo.start()
    assert s.listo.wait(5), 'El servidor local no inició.'
    yield s
    s.cerrar()
    hilo.join(5)
    assert not hilo.is_alive()


def cliente(s, **kwargs):
    return Sensor('127.0.0.1', s.puerto, token=kwargs.get('token', 'TokenFicticio'),
                  huella=kwargs.get('huella', hc.huella_clave_publica(s.rsa_pub)))


def test_token_valido_y_alerta(servidor):
    c = cliente(servidor)
    try:
        c.iniciar()
        assert c.conectado.wait(5)
        c.on_alerta('SYN Flood', 'a', 'b', '100 SYN/s', 'CRITICA')
        assert c.esperar_envio(5)
        assert len(servidor.db.alertas) == 1
    finally:
        c.cerrar()


def test_token_invalido_rechazado(servidor):
    c = cliente(servidor, token='incorrecto')
    with pytest.raises(ErrorSeguridad, match='token inválido'):
        c.conectar()
    assert not servidor.db.alertas
    c.cerrar()


def test_huella_incorrecta_aborta(servidor):
    c = cliente(servidor, huella='00:' * 31 + '00')
    with pytest.raises(ErrorSeguridad, match='posible ataque de intermediario'):
        c.conectar()
    assert not servidor.db.alertas
    c.cerrar()


def test_secuencia_repetida_rechazada(servidor):
    c = cliente(servidor)
    try:
        c.conectar()
        mensaje = dict(tipo_msg='alerta', secuencia=2, tipo='SYN Flood', origen='a', destino='b', detalle='100 SYN/s', severidad='CRITICA')
        c._enviar(mensaje)
        assert c._leer()['secuencia'] == 2
        c._enviar(mensaje)
        c.sock.settimeout(3)
        assert hc.recibir_con_longitud(c.sock) is None
        assert len(servidor.db.alertas) == 1
    finally:
        c.cerrar()


def test_actualizacion_parametros_cinco_segundos(servidor):
    c = cliente(servidor)
    try:
        c.iniciar()
        assert c.conectado.wait(5)
        servidor.db.parametros['UMBRAL_PUERTOS'] = 7
        assert esperar(lambda: c.motor.UMBRAL_PUERTOS == 7)
    finally:
        c.cerrar()


def test_cola_al_iniciar_sin_servidor(tmp_path):
    with socket.socket() as reserva:
        reserva.bind(('127.0.0.1', 0))
        puerto = reserva.getsockname()[1]
    s = ServidorNIDS(db=Memoria(), host='127.0.0.1', puerto=puerto, token='TokenFicticio', ruta_clave=tmp_path / 'rsa.pem')
    c = cliente(s)
    hilo = threading.Thread(target=s.iniciar, daemon=True)
    try:
        c.iniciar()
        for i in range(3):
            c.on_alerta('SYN Flood', str(i), 'b', '100 SYN/s', 'CRITICA')
        time.sleep(0.3)
        assert len(c.cola) == 3
        hilo.start()
        assert s.listo.wait(5)
        assert c.esperar_envio(8)
        assert [a[1] for a in s.db.alertas] == ['0', '1', '2']
    finally:
        c.cerrar()
        s.cerrar()
        if hilo.ident:
            hilo.join(5)


def test_reconexion_nuevo_handshake(servidor):
    c = cliente(servidor)
    try:
        c.iniciar()
        assert c.conectado.wait(5)
        clave_anterior = c.clave_aes
        with servidor.lock:
            conexiones = list(servidor.conexiones)
        for conn in conexiones:
            servidor._cerrar_socket(conn)
        assert esperar(lambda: not c.conectado.is_set(), 1.5)
        c.on_alerta('SYN Flood', 'pendiente', 'b', '100 SYN/s', 'CRITICA')
        assert c.esperar_envio(8)
        assert c.clave_aes != clave_anterior
        assert servidor.db.alertas[-1][1] == 'pendiente'
    finally:
        c.cerrar()


def test_cola_limite_y_cierre():
    c = Sensor('127.0.0.1', 1, token='ficticio')
    for i in range(1001):
        c.on_alerta('SYN Flood', str(i), 'b', 'prueba', 'CRITICA')
    assert len(c.cola) == 1000 and c.cola[0]['origen'] == '1'
    c.iniciar()
    inicio = time.monotonic()
    c.cerrar()
    assert time.monotonic() - inicio < 7
    assert not c.hilo.is_alive()


def test_servidor_no_inicia_sin_token(tmp_path):
    with pytest.raises(ValueError, match='AGENTE_TOKEN_SENSOR'):
        ServidorNIDS(db=Memoria(), token='', ruta_clave=tmp_path / 'rsa.pem')


def test_espera_exponencial_hasta_treinta(monkeypatch):
    c = Sensor('127.0.0.1', 1, token='ficticio')
    esperas = []
    def conectar():
        raise OSError('Indisponible')
    def esperar_cierre(segundos):
        esperas.append(segundos)
        if len(esperas) == 6:
            c.detener.set()
        return c.detener.is_set()
    monkeypatch.setattr(c, 'conectar', conectar)
    monkeypatch.setattr(c.detener, 'wait', esperar_cierre)
    c._gestionar_conexion()
    assert esperas == [2, 4, 8, 16, 30, 30]


def test_sensor_no_importa_postgresql():
    import os
    import subprocess
    import sys
    p = subprocess.run([sys.executable, '-c',
        "import sys; from sensor.sensor import Sensor; s=Sensor('127.0.0.1',1); assert 'psycopg' not in sys.modules; assert 'db.database' not in sys.modules"],
        env=dict(os.environ, DB_PASSWORD='', AGENTE_CLAVE_MAESTRA=''), capture_output=True)
    assert p.returncode == 0, p.stderr


def test_correo_opcional_solo_critica(servidor, monkeypatch):
    enviado = threading.Event()
    llamadas = []
    monkeypatch.setattr('servidor.servidor.notificador.correo_configurado', lambda: True)
    def correo(*args):
        llamadas.append(args)
        enviado.set()
        return True
    monkeypatch.setattr('servidor.servidor.notificador.enviar_alerta_critica', correo)
    servidor._procesar_alerta(dict(tipo='ARP Spoofing', origen='a', destino='b', detalle='cambio MAC', severidad='ALTA'))
    assert not enviado.is_set()
    servidor._procesar_alerta(dict(tipo='SYN Flood', origen='a', destino='b', detalle='100 SYN/s', severidad='CRITICA'))
    assert enviado.wait(2)
    assert llamadas == [('SYN Flood', 'a', 'b', '100 SYN/s')]


def _sesion_manual(s, reto_propio=None):
    """Handshake hecho a mano; devuelve el socket, la clave y los bloques enviados."""
    import json
    sock = socket.create_connection(('127.0.0.1', s.puerto), timeout=5)
    publica = hc.importar_clave_publica(hc.recibir_con_longitud(sock))
    reto = hc.recibir_con_longitud(sock)
    clave = hc.generar_clave_aes()
    bloques = [hc.cifrar_clave_sesion(publica, clave)]
    registro = {'tipo_msg': 'registro', 'token': 'TokenFicticio', 'sensor_id': 'grabado', 'secuencia': 1,
                'reto': (reto_propio or reto).hex()}
    bloques.append(hc.cifrar_gcm(clave, json.dumps(registro).encode()))
    for bloque in bloques:
        hc.enviar_con_longitud(sock, bloque)
    return sock, clave, bloques


def test_sesion_grabada_no_se_puede_repetir(servidor):
    import json
    sock, clave, bloques = _sesion_manual(servidor)
    assert json.loads(hc.descifrar_gcm(clave, hc.recibir_con_longitud(sock)))['tipo_msg'] == 'parametros'
    alerta = dict(tipo_msg='alerta', secuencia=2, tipo='SYN Flood', origen='a', destino='b', detalle='100 SYN/s', severidad='CRITICA')
    bloques.append(hc.cifrar_gcm(clave, json.dumps(alerta).encode()))
    hc.enviar_con_longitud(sock, bloques[-1])
    assert json.loads(hc.descifrar_gcm(clave, hc.recibir_con_longitud(sock)))['tipo_msg'] == 'confirmacion'
    sock.close()
    assert len(servidor.db.alertas) == 1

    repeticion = socket.create_connection(('127.0.0.1', servidor.puerto), timeout=5)
    try:
        hc.recibir_con_longitud(repeticion)
        hc.recibir_con_longitud(repeticion)
        for bloque in bloques:
            hc.enviar_con_longitud(repeticion, bloque)
        assert hc.recibir_con_longitud(repeticion) is None
    finally:
        repeticion.close()
    assert len(servidor.db.alertas) == 1


def test_reto_incorrecto_rechazado(servidor):
    sock, _, _ = _sesion_manual(servidor, reto_propio=b'\x00' * 16)
    try:
        assert hc.recibir_con_longitud(sock) is None
    finally:
        sock.close()


def test_sin_huella_no_envia_token(servidor, capsys):
    c = Sensor('127.0.0.1', servidor.puerto, token='TokenFicticio', huella='')
    with pytest.raises(ErrorSeguridad, match='Falta AGENTE_HUELLA_SERVIDOR'):
        c.conectar()
    c.cerrar()
    assert 'Sensor autenticado' not in capsys.readouterr().out


def test_sin_huella_con_confianza_explicita(servidor):
    c = Sensor('127.0.0.1', servidor.puerto, token='TokenFicticio', huella='', confiar_primera_vez=True)
    try:
        c.conectar()
        assert c.conectado.is_set()
    finally:
        c.cerrar()
