"""Servidor central: autenticación, parámetros y persistencia de alertas."""

import hmac
import json
import secrets
import socket
import sys
import threading
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import config
import notificador
from crypto import hybrid_crypto as hc
from db.database import BaseDatos, ErrorBaseDatos
from sensor.detection_engine import TIPOS_ATAQUE, PARAMETROS_DEFECTO, validar_parametros

enviar_con_longitud = hc.enviar_con_longitud
recibir_con_longitud = hc.recibir_con_longitud
_recv_exacto = hc._recv_exacto


class ServidorNIDS:
    def __init__(self, db=None, host=None, puerto=None, token=None, ruta_clave=None):
        self.token = config.TOKEN_SENSOR if token is None else token
        if not self.token.strip():
            raise ValueError("AGENTE_TOKEN_SENSOR no puede estar vacío. Corrija .env.")
        if not config.CLAVE_MAESTRA:
            raise ValueError("AGENTE_CLAVE_MAESTRA no puede estar vacía.")
        self.db = db if db is not None else BaseDatos()
        self.host = config.SERVIDOR_HOST if host is None else host
        self.puerto = config.SERVIDOR_PUERTO if puerto is None else puerto
        ruta = Path(ruta_clave) if ruta_clave else RAIZ / 'servidor/claves/servidor_rsa.pem'
        try:
            if not ruta.exists():
                privada, _ = hc.generar_par_rsa()
                try:
                    hc.guardar_clave_privada(privada, ruta, config.CLAVE_MAESTRA)
                except FileExistsError:
                    pass
            self.rsa_priv = hc.cargar_clave_privada(ruta, config.CLAVE_MAESTRA)
        except (OSError, ValueError, TypeError) as exc:
            raise ValueError("No se pudo cargar la clave RSA. Revise permisos y AGENTE_CLAVE_MAESTRA; no borre una identidad en uso.") from exc
        self.rsa_pub = self.rsa_priv.public_key()
        self.alertas_recibidas = 0
        self.lock = threading.RLock()
        self.detener = threading.Event()
        self.listo = threading.Event()
        self.sesiones = {}
        self.conexiones = set()
        self.hilos = []
        self.socket = None

    @staticmethod
    def _enviar(conn, clave, mensaje, lock):
        with lock:
            enviar_con_longitud(conn, hc.cifrar_gcm(clave, json.dumps(mensaje, ensure_ascii=False).encode('utf-8')))

    @staticmethod
    def _leer(conn, clave):
        paquete = recibir_con_longitud(conn)
        if paquete is None:
            raise ConnectionError("Conexión cerrada.")
        mensaje = json.loads(hc.descifrar_gcm(clave, paquete))
        if not isinstance(mensaje, dict):
            raise ValueError("Mensaje inválido.")
        return mensaje

    def manejar_sensor(self, conn, addr):
        with self.lock:
            self.conexiones.add(conn)
        envio_lock = threading.Lock()
        try:
            conn.settimeout(10)
            # Reto nuevo en cada conexión: una sesión grabada y reenviada no lo conoce.
            reto = secrets.token_bytes(16)
            enviar_con_longitud(conn, hc.exportar_clave_publica(self.rsa_pub))
            enviar_con_longitud(conn, reto)
            clave = hc.descifrar_clave_sesion(self.rsa_priv, recibir_con_longitud(conn))
            if len(clave) != 32:
                raise ValueError("Clave de sesión inválida.")
            registro = self._leer(conn, clave)
            reto_recibido = registro.get('reto')
            if not isinstance(reto_recibido, str) or not hmac.compare_digest(reto_recibido.encode('utf-8'), reto.hex().encode('utf-8')):
                print(f"[!] Registro rechazado: reto inválido o sesión repetida ({addr[0]})")
                return
            token = registro.get('token', '')
            if registro.get('tipo_msg') != 'registro' or not isinstance(token, str) or not hmac.compare_digest(token.encode('utf-8'), self.token.encode('utf-8')):
                print(f"[!] Sensor rechazado: token inválido ({addr[0]})")
                self._enviar(conn, clave, {'tipo_msg': 'rechazado'}, envio_lock)
                return
            ultima = registro.get('secuencia')
            sensor_id = registro.get('sensor_id')
            if type(ultima) is not int or ultima < 1 or not isinstance(sensor_id, str) or not 1 <= len(sensor_id) <= 255:
                raise ValueError("Registro inválido.")
            print(f"[+] Sensor autenticado: {sensor_id}")
            parametros = validar_parametros(dict(PARAMETROS_DEFECTO, **self.db.leer_parametros()))
            self._enviar(conn, clave, {'tipo_msg': 'parametros', 'valores': parametros}, envio_lock)
            with self.lock:
                self.sesiones[conn] = [clave, envio_lock, parametros]
            conn.settimeout(None)
            while not self.detener.is_set():
                mensaje = self._leer(conn, clave)
                secuencia = mensaje.get('secuencia')
                if type(secuencia) is not int or secuencia <= ultima:
                    print(f"[!] Mensaje rechazado: secuencia repetida o inválida ({addr[0]})")
                    return
                ultima = secuencia
                if mensaje.get('tipo_msg') != 'alerta':
                    raise ValueError("Tipo de mensaje no permitido.")
                self._procesar_alerta(mensaje)
                self._enviar(conn, clave, {'tipo_msg': 'confirmacion', 'secuencia': secuencia}, envio_lock)
        except (ConnectionError, OSError):
            pass
        except ErrorBaseDatos:
            print(f"[!] No se pudo guardar la alerta de {addr[0]}. Se cierra la sesión para permitir el reintento.")
        except Exception:
            print(f"[!] Mensaje o handshake rechazado de {addr[0]}: datos inválidos o integridad incorrecta.")
        finally:
            with self.lock:
                self.sesiones.pop(conn, None)
                self.conexiones.discard(conn)
            self._cerrar_socket(conn)
            print(f"[-] Sensor {addr[0]} desconectado.")

    def _procesar_alerta(self, alerta):
        campos = ('tipo', 'origen', 'destino', 'detalle', 'severidad')
        if any(not isinstance(alerta.get(c), str) or not alerta[c] or len(alerta[c]) > 65536 for c in campos):
            raise ValueError("Campos de alerta inválidos.")
        tipo, origen, destino, detalle, sev = (alerta[c] for c in campos)
        if TIPOS_ATAQUE.get(tipo) != sev:
            raise ValueError("Tipo o severidad inválidos.")
        self.db.guardar_alerta(tipo, origen, destino, detalle, sev)
        with self.lock:
            self.alertas_recibidas += 1
            numero = self.alertas_recibidas
        print(f"  >> [{datetime.now():%H:%M:%S}] ALERTA #{numero} [{sev}] {tipo}")
        if sev == 'CRITICA' and notificador.correo_configurado():
            # El SMTP no retrasa la confirmación de persistencia al sensor.
            threading.Thread(target=notificador.enviar_alerta_critica,
                             args=(tipo, origen, destino, detalle), daemon=True).start()

    def _actualizar_parametros(self):
        while not self.detener.wait(5):
            try:
                parametros = validar_parametros(dict(PARAMETROS_DEFECTO, **self.db.leer_parametros()))
            except (ErrorBaseDatos, ValueError):
                print('[!] No se pudieron actualizar los parámetros; se conserva la última configuración válida.')
                continue
            with self.lock:
                sesiones = list(self.sesiones.items())
            for conn, sesion in sesiones:
                clave, lock, anteriores = sesion
                if parametros != anteriores:
                    try:
                        self._enviar(conn, clave, {'tipo_msg': 'parametros', 'valores': parametros}, lock)
                        sesion[2] = parametros.copy()
                    except OSError:
                        self._cerrar_socket(conn)

    @staticmethod
    def _cerrar_socket(sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()

    def cerrar(self):
        self.detener.set()
        if self.socket:
            self._cerrar_socket(self.socket)
        with self.lock:
            conexiones = list(self.conexiones)
        for conn in conexiones:
            self._cerrar_socket(conn)

    def iniciar(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket = s
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.host, self.puerto))
            self.puerto = s.getsockname()[1]
            s.listen(16)
            s.settimeout(0.5)
            print('Agente PE - Servidor Central')
            print(f' Escuchando en {self.host}:{self.puerto}')
            print(f' Huella SHA-256: {hc.huella_clave_publica(self.rsa_pub)}')
            print(f' Base de datos: PostgreSQL {self.db.destino}')
            for aviso in config.advertencias():
                print(f'[!] {aviso}')
            actualizador = threading.Thread(target=self._actualizar_parametros, daemon=True)
            actualizador.start()
            self.hilos.append(actualizador)
            self.listo.set()
            while not self.detener.is_set():
                try:
                    conn, addr = s.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self.detener.is_set():
                        break
                    raise
                hilo = threading.Thread(target=self.manejar_sensor, args=(conn, addr), daemon=True)
                self.hilos = [h for h in self.hilos if h.is_alive()]
                self.hilos.append(hilo)
                hilo.start()
        except KeyboardInterrupt:
            print('\n[*] Servidor detenido por el usuario.')
        finally:
            self.cerrar()
            for hilo in self.hilos:
                hilo.join(timeout=2)


if __name__ == '__main__':
    try:
        ServidorNIDS().iniciar()
    except (ErrorBaseDatos, ValueError, OSError) as exc:
        sys.exit(f'[!] No se pudo iniciar el servidor: {exc}')
