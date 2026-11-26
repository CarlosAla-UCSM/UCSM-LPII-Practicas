"""Persistencia cifrada, integridad, usuarios y auditoría con psycopg v3."""

import csv
import hashlib
import hmac
import math
import secrets
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import psycopg
import config
from crypto import hybrid_crypto as hc
from sensor.detection_engine import validar_parametros

ACCIONES_AUDITORIA = (
    'LOGIN_OK', 'LOGIN_FALLIDO', 'LOGIN_BLOQUEADO', 'LOGOUT', 'USUARIO_CREADO',
    'USUARIO_EDITADO', 'USUARIO_ELIMINADO', 'PARAMETRO_ACTUALIZADO',
    'EXPORTACION_CSV', 'CAMBIO_PASSWORD', 'VERIFICACION_INTEGRIDAD',
)


# Claves de bloqueo que serializan la escritura de cada cadena HMAC.
BLOQUEO_CADENA_ALERTAS = 731001
BLOQUEO_CADENA_AUDITORIA = 731002


class ErrorBaseDatos(Exception):
    """Error controlado, apto para mostrar en la interfaz."""


class ErrorAutenticacion(ValueError):
    """Credenciales temporalmente bloqueadas."""


class BaseDatos:
    def __init__(self):
        self.conf = config.DB.copy()
        self.destino = f"{self.conf['host']}:{self.conf['port']}/{self.conf['dbname']}"
        faltantes = config.faltantes('DB_PASSWORD', 'AGENTE_CLAVE_MAESTRA', 'AGENTE_SALT')
        if faltantes:
            mensaje = 'Faltan variables en .env: ' + ', '.join(faltantes) + '.'
            if 'AGENTE_SALT' in faltantes:
                mensaje += f' Genere el salt con {config.GENERAR_SALT}.'
            raise ErrorBaseDatos(mensaje)
        self.clave_maestra, _ = hc.derivar_clave_maestra(config.CLAVE_MAESTRA, config.SALT)
        self.clave_integridad = hc.derivar_clave_integridad(self.clave_maestra)
        self.clave_cadena = hc.derivar_clave_cadena(self.clave_maestra)
        self.usuario_actual = None

    def _conectar(self):
        try:
            return psycopg.connect(**self.conf, connect_timeout=5)
        except psycopg.Error as exc:
            raise ErrorBaseDatos('No se pudo conectar con PostgreSQL. Revise el servicio y las variables DB_ de .env.') from exc

    @contextmanager
    def _conexion(self):
        try:
            with self._conectar() as conn:
                yield conn
        except psycopg.errors.UniqueViolation as exc:
            raise ValueError('El nombre de usuario ya existe.') from exc
        except psycopg.Error as exc:
            raise ErrorBaseDatos('No se pudo completar la operación en PostgreSQL. Revise la conexión y ejecute db/init_db.py.') from exc

    def comprobar_conexion(self):
        with self._conexion() as conn:
            conn.execute('SELECT 1 FROM usuarios LIMIT 1')

    def _actor(self):
        return self.usuario_actual['usuario'] if self.usuario_actual else 'sistema'

    def _eslabon_anterior(self, conn, tabla, bloqueo):
        conn.execute('SELECT pg_advisory_xact_lock(%s)', (bloqueo,))
        fila = conn.execute(f'SELECT hash_cadena FROM {tabla} WHERE hash_cadena IS NOT NULL ORDER BY id DESC LIMIT 1').fetchone()
        return fila[0] if fila else None

    @staticmethod
    def _contenido_auditoria(fecha, usuario, accion, detalle):
        return f"{fecha.isoformat(sep=' ', timespec='microseconds')}|{usuario}|{accion}|{detalle}"

    def _auditar(self, conn, accion, detalle='', usuario=None):
        if accion not in ACCIONES_AUDITORIA:
            raise ValueError('Acción de auditoría no válida.')
        usuario = self._actor() if usuario is None else usuario
        fecha = datetime.now()
        anterior = self._eslabon_anterior(conn, 'auditoria', BLOQUEO_CADENA_AUDITORIA)
        cadena = hc.hmac_cadena(self.clave_cadena, anterior, self._contenido_auditoria(fecha, usuario, accion, detalle))
        conn.execute('INSERT INTO auditoria (fecha_hora, usuario, accion, detalle, hash_cadena) VALUES (%s, %s, %s, %s, %s)',
                     (fecha, usuario, accion, detalle, cadena))

    def _verificar_cadena(self, filas):
        """filas: (id, hash_cadena, contenido) en orden de id. Devuelve registros sin cadena y roturas."""
        anterior, sin_cadena, roturas = None, 0, []
        for ident, cadena, contenido in filas:
            if cadena is None:
                sin_cadena += 1
                continue
            cadena = cadena.strip()
            if not hmac.compare_digest(hc.hmac_cadena(self.clave_cadena, anterior, contenido), cadena):
                roturas.append(ident)
            anterior = cadena
        return sin_cadena, roturas

    def registrar_auditoria(self, accion, detalle='', usuario=None):
        with self._conexion() as conn:
            self._auditar(conn, accion, detalle, usuario)

    def _administrador(self, conn):
        if not self.usuario_actual:
            raise ValueError('Acceso denegado: se requiere una sesión de administrador.')
        fila = conn.execute('SELECT rol, activo FROM usuarios WHERE id=%s', (self.usuario_actual['id'],)).fetchone()
        if not fila or fila != ('ADMINISTRADOR', True):
            raise ValueError('Acceso denegado: se requiere un administrador activo.')

    @staticmethod
    def _contenido(fecha, tipo, origen, destino, detalle, severidad):
        return f"{fecha.isoformat(sep=' ', timespec='microseconds')}|{tipo}|{origen}|{destino}|{detalle}|{severidad}"

    def guardar_alerta(self, tipo, origen, destino, detalle, severidad):
        fecha = datetime.now()
        contenido = self._contenido(fecha, tipo, origen, destino, detalle, severidad)
        cifrados = [hc.cifrar_cbc(self.clave_maestra, c) for c in (origen, destino, detalle)]
        firma = hc.hmac_integridad(self.clave_integridad, contenido)
        with self._conexion() as conn:
            anterior = self._eslabon_anterior(conn, 'alertas', BLOQUEO_CADENA_ALERTAS)
            cadena = hc.hmac_cadena(self.clave_cadena, anterior, firma)
            return conn.execute('''INSERT INTO alertas
                (fecha_hora,tipo_ataque,severidad,origen_cif,destino_cif,detalle_cif,hash_integridad,hash_cadena)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id''',
                (fecha, tipo, severidad, *cifrados, firma, cadena)).fetchone()[0]

    def leer_alertas_crudo(self, limite=100):
        with self._conexion() as conn:
            return conn.execute('''SELECT id,fecha_hora,tipo_ataque,severidad,
                origen_cif,destino_cif,detalle_cif,hash_integridad FROM alertas
                ORDER BY fecha_hora DESC,id DESC LIMIT %s''', (limite,)).fetchall()

    def leer_alertas(self, limite=100):
        resultado = []
        for ident, fecha, tipo, sev, origen_cif, destino_cif, detalle_cif, firma in self.leer_alertas_crudo(limite):
            try:
                origen, destino, detalle = [hc.descifrar_cbc(self.clave_maestra, c) for c in (origen_cif, destino_cif, detalle_cif)]
            except (ValueError, TypeError, UnicodeError):
                origen = destino = detalle = '[ERROR DE CIFRADO]'
            resultado.append(dict(id=ident, fecha=fecha.strftime("%Y-%m-%d %H:%M:%S"), tipo=tipo, severidad=sev,
                                  origen=origen, destino=destino, detalle=detalle, hash_integridad=firma))
        return resultado

    def exportar_csv(self, ruta):
        alertas = sorted(self.leer_alertas(limite=None), key=lambda a: (a['fecha'], a['id']))
        with open(ruta, 'w', newline='', encoding='utf-8-sig') as archivo:
            escritor = csv.writer(archivo)
            escritor.writerow(['ID', 'Fecha y hora', 'Tipo de ataque', 'Severidad', 'Origen', 'Destino', 'Detalle'])
            for alerta in alertas:
                escritor.writerow([alerta[c] for c in ('id', 'fecha', 'tipo', 'severidad', 'origen', 'destino', 'detalle')])
        self.registrar_auditoria('EXPORTACION_CSV', f'{len(alertas)} alertas exportadas.')
        return len(alertas)

    def verificar_integridad(self):
        filas = self.leer_alertas_crudo(limite=None)
        alteradas = []
        for ident, fecha, tipo, sev, origen_cif, destino_cif, detalle_cif, firma in filas:
            try:
                origen, destino, detalle = [hc.descifrar_cbc(self.clave_maestra, c) for c in (origen_cif, destino_cif, detalle_cif)]
                calculada = hc.hmac_integridad(self.clave_integridad, self._contenido(fecha, tipo, origen, destino, detalle, sev))
                correcta = hmac.compare_digest(calculada, firma.strip())
            except (ValueError, TypeError, UnicodeError):
                correcta = False
            if not correcta:
                alteradas.append(ident)
        alteradas.sort()
        with self._conexion() as conn:
            cadena = conn.execute('SELECT id, hash_cadena, hash_integridad FROM alertas ORDER BY id').fetchall()
        sin_cadena, roturas = self._verificar_cadena((i, c, (f or '').strip()) for i, c, f in cadena)
        resultado = dict(total=len(filas), integras=len(filas) - len(alteradas), alteradas=alteradas,
                         cadena_rota=roturas, sin_cadena=sin_cadena)
        self.registrar_auditoria('VERIFICACION_INTEGRIDAD',
                                 f"Alertas. Total: {len(filas)}; alteradas: {alteradas}; cadena rota en: {roturas}.")
        return resultado

    def verificar_auditoria(self):
        with self._conexion() as conn:
            self._administrador(conn)
            filas = conn.execute('SELECT id, hash_cadena, fecha_hora, usuario, accion, detalle FROM auditoria ORDER BY id').fetchall()
        sin_cadena, roturas = self._verificar_cadena(
            (i, c, self._contenido_auditoria(f, u, a, d)) for i, c, f, u, a, d in filas)
        resultado = dict(total=len(filas), sin_cadena=sin_cadena, cadena_rota=roturas)
        self.registrar_auditoria('VERIFICACION_INTEGRIDAD',
                                 f"Auditoría. Total: {len(filas)}; cadena rota en: {roturas}.")
        return resultado

    @staticmethod
    def generar_hash_password(password):
        salt = secrets.token_bytes(16)
        derivada = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 310000)
        return f'pbkdf2_sha256$310000${salt.hex()}${derivada.hex()}'

    @staticmethod
    def verificar_password(password, password_hash):
        try:
            algoritmo, iteraciones, salt_hex, resumen = password_hash.split('$')
            if algoritmo != 'pbkdf2_sha256' or int(iteraciones) != 310000:
                return False
            derivada = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt_hex), int(iteraciones))
            return hmac.compare_digest(derivada.hex(), resumen)
        except (ValueError, TypeError, AttributeError):
            return False

    @staticmethod
    def validar_password(password):
        if not isinstance(password, str) or len(password) < 8 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
            raise ValueError('La contraseña debe tener al menos 8 caracteres, una letra y un número.')
        return True

    def autenticar_usuario(self, usuario, password):
        usuario = usuario.strip()
        if len(usuario) > 50:
            usuario = usuario[:50]
            password = ''
        self.usuario_actual = None
        datos = None
        bloqueo = None
        with self._conexion() as conn:
            conn.execute('SELECT pg_advisory_xact_lock(hashtext(%s))', (usuario,))
            fila = conn.execute('''SELECT id,usuario,password_hash,nombre,rol,activo,
                fecha_creacion,intentos_fallidos,bloqueado_hasta FROM usuarios
                WHERE usuario=%s FOR UPDATE''', (usuario,)).fetchone()
            ahora = datetime.now()
            if fila:
                ident, nombre_usuario, resumen, nombre, rol, activo, creacion, fallos, hasta = fila
                if hasta and hasta <= ahora:
                    fallos, hasta = 0, None
            else:
                # Se aplica la misma respuesta y bloqueo a nombres inexistentes.
                hasta = conn.execute('''SELECT MAX(fecha_hora) + interval '5 minutes'
                    FROM auditoria WHERE usuario=%s AND accion='LOGIN_BLOQUEADO'
                    AND detalle='Bloqueo de 5 minutos.' AND fecha_hora>%s''',
                    (usuario, ahora - timedelta(minutes=5))).fetchone()[0]
                fallos = conn.execute('''SELECT count(*) FROM auditoria WHERE usuario=%s
                    AND accion='LOGIN_FALLIDO' AND fecha_hora>%s''',
                    (usuario, ahora - timedelta(minutes=5))).fetchone()[0]
            if hasta and hasta > ahora:
                bloqueo = math.ceil((hasta - ahora).total_seconds() / 60)
                self._auditar(conn, 'LOGIN_BLOQUEADO', 'Intento durante bloqueo.', usuario)
            else:
                resumen_prueba = fila[2] if fila else 'pbkdf2_sha256$310000$' + '00' * 16 + '$' + '00' * 32
                valida = self.verificar_password(password, resumen_prueba)
                if fila and activo and valida:
                    conn.execute('UPDATE usuarios SET intentos_fallidos=0,bloqueado_hasta=NULL WHERE id=%s', (ident,))
                    self._auditar(conn, 'LOGIN_OK', 'Inicio de sesión.', usuario)
                    datos = dict(id=ident, usuario=nombre_usuario, nombre=nombre, rol=rol, fecha_creacion=creacion)
                else:
                    fallos += 1
                    self._auditar(conn, 'LOGIN_FALLIDO', 'Credenciales inválidas.', usuario)
                    hasta = ahora + timedelta(minutes=5) if fallos >= 3 else None
                    if fila:
                        conn.execute('UPDATE usuarios SET intentos_fallidos=%s,bloqueado_hasta=%s WHERE id=%s', (fallos, hasta, ident))
                    if hasta:
                        bloqueo = 5
                        self._auditar(conn, 'LOGIN_BLOQUEADO', 'Bloqueo de 5 minutos.', usuario)
        if bloqueo:
            raise ErrorAutenticacion(f'Acceso bloqueado temporalmente. Intente de nuevo en {bloqueo} minuto(s).')
        self.usuario_actual = datos
        return datos

    def cerrar_sesion(self):
        if self.usuario_actual:
            self.registrar_auditoria('LOGOUT', 'Cierre de sesión.')
        self.usuario_actual = None

    def listar_usuarios(self):
        with self._conexion() as conn:
            self._administrador(conn)
            filas = conn.execute('''SELECT id,usuario,nombre,rol,activo,fecha_creacion,
                intentos_fallidos,bloqueado_hasta FROM usuarios ORDER BY id''').fetchall()
        campos = ('id','usuario','nombre','rol','activo','fecha_creacion','intentos_fallidos','bloqueado_hasta')
        return [dict(zip(campos, fila)) for fila in filas]

    @staticmethod
    def _validar_usuario(usuario, nombre, rol):
        if not usuario.strip() or not nombre.strip():
            raise ValueError('Complete usuario y nombre.')
        if len(usuario) > 50 or len(nombre) > 100:
            raise ValueError('Usuario: máximo 50 caracteres. Nombre: máximo 100 caracteres.')
        if rol not in ('ADMINISTRADOR', 'OPERADOR'):
            raise ValueError('Rol no válido.')

    def crear_usuario(self, usuario, password, nombre, rol='OPERADOR', activo=True):
        self._validar_usuario(usuario, nombre, rol)
        self.validar_password(password)
        resumen = self.generar_hash_password(password)
        with self._conexion() as conn:
            self._administrador(conn)
            ident = conn.execute('''INSERT INTO usuarios (usuario,password_hash,nombre,rol,activo)
                VALUES (%s,%s,%s,%s,%s) RETURNING id''', (usuario.strip(), resumen, nombre.strip(), rol, activo)).fetchone()[0]
            self._auditar(conn, 'USUARIO_CREADO', f'ID {ident}; usuario {usuario}; rol {rol}.')
        return ident

    @staticmethod
    def _proteger_ultimo_admin(conn, fila):
        if fila[1] == 'ADMINISTRADOR' and fila[2]:
            cantidad = conn.execute("SELECT count(*) FROM usuarios WHERE rol='ADMINISTRADOR' AND activo").fetchone()[0]
            if cantidad <= 1:
                raise ValueError('No puede eliminar, desactivar ni cambiar el rol del último administrador activo.')

    def actualizar_usuario(self, usuario_id, usuario, nombre, rol, activo, password=None, desbloquear=False):
        self._validar_usuario(usuario, nombre, rol)
        if password:
            self.validar_password(password)
        with self._conexion() as conn:
            # Serializa altas/bajas de privilegios para proteger al último administrador.
            conn.execute('LOCK TABLE usuarios IN SHARE ROW EXCLUSIVE MODE')
            self._administrador(conn)
            fila = conn.execute('SELECT usuario,rol,activo FROM usuarios WHERE id=%s', (usuario_id,)).fetchone()
            if not fila:
                raise ValueError('El usuario ya no existe. Actualice la lista.')
            if rol != 'ADMINISTRADOR' or not activo:
                self._proteger_ultimo_admin(conn, fila)
            conn.execute('UPDATE usuarios SET usuario=%s,nombre=%s,rol=%s,activo=%s WHERE id=%s',
                         (usuario.strip(), nombre.strip(), rol, activo, usuario_id))
            if password:
                conn.execute('UPDATE usuarios SET password_hash=%s WHERE id=%s', (self.generar_hash_password(password), usuario_id))
                self._auditar(conn, 'CAMBIO_PASSWORD', f'Restablecimiento administrativo de ID {usuario_id}.')
            if desbloquear:
                conn.execute('UPDATE usuarios SET intentos_fallidos=0,bloqueado_hasta=NULL WHERE id=%s', (usuario_id,))
            self._auditar(conn, 'USUARIO_EDITADO', f'ID {usuario_id}; rol {rol}; activo {activo}; desbloqueo {desbloquear}.')

    def eliminar_usuario(self, usuario_id):
        with self._conexion() as conn:
            conn.execute('LOCK TABLE usuarios IN SHARE ROW EXCLUSIVE MODE')
            self._administrador(conn)
            if usuario_id == self.usuario_actual['id']:
                raise ValueError('No puede eliminar la cuenta con la que está conectado.')
            fila = conn.execute('SELECT usuario,rol,activo FROM usuarios WHERE id=%s', (usuario_id,)).fetchone()
            if not fila:
                raise ValueError('El usuario ya no existe. Actualice la lista.')
            self._proteger_ultimo_admin(conn, fila)
            conn.execute('DELETE FROM usuarios WHERE id=%s', (usuario_id,))
            self._auditar(conn, 'USUARIO_ELIMINADO', f'ID {usuario_id}; usuario {fila[0]}.')

    def obtener_perfil(self):
        if not self.usuario_actual:
            raise ValueError('Debe iniciar sesión.')
        with self._conexion() as conn:
            fila = conn.execute('SELECT id,usuario,nombre,rol,fecha_creacion FROM usuarios WHERE id=%s AND activo',
                                (self.usuario_actual['id'],)).fetchone()
        if not fila:
            raise ValueError('La cuenta está inactiva o ya no existe. Cierre la sesión.')
        return dict(zip(('id','usuario','nombre','rol','fecha_creacion'), fila))

    def cambiar_password(self, actual, nueva, confirmacion):
        if nueva != confirmacion:
            raise ValueError('La nueva contraseña y su confirmación no coinciden.')
        self.validar_password(nueva)
        if not self.usuario_actual:
            raise ValueError('Debe iniciar sesión.')
        with self._conexion() as conn:
            fila = conn.execute('SELECT password_hash FROM usuarios WHERE id=%s AND activo FOR UPDATE', (self.usuario_actual['id'],)).fetchone()
            if not fila or not self.verificar_password(actual, fila[0]):
                raise ValueError('La contraseña actual es incorrecta.')
            conn.execute('UPDATE usuarios SET password_hash=%s WHERE id=%s', (self.generar_hash_password(nueva), self.usuario_actual['id']))
            self._auditar(conn, 'CAMBIO_PASSWORD', 'Cambio de contraseña desde Mi perfil.')

    def leer_parametros(self):
        with self._conexion() as conn:
            return dict(conn.execute('SELECT clave,valor FROM parametros ORDER BY clave').fetchall())

    def obtener_parametro(self, clave, valor_defecto=None):
        return self.leer_parametros().get(clave, valor_defecto)

    def actualizar_parametros(self, parametros):
        valores = validar_parametros(parametros)
        with self._conexion() as conn:
            self._administrador(conn)
            for clave, valor in valores.items():
                conn.execute('''INSERT INTO parametros (clave,valor) VALUES (%s,%s)
                    ON CONFLICT (clave) DO UPDATE SET valor=EXCLUDED.valor''', (clave, str(valor)))
                self._auditar(conn, 'PARAMETRO_ACTUALIZADO', f'{clave}={valor}')

    def actualizar_parametro(self, clave, valor):
        self.actualizar_parametros({clave: valor})

    def eliminar_parametro(self, clave):
        with self._conexion() as conn:
            self._administrador(conn)
            conn.execute('DELETE FROM parametros WHERE clave=%s', (clave,))
            self._auditar(conn, 'PARAMETRO_ACTUALIZADO', f'{clave}: eliminado; se usará el valor por defecto.')

    def leer_auditoria(self, accion='', usuario=''):
        with self._conexion() as conn:
            self._administrador(conn)
            filas = conn.execute('''SELECT fecha_hora,usuario,accion,detalle FROM auditoria
                WHERE (%s='' OR accion=%s) AND (%s='' OR usuario ILIKE %s)
                ORDER BY fecha_hora DESC,id DESC''', (accion, accion, usuario, '%' + usuario + '%')).fetchall()
        return [dict(zip(('fecha_hora','usuario','accion','detalle'), f)) for f in filas]
