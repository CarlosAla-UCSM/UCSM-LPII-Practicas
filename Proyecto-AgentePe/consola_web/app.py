"""
Agente PE - Consola web de administración
=========================================

Versión web de la consola del NIDS Agente PE (Flask). Usa db/database.py sin
cambios: login, roles, alertas cifradas, integridad, usuarios, parámetros,
auditoría y exportación CSV.

Uso:
    python consola_web/app.py
    python consola_web/app.py --puerto 8080 --sin-navegador
    python consola_web/app.py --host 0.0.0.0
"""

import argparse
import copy
import hmac
import io
import os
import re
import secrets
import sys
import tempfile
import threading
import webbrowser
from collections import Counter
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from flask import Flask, jsonify, redirect, render_template, request, send_file, session, url_for

import config
from db.database import ACCIONES_AUDITORIA, BaseDatos, ErrorAutenticacion, ErrorBaseDatos
from sensor.detection_engine import PARAMETROS_DEFECTO, TIPOS_ATAQUE

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=64 * 1024,
)
app.json.ensure_ascii = False

SEVERIDADES = {
    "CRITICA": {"nombre": "Crítica", "icono": "octagon-alert", "tono": "critica"},
    "ALTA": {"nombre": "Alta", "icono": "triangle-alert", "tono": "alta"},
    "MEDIA": {"nombre": "Media", "icono": "info", "tono": "media"},
}
NOMBRE_ROL = {"ADMINISTRADOR": "Administrador", "OPERADOR": "Operador"}
PARAMETROS_INFO = [
    ("UMBRAL_PUERTOS", "Umbral de puertos", "puertos",
     "Puertos distintos desde un mismo origen que activan la alerta de escaneo.", "Entero mayor que cero."),
    ("VENTANA_ESCANEO", "Ventana de escaneo", "segundos",
     "Tiempo en el que se cuentan los puertos distintos de un escaneo.", "Entero mayor que cero."),
    ("UMBRAL_SYN", "Umbral SYN", "SYN por segundo",
     "SYN por segundo hacia un mismo destino a partir de los cuales se evalúa el SYN Flood, junto con la proporción de conexiones semiabiertas.",
     "Entero mayor que cero."),
    ("SIGMA_ANOMALIA", "Sigma de anomalía", "desviaciones",
     "Desviaciones estándar sobre la media que se consideran tráfico anómalo.",
     "Número mayor que cero; admite decimales."),
    ("MIN_MUESTRAS", "Mínimo de muestras", "muestras",
     "Muestras de tráfico necesarias antes de evaluar anomalías.", "Entero entre 2 y 100."),
    ("PROPORCION_SEMIABIERTAS", "Proporción de conexiones semiabiertas", "de 0 a 1",
     "Fracción de los SYN de un segundo que no completan el handshake para confirmar un SYN Flood.",
     "Número mayor que 0 y hasta 1; admite decimales."),
    ("UMBRAL_SIGILOSO", "Umbral de escaneo sigiloso", "puertos",
     "Puertos distintos con paquetes NULL, FIN o Xmas desde un origen que activan la alerta.", "Entero mayor que cero."),
    ("UMBRAL_HOSTS", "Umbral de equipos", "equipos",
     "Equipos distintos contactados por un origen (mismo puerto TCP o ping) para Escaneo horizontal y Ping Sweep.",
     "Entero mayor que cero."),
    ("UMBRAL_UDP", "Umbral UDP", "paquetes por segundo",
     "Paquetes UDP hacia un mismo destino que activan la alerta de UDP Flood.", "Entero mayor que cero."),
    ("UMBRAL_ICMP", "Umbral ICMP", "pings por segundo",
     "Solicitudes de eco ICMP hacia un mismo destino que activan la alerta de ICMP Flood.", "Entero mayor que cero."),
    ("UMBRAL_MAC", "Umbral de MAC nuevas", "direcciones",
     "Direcciones MAC nuevas dentro de la ventana de escaneo que activan la alerta de MAC Flooding.",
     "Entero mayor que cero."),
    ("UMBRAL_DNS", "Umbral DNS", "consultas en 60 s",
     "Consultas DNS sospechosas (nombres largos o aleatorios, TXT) hacia un mismo dominio para DNS Tunneling.",
     "Entero mayor que cero."),
]
TONO_AUDITORIA = {
    "LOGIN_OK": ("ok", "circle-check"), "LOGIN_FALLIDO": ("alta", "circle-alert"),
    "LOGIN_BLOQUEADO": ("critica", "lock"), "LOGOUT": ("neutro", "log-out"),
    "USUARIO_CREADO": ("media", "user-plus"), "USUARIO_EDITADO": ("media", "user-cog"),
    "USUARIO_ELIMINADO": ("alta", "trash-2"), "PARAMETRO_ACTUALIZADO": ("media", "sliders-horizontal"),
    "EXPORTACION_CSV": ("neutro", "download"), "CAMBIO_PASSWORD": ("media", "key-round"),
    "VERIFICACION_INTEGRIDAD": ("ok", "shield-check"),
}
MENSAJE_FECHA = "Fecha inválida. Ingrese fechas válidas con formato AAAA-MM-DD."
MENSAJE_RANGO = "Rango inválido. La fecha desde no puede ser posterior a la fecha hasta."

_base = None
_error_conexion = None
_candado = threading.Lock()


# ------------------------------------------------------------ conexión y sesión

def base():
    global _base, _error_conexion
    with _candado:
        if _base is None:
            try:
                candidata = BaseDatos()
                candidata.comprobar_conexion()
            except ErrorBaseDatos as exc:
                _error_conexion = str(exc)
                return None
            _base, _error_conexion = candidata, None
        return _base


def db_sesion():
    actual = base()
    if actual is None:
        raise ErrorBaseDatos(_error_conexion or "No se pudo conectar con PostgreSQL.")
    db = copy.copy(actual)
    db.usuario_actual = dict(session["usuario"]) if "usuario" in session else None
    return db


def token_csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def mensaje_error(error):
    if isinstance(error, (ErrorBaseDatos, ValueError)):
        return str(error)
    if isinstance(error, OSError):
        return "No se pudo acceder al archivo temporal de exportación."
    return "No se pudo completar la operación. Vuelva a intentarlo."


def error_api(error, estado=400, campo=None):
    return jsonify(ok=False, error=mensaje_error(error) if not isinstance(error, str) else error, campo=campo), estado


app.jinja_env.globals.update(token_csrf=token_csrf, SEVERIDADES=SEVERIDADES, NOMBRE_ROL=NOMBRE_ROL,
                             VERSION=config.VERSION)


@app.before_request
def verificar_csrf():
    if request.method == "POST":
        enviado = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        esperado = session.get("csrf", "")
        if not enviado or not esperado or not hmac.compare_digest(enviado, esperado):
            if request.path.startswith("/api/"):
                return error_api("La sesión expiró o el formulario ya no es válido. Recargue la página.", 400)
            return redirect(url_for("ingresar", aviso="expirada"))


@app.after_request
def cabeceras_seguridad(respuesta):
    respuesta.headers.setdefault("X-Content-Type-Options", "nosniff")
    respuesta.headers.setdefault("X-Frame-Options", "DENY")
    respuesta.headers.setdefault("Referrer-Policy", "same-origin")
    respuesta.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    if request.path.startswith("/api/") or request.endpoint in ("exportar",):
        respuesta.headers["Cache-Control"] = "no-store"
    return respuesta


def requiere_sesion(admin=False, mensaje=None, api=False):
    def decorador(funcion):
        @wraps(funcion)
        def envoltura(*args, **kwargs):
            if base() is None:
                if api:
                    return error_api(_error_conexion or "No se pudo conectar con PostgreSQL.", 503)
                return redirect(url_for("conexion"))
            if "usuario" not in session:
                if api:
                    return jsonify(ok=False, error="Debe iniciar sesión.", sesion=False), 401
                return redirect(url_for("ingresar"))
            if sesion_vencida():
                session.clear()
                if api:
                    return jsonify(ok=False, error="La sesión expiró por inactividad.", sesion=False,
                                   aviso="expirada"), 401
                return redirect(url_for("ingresar", aviso="expirada"))
            respuesta = refrescar_perfil(api)
            if respuesta is not None:
                return respuesta
            if admin and session["usuario"]["rol"] != "ADMINISTRADOR":
                if api:
                    return error_api(mensaje or "Acceso denegado.", 403)
                return render_template("acceso_denegado.html", mensaje=mensaje, **contexto("")), 403
            return funcion(*args, **kwargs)
        return envoltura
    return decorador


def sesion_vencida():
    """Cierra por inactividad o por duración máxima. Las consultas automáticas no cuentan como actividad."""
    ahora = datetime.now().timestamp()
    inicio = session.get("inicio", 0)
    actividad = session.get("actividad", 0)
    if (ahora - actividad > config.WEB_INACTIVIDAD_MIN * 60
            or ahora - inicio > config.WEB_SESION_MAX_HORAS * 3600):
        return True
    if request.headers.get("X-Agente-Sondeo") != "1":
        session["actividad"] = ahora
    return False


def refrescar_perfil(api=False):
    db = db_sesion()
    try:
        perfil = db.obtener_perfil()
    except ValueError:
        session.clear()
        if api:
            return jsonify(ok=False, error="La cuenta está inactiva o ya no existe.", sesion=False,
                           aviso="inactiva"), 401
        return redirect(url_for("ingresar", aviso="inactiva"))
    except ErrorBaseDatos:
        return None
    session["usuario"] = {"id": perfil["id"], "usuario": perfil["usuario"], "nombre": perfil["nombre"],
                          "rol": perfil["rol"]}
    return None


def contexto(vista, **extra):
    usuario = session.get("usuario", {})
    actual = base()
    datos = dict(vista=vista, usuario=usuario, rol=usuario.get("rol"),
                 destino=actual.destino if actual else "", ultimo_id=session.get("ultimo_id", 0))
    datos.update(extra)
    return datos


# ------------------------------------------------------------ cálculo de datos

def fecha_de(alerta):
    try:
        return datetime.strptime(alerta["fecha"], "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def alerta_publica(alerta, completa=False):
    datos = {c: alerta[c] for c in ("id", "fecha", "tipo", "severidad", "origen", "destino", "detalle")}
    datos["error_cifrado"] = alerta["origen"] == "[ERROR DE CIFRADO]"
    if completa:
        datos["hash_integridad"] = (alerta.get("hash_integridad") or "").strip()
    return datos


def estado(alertas, desde):
    ultimo = max([a["id"] for a in alertas] or [0])
    nuevas = []
    if desde is not None:
        nuevas = [alerta_publica(a) for a in sorted(alertas, key=lambda a: a["id"])
                  if a["id"] > desde and a["severidad"] == "CRITICA"][-5:]
    return {"ok": True, "actualizado": datetime.now().strftime("%H:%M:%S"), "ultimo_id": ultimo,
            "nuevas_criticas": nuevas}


def resumen(alertas):
    ahora = datetime.now()
    hace_24, hace_1 = ahora - timedelta(hours=24), ahora - timedelta(hours=1)
    fechas = {a["id"]: fecha_de(a) for a in alertas}
    ultimas_24 = [a for a in alertas if (fechas[a["id"]] or datetime.min) >= hace_24]
    ultima_hora = [a for a in alertas if (fechas[a["id"]] or datetime.min) >= hace_1]
    conteo, conteo_24 = Counter(a["severidad"] for a in alertas), Counter(a["severidad"] for a in ultimas_24)
    kpis = {"TOTAL": {"valor": len(alertas), "pie": f"{len(ultimas_24)} en las últimas 24 h"}}
    for sev in SEVERIDADES:
        kpis[sev] = {"valor": conteo.get(sev, 0), "pie": f"{conteo_24.get(sev, 0)} en las últimas 24 h"}

    criticas = [a for a in ultima_hora if a["severidad"] == "CRITICA"]
    altas = [a for a in ultima_hora if a["severidad"] == "ALTA"]
    if criticas or altas:
        lista, tono = (criticas, "critica") if criticas else (altas, "alta")
        n, ultima = len(lista), lista[0]
        titulo = (f"{n} alerta{'s' if n != 1 else ''} crítica{'s' if n != 1 else ''} en la última hora" if criticas
                  else f"{n} alerta{'s' if n != 1 else ''} de severidad alta en la última hora")
        franja = {"tono": tono, "icono": "siren" if criticas else "triangle-alert", "titulo": titulo,
                  "texto": f"La más reciente: {ultima['tipo']} desde {ultima['origen']} a las {ultima['fecha'][11:16]}.",
                  "accion": "Ver alertas críticas" if criticas else "Ver alertas altas",
                  "enlace": url_for("alertas", severidad="CRITICA" if criticas else "ALTA")}
    else:
        franja = {"tono": "normal", "icono": "shield-check",
                  "titulo": "Sin alertas críticas ni altas en la última hora",
                  "texto": (f"Última alerta registrada: {alertas[0]['tipo']}, el {alertas[0]['fecha'][:16]}."
                            if alertas else "Aún no se han registrado alertas. El sensor reportará aquí cualquier ataque."),
                  "accion": "Ver historial", "enlace": url_for("alertas")}

    inicio = ahora.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    horas = [(inicio + timedelta(hours=i)) for i in range(24)]
    series = {sev: [0] * 24 for sev in SEVERIDADES}
    for a in ultimas_24:
        fecha = fechas[a["id"]]
        indice = int((fecha.replace(minute=0, second=0) - inicio).total_seconds() // 3600) if fecha else -1
        if 0 <= indice < 24 and a["severidad"] in series:
            series[a["severidad"]][indice] += 1
    actividad = {"etiquetas": [h.strftime("%H:%M") for h in horas],
                 "rangos": [f"{h:%H:%M} a {h + timedelta(hours=1):%H:%M}" for h in horas],
                 "series": series}
    conteo_tipos = Counter(a["tipo"] for a in alertas)
    tipos = sorted(({"tipo": t, "severidad": s, "total": conteo_tipos[t]} for t, s in TIPOS_ATAQUE.items() if conteo_tipos.get(t)),
                   key=lambda x: (-x["total"], x["tipo"]))
    return {"kpis": kpis, "franja": franja, "actividad": actividad, "tipos": tipos,
            "recientes": [alerta_publica(a) for a in alertas[:60]]}


def filtros_de(origen):
    return {"severidad": origen.get("severidad", "") if origen.get("severidad", "") in SEVERIDADES else "",
            "tipo": origen.get("tipo", "") if origen.get("tipo", "") in TIPOS_ATAQUE else "",
            "desde": origen.get("desde", "").strip(), "hasta": origen.get("hasta", "").strip(),
            "ip": origen.get("ip", "").strip()[:64]}


def validar_fechas(filtros):
    for clave in ("desde", "hasta"):
        valor = filtros[clave]
        if valor:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", valor):
                return MENSAJE_FECHA, clave
            try:
                datetime.strptime(valor, "%Y-%m-%d")
            except ValueError:
                return MENSAJE_FECHA, clave
    if filtros["desde"] and filtros["hasta"] and filtros["desde"] > filtros["hasta"]:
        return MENSAJE_RANGO, "desde"
    return None, None


def filtrar(alertas, f):
    ip = f["ip"].lower()
    return [a for a in alertas
            if (not f["severidad"] or a["severidad"] == f["severidad"])
            and (not f["tipo"] or a["tipo"] == f["tipo"])
            and (not f["desde"] or a["fecha"][:10] >= f["desde"])
            and (not f["hasta"] or a["fecha"][:10] <= f["hasta"])
            and (not ip or ip in a["origen"].lower() or ip in a["destino"].lower())]


def entero_o_none(valor):
    try:
        return int(valor)
    except (TypeError, ValueError):
        return None


def usuario_publico(u):
    ahora = datetime.now()
    bloqueado = bool(u["bloqueado_hasta"] and u["bloqueado_hasta"] > ahora)
    return {"id": u["id"], "usuario": u["usuario"], "nombre": u["nombre"], "rol": u["rol"],
            "rol_nombre": NOMBRE_ROL.get(u["rol"], u["rol"]), "activo": bool(u["activo"]),
            "fecha_creacion": u["fecha_creacion"].strftime("%Y-%m-%d %H:%M") if u["fecha_creacion"] else "",
            "bloqueado": bloqueado,
            "bloqueado_hasta": u["bloqueado_hasta"].strftime("%Y-%m-%d %H:%M") if bloqueado else ""}


# ------------------------------------------------------------ páginas públicas

@app.route("/")
def inicio():
    return redirect(url_for("panel" if "usuario" in session else "ingresar"))


@app.route("/conexion")
def conexion():
    if base() is not None:
        return redirect(url_for("inicio"))
    return render_template("error_conexion.html", mensaje=_error_conexion), 503


@app.route("/ingresar", methods=["GET", "POST"])
def ingresar():
    if base() is None:
        return redirect(url_for("conexion"))
    if "usuario" in session and request.method == "GET":
        return redirect(url_for("panel"))
    avisos = {"cerrada": ("ok", "La sesión se cerró correctamente."),
              "inactiva": ("critica", "La cuenta está inactiva o ya no existe."),
              "expirada": ("alta", "La sesión expiró. Vuelva a iniciar sesión.")}
    aviso = avisos.get(request.args.get("aviso", ""))
    usuario = ""
    if request.method == "POST":
        usuario = request.form.get("usuario", "").strip()
        password = request.form.get("password", "")
        if not usuario or not password:
            aviso = ("critica", "Ingrese usuario y contraseña.")
        else:
            db = db_sesion()
            try:
                datos = db.autenticar_usuario(usuario, password)
            except ErrorAutenticacion as exc:
                aviso = ("alta", str(exc))
            except ErrorBaseDatos as exc:
                aviso = ("critica", str(exc))
            else:
                if datos:
                    try:
                        ultimo = max([a["id"] for a in db.leer_alertas(limite=None)] or [0])
                    except ErrorBaseDatos:
                        ultimo = 0
                    session.clear()
                    session["usuario"] = {"id": datos["id"], "usuario": datos["usuario"], "nombre": datos["nombre"],
                                          "rol": datos["rol"]}
                    session["ultimo_id"] = ultimo
                    session["inicio"] = session["actividad"] = datetime.now().timestamp()
                    token_csrf()
                    return redirect(url_for("panel"))
                aviso = ("critica", "Usuario o contraseña incorrectos.")
    return render_template("login.html", aviso=aviso, usuario=usuario)


@app.route("/salir", methods=["POST"])
def salir():
    if "usuario" in session:
        try:
            db_sesion().cerrar_sesion()
        except ErrorBaseDatos as exc:
            return render_template("error_cierre.html", mensaje=str(exc), **contexto("")), 503
    session.clear()
    return redirect(url_for("ingresar", aviso="cerrada"))


# ------------------------------------------------------------ panel y alertas

@app.route("/panel")
@requiere_sesion()
def panel():
    error = None
    try:
        datos = resumen(db_sesion().leer_alertas(limite=None))
    except ErrorBaseDatos as exc:
        datos, error = resumen([]), str(exc)
    return render_template("dashboard.html", datos=datos, error=error, tipos=TIPOS_ATAQUE,
                           **contexto("panel", fuente=url_for("api_resumen")))


@app.route("/alertas")
@requiere_sesion()
def alertas():
    filtros = filtros_de(request.args)
    error_filtro, campo = validar_fechas(filtros)
    return render_template("alertas.html", filtros=filtros, error_filtro=error_filtro, campo_error=campo,
                           tipos=TIPOS_ATAQUE, **contexto("alertas", fuente=url_for("api_alertas")))


@app.route("/alertas/exportar", methods=["POST"])
@requiere_sesion(api=True)
def exportar():
    descriptor, ruta = tempfile.mkstemp(suffix=".csv", prefix="agente_pe_")
    os.close(descriptor)
    try:
        cantidad = db_sesion().exportar_csv(ruta)
        contenido = Path(ruta).read_bytes()
    except Exception as exc:
        return error_api(exc, 500)
    finally:
        try:
            os.remove(ruta)
        except OSError:
            pass
    respuesta = send_file(io.BytesIO(contenido), mimetype="text/csv", as_attachment=True,
                          download_name=f"alertas_agente_pe_{datetime.now():%Y%m%d_%H%M}.csv")
    respuesta.headers["X-Cantidad"] = str(cantidad)
    return respuesta


@app.route("/api/estado")
@requiere_sesion(api=True)
def api_estado():
    try:
        lista = db_sesion().leer_alertas(limite=None)
    except ErrorBaseDatos as exc:
        return error_api(exc, 503)
    return jsonify(estado(lista, entero_o_none(request.args.get("desde"))))


@app.route("/api/resumen")
@requiere_sesion(api=True)
def api_resumen():
    try:
        lista = db_sesion().leer_alertas(limite=None)
    except ErrorBaseDatos as exc:
        return error_api(exc, 503)
    datos = estado(lista, entero_o_none(request.args.get("desde")))
    datos.update(resumen(lista))
    return jsonify(datos)


@app.route("/api/alertas")
@requiere_sesion(api=True)
def api_alertas():
    filtros = filtros_de(request.args)
    error_filtro, campo = validar_fechas(filtros)
    if error_filtro:
        return error_api(error_filtro, 400, campo)
    try:
        lista = db_sesion().leer_alertas(limite=None)
    except ErrorBaseDatos as exc:
        return error_api(exc, 503)
    datos = estado(lista, entero_o_none(request.args.get("ultimo")))
    filtradas = filtrar(lista, filtros)
    datos.update(total=len(lista), alertas=[alerta_publica(a) for a in filtradas])
    return jsonify(datos)


@app.route("/api/alertas/<int:ident>")
@requiere_sesion(api=True)
def api_alerta(ident):
    try:
        lista = db_sesion().leer_alertas(limite=None)
    except ErrorBaseDatos as exc:
        return error_api(exc, 503)
    alerta = next((a for a in lista if a["id"] == ident), None)
    if not alerta:
        return error_api("La alerta ya no existe.", 404)
    return jsonify(ok=True, alerta=alerta_publica(alerta, completa=True))


@app.route("/api/integridad", methods=["POST"])
@requiere_sesion(api=True)
def api_integridad():
    try:
        resultado = db_sesion().verificar_integridad()
    except Exception as exc:
        return error_api(exc, 503)
    return jsonify(ok=True, **resultado)


# ------------------------------------------------------------ usuarios

MENSAJE_USUARIOS = "Solo los administradores pueden gestionar usuarios."


@app.route("/usuarios")
@requiere_sesion(admin=True, mensaje=MENSAJE_USUARIOS)
def usuarios():
    error, lista = None, []
    try:
        lista = [usuario_publico(u) for u in db_sesion().listar_usuarios()]
    except Exception as exc:
        error = mensaje_error(exc)
    return render_template("usuarios.html", usuarios=lista, error=error, **contexto("usuarios"))


@app.route("/api/usuarios")
@requiere_sesion(admin=True, mensaje=MENSAJE_USUARIOS, api=True)
def api_usuarios():
    try:
        return jsonify(ok=True, usuarios=[usuario_publico(u) for u in db_sesion().listar_usuarios()])
    except Exception as exc:
        return error_api(exc, 403 if isinstance(exc, ValueError) else 503)


def campo_de_error(mensaje):
    if "nombre de usuario ya existe" in mensaje:
        return "usuario"
    if mensaje.startswith("La contraseña"):
        return "password"
    return None


@app.route("/api/usuarios", methods=["POST"])
@requiere_sesion(admin=True, mensaje=MENSAJE_USUARIOS, api=True)
def api_crear_usuario():
    datos = request.get_json(silent=True) or {}
    usuario, nombre = str(datos.get("usuario", "")).strip(), str(datos.get("nombre", "")).strip()
    password = str(datos.get("password", ""))
    rol = datos.get("rol", "OPERADOR")
    if not usuario or not nombre:
        return error_api("Complete usuario y nombre.", 400, "usuario" if not usuario else "nombre")
    if not password:
        return error_api("Debe establecer una contraseña.", 400, "password")
    try:
        db_sesion().crear_usuario(usuario, password, nombre, rol, activo=bool(datos.get("activo", True)))
    except Exception as exc:
        mensaje = mensaje_error(exc)
        return error_api(mensaje, 400, campo_de_error(mensaje))
    return jsonify(ok=True, mensaje="Los datos del usuario fueron guardados.")


@app.route("/api/usuarios/<int:ident>", methods=["POST"])
@requiere_sesion(admin=True, mensaje=MENSAJE_USUARIOS, api=True)
def api_editar_usuario(ident):
    datos = request.get_json(silent=True) or {}
    usuario, nombre = str(datos.get("usuario", "")).strip(), str(datos.get("nombre", "")).strip()
    password = str(datos.get("password", "")) or None
    rol, activo = datos.get("rol", "OPERADOR"), bool(datos.get("activo", True))
    if not usuario or not nombre:
        return error_api("Complete usuario y nombre.", 400, "usuario" if not usuario else "nombre")
    db = db_sesion()
    try:
        db.actualizar_usuario(ident, usuario, nombre, rol, activo, password, desbloquear=bool(datos.get("desbloquear")))
    except Exception as exc:
        mensaje = mensaje_error(exc)
        return error_api(mensaje, 400, campo_de_error(mensaje))
    respuesta = {"ok": True, "mensaje": "Los datos del usuario fueron guardados."}
    if ident == session["usuario"]["id"]:
        if not activo:
            try:
                db.cerrar_sesion()
            except ErrorBaseDatos:
                pass
            session.clear()
            respuesta["redirigir"] = url_for("ingresar", aviso="inactiva")
        else:
            session["usuario"].update(usuario=usuario, nombre=nombre, rol=rol)
            session.modified = True
            if rol != "ADMINISTRADOR":
                respuesta["redirigir"] = url_for("panel")
    return jsonify(respuesta)


@app.route("/api/usuarios/<int:ident>/eliminar", methods=["POST"])
@requiere_sesion(admin=True, mensaje=MENSAJE_USUARIOS, api=True)
def api_eliminar_usuario(ident):
    if ident == session["usuario"]["id"]:
        return error_api("No puede eliminar la cuenta con la que está conectado.", 400)
    try:
        db_sesion().eliminar_usuario(ident)
    except Exception as exc:
        return error_api(exc, 400)
    return jsonify(ok=True, mensaje="El usuario fue eliminado.")


# ------------------------------------------------------------ parámetros

MENSAJE_PARAMETROS = "Solo los administradores pueden modificar parámetros."


@app.route("/parametros")
@requiere_sesion(admin=True, mensaje=MENSAJE_PARAMETROS)
def parametros():
    error, valores = None, {}
    try:
        valores = dict(PARAMETROS_DEFECTO, **db_sesion().leer_parametros())
    except Exception as exc:
        error = mensaje_error(exc)
    return render_template("parametros.html", valores=valores, error=error, info=PARAMETROS_INFO,
                           defecto=PARAMETROS_DEFECTO, tipos=TIPOS_ATAQUE, **contexto("parametros"))


@app.route("/api/parametros", methods=["POST"])
@requiere_sesion(admin=True, mensaje=MENSAJE_PARAMETROS, api=True)
def api_parametros():
    datos = request.get_json(silent=True) or {}
    valores = {clave: str(datos[clave]).strip() for clave, *_ in PARAMETROS_INFO if clave in datos}
    if not valores:
        return error_api("No se recibió ningún parámetro para guardar.", 400)
    try:
        db_sesion().actualizar_parametros(valores)
    except Exception as exc:
        mensaje = mensaje_error(exc)
        return error_api(mensaje, 400, next((c for c in valores if c in mensaje), None))
    return jsonify(ok=True, mensaje="Los sensores los recibirán en unos 5 segundos.")


# ------------------------------------------------------------ auditoría

@app.route("/auditoria")
@requiere_sesion(admin=True, mensaje="Solo los administradores pueden consultar la auditoría.")
def auditoria():
    accion = request.args.get("accion", "")
    accion = accion if accion in ACCIONES_AUDITORIA else ""
    usuario = request.args.get("usuario", "").strip()[:50]
    error, filas = None, []
    try:
        filas = db_sesion().leer_auditoria(accion, usuario)
    except Exception as exc:
        error = mensaje_error(exc)
    eventos = [{"fecha": f["fecha_hora"].strftime("%Y-%m-%d %H:%M:%S"), "usuario": f["usuario"],
                "accion": f["accion"], "detalle": f["detalle"],
                "tono": TONO_AUDITORIA.get(f["accion"], ("neutro", "info"))[0],
                "icono": TONO_AUDITORIA.get(f["accion"], ("neutro", "info"))[1]} for f in filas]
    return render_template("auditoria.html", eventos=eventos, error=error, accion=accion, filtro_usuario=usuario,
                           acciones=ACCIONES_AUDITORIA, **contexto("auditoria"))


@app.route("/api/auditoria/verificar", methods=["POST"])
@requiere_sesion(admin=True, mensaje="Solo los administradores pueden verificar la auditoría.", api=True)
def api_verificar_auditoria():
    try:
        resultado = db_sesion().verificar_auditoria()
    except Exception as exc:
        return error_api(exc, 503 if isinstance(exc, ErrorBaseDatos) else 400)
    return jsonify(ok=True, **resultado)


# ------------------------------------------------------------ mi perfil

@app.route("/perfil")
@requiere_sesion()
def perfil():
    error, datos = None, None
    try:
        datos = db_sesion().obtener_perfil()
    except Exception as exc:
        error = mensaje_error(exc)
    return render_template("perfil.html", perfil=datos, error=error, **contexto("perfil"))


@app.route("/api/perfil/password", methods=["POST"])
@requiere_sesion(api=True)
def api_password():
    datos = request.get_json(silent=True) or {}
    try:
        db_sesion().cambiar_password(str(datos.get("actual", "")), str(datos.get("nueva", "")),
                                     str(datos.get("confirmacion", "")))
    except Exception as exc:
        mensaje = mensaje_error(exc)
        campo = ("actual" if "actual es incorrecta" in mensaje else "confirmacion" if "no coinciden" in mensaje
                 else "nueva" if mensaje.startswith("La contraseña debe") else None)
        return error_api(mensaje, 400, campo)
    return jsonify(ok=True, mensaje="Su contraseña fue cambiada correctamente.")


@app.errorhandler(404)
def no_encontrado(_):
    if request.path.startswith("/api/"):
        return error_api("Recurso no encontrado.", 404)
    return redirect(url_for("inicio"))


def principal():
    parser = argparse.ArgumentParser(description="Consola web de Agente PE")
    parser.add_argument("--host", default=config.WEB_HOST,
                        help=f"Dirección de escucha (por defecto {config.WEB_HOST}, variable AGENTE_WEB_HOST)")
    parser.add_argument("--puerto", type=int, default=config.WEB_PUERTO,
                        help=f"Puerto HTTP (por defecto {config.WEB_PUERTO}, variable AGENTE_WEB_PUERTO)")
    parser.add_argument("--sin-navegador", action="store_true", help="No abrir el navegador al iniciar")
    args = parser.parse_args()
    direccion = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{args.puerto}"
    print("=" * 60)
    print(f" AGENTE PE v{config.VERSION} - CONSOLA WEB")
    print("=" * 60)
    if base() is None:
        print(f"[!] PostgreSQL no disponible: {_error_conexion}")
        print("[!] La consola mostrará la pantalla de error hasta que la conexión se restablezca.")
    else:
        print(f"[+] Conectado a PostgreSQL {base().destino}")
    for aviso in config.advertencias():
        print(f"[!] {aviso}")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("[!] La consola acepta conexiones de otros equipos. Úsela solo en la red de laboratorio.")
    try:
        from waitress import create_server
    except ImportError:
        create_server = None
    try:
        servidor = create_server(app, host=args.host, port=args.puerto, threads=6, ident="AgentePE") if create_server else None
    except OSError as exc:
        print(f"[!] No se pudo usar {args.host}:{args.puerto}: {exc.strerror or exc}.")
        print("[!] El puerto puede estar en uso. Cierre el programa que lo ocupa o use --puerto con otro valor.")
        sys.exit(1)
    print(f"[+] Abra {direccion} en el navegador. Presione Ctrl+C para detener la consola.")
    if not args.sin_navegador:
        threading.Timer(1.2, lambda: webbrowser.open(direccion)).start()
    if servidor is None:
        app.run(host=args.host, port=args.puerto, threaded=True, debug=False)
        return
    try:
        servidor.run()
    except KeyboardInterrupt:
        print("\n[+] Consola web detenida.")


if __name__ == "__main__":
    principal()
