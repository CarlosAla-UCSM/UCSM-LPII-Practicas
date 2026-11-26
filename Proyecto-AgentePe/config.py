"""Agente PE - Configuracion cargada desde el archivo .env."""

import os
from pathlib import Path

from dotenv import load_dotenv

RAIZ = Path(__file__).resolve().parent
load_dotenv(RAIZ / ".env")

VERSION = "2.3"


# ============================================================
# SERVIDOR
# ============================================================

SERVIDOR_HOST = os.getenv(
    "AGENTE_SERVIDOR_HOST",
    "0.0.0.0"
)

SERVIDOR_IP = os.getenv(
    "AGENTE_SERVIDOR_IP",
    "127.0.0.1"
)

SERVIDOR_PUERTO = int(
    os.getenv(
        "AGENTE_SERVIDOR_PUERTO",
        "9009"
    )
)


# ============================================================
# CONSOLA WEB
# ============================================================

WEB_HOST = os.getenv(
    "AGENTE_WEB_HOST",
    "127.0.0.1"
)

WEB_PUERTO = int(
    os.getenv(
        "AGENTE_WEB_PUERTO",
        "5000"
    )
)


# ============================================================
# CIFRADO
# ============================================================

CLAVE_MAESTRA = os.getenv(
    "AGENTE_CLAVE_MAESTRA",
    ""
)

# Salt público de versiones anteriores: se acepta para no perder datos, pero se advierte.
SALT_EJEMPLO = "6167656e74655f70655f73616c745f3136"
GENERAR_SALT = "python -c \"import secrets; print(secrets.token_hex(16))\""

SALT_HEX = os.getenv("AGENTE_SALT", "").strip()
SALT = None

if SALT_HEX:
    try:
        SALT = bytes.fromhex(SALT_HEX)
    except ValueError as exc:
        raise ValueError(f"AGENTE_SALT debe ser hexadecimal válido de al menos 16 bytes (32 caracteres). Corrija .env; genere uno con {GENERAR_SALT}.") from exc
    if len(SALT) < 16:
        raise ValueError("AGENTE_SALT debe contener al menos 16 bytes (32 caracteres hexadecimales). Corrija .env.")

SALT_ES_EJEMPLO = SALT_HEX.lower() == SALT_EJEMPLO


# ============================================================
# POSTGRESQL
# ============================================================

DB = {
    "host": os.getenv(
        "DB_HOST",
        "localhost"
    ),
    "port": int(
        os.getenv(
            "DB_PORT",
            "5432"
        )
    ),
    "dbname": os.getenv(
        "DB_NAME",
        "agente_pe"
    ),
    "user": os.getenv(
        "DB_USER",
        "agente_app"
    ),
    "password": os.getenv(
        "DB_PASSWORD",
        ""
    ),
}


# ============================================================
# NOTIFICACION POR CORREO
# ============================================================

SMTP_HOST = os.getenv(
    "SMTP_HOST",
    "smtp.gmail.com"
)

SMTP_PUERTO = int(
    os.getenv(
        "SMTP_PUERTO",
        "587"
    )
)

SMTP_USUARIO = os.getenv(
    "SMTP_USUARIO",
    ""
)

SMTP_CLAVE = os.getenv(
    "SMTP_CLAVE",
    ""
)

SMTP_DESTINO = os.getenv(
    "SMTP_DESTINO",
    ""
)


MENSAJE_ENV = (
    "Copie .env.example como .env "
    "y complete los valores."
)


# ============================================================
# VALIDACION
# ============================================================

def faltantes(*variables):
    valores = {
        "DB_PASSWORD": DB["password"],
        "AGENTE_CLAVE_MAESTRA": CLAVE_MAESTRA,
        "AGENTE_TOKEN_SENSOR": TOKEN_SENSOR,
        "AGENTE_SALT": SALT_HEX,
    }

    return [
        variable
        for variable in variables
        if not valores.get(variable)
    ]
TOKEN_SENSOR = os.getenv("AGENTE_TOKEN_SENSOR", "")
HUELLA_SERVIDOR = os.getenv("AGENTE_HUELLA_SERVIDOR", "")
INTERFAZ = os.getenv("AGENTE_INTERFAZ", "Wi-Fi")
DHCP_AUTORIZADOS = [s.strip() for s in os.getenv("AGENTE_DHCP_AUTORIZADOS", "").split(",") if s.strip()]
WEB_INACTIVIDAD_MIN = int(os.getenv("AGENTE_WEB_INACTIVIDAD_MIN", "30"))
WEB_SESION_MAX_HORAS = int(os.getenv("AGENTE_WEB_SESION_MAX_HORAS", "8"))


def advertencias():
    avisos = []
    if SALT_ES_EJEMPLO:
        avisos.append("AGENTE_SALT usa el valor público del ejemplo. En una instalación nueva genere uno propio con "
                      f"{GENERAR_SALT}; cambiarlo en una base existente impide descifrar las alertas anteriores.")
    return avisos
