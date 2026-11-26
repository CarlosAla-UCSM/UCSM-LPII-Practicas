"""Agente PE - Inicializacion de la base de datos."""

import os
import sys
from pathlib import Path

import psycopg
from dotenv import load_dotenv

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
load_dotenv(RAIZ / ".env")
import config
from db.database import BaseDatos

DB = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "5432")),
    "dbname": os.getenv("DB_NAME", "agente_pe"),
    "user": os.getenv("DB_USER", "agente_app"),
    "password": os.getenv("DB_PASSWORD", ""),
}

ADMIN_USUARIO = os.getenv(
    "AGENTE_ADMIN_USUARIO",
    "admin"
)

ADMIN_PASSWORD = os.getenv(
    "AGENTE_ADMIN_PASSWORD",
    ""
)

ADMIN_NOMBRE = os.getenv(
    "AGENTE_ADMIN_NOMBRE",
    "Administrador"
)

ESQUEMA = Path(__file__).resolve().parent / "02_esquema.sql"


def propietario_externo(conn):
    """Con permisos mínimos (03_permisos_minimos.sql) las tablas pertenecen a otro rol."""
    fila = conn.execute(
        "SELECT tableowner FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'usuarios'"
    ).fetchone()
    actual = conn.execute("SELECT current_user").fetchone()[0]
    return fila[0] if fila and fila[0] != actual else None


def ejecutar_esquema(conn):
    sql = ESQUEMA.read_text(
        encoding="utf-8"
    )

    sentencias = [
        sentencia.strip()
        for sentencia in sql.split(";")
        if sentencia.strip()
    ]

    with conn.cursor() as cur:
        for sentencia in sentencias:
            cur.execute(sentencia)

    conn.commit()


def generar_hash_password(password):
    BaseDatos.validar_password(password)
    return BaseDatos.generar_hash_password(password)


def crear_administrador(conn):
    if not ADMIN_PASSWORD:
        print(
            "[!] AGENTE_ADMIN_PASSWORD no esta definido."
        )
        print(
            "[!] No se creo el administrador inicial."
        )
        return

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT COUNT(*)
            FROM usuarios
            WHERE rol = 'ADMINISTRADOR'
            """
        )

        cantidad = cur.fetchone()[0]

        if cantidad > 0:
            print(
                "[+] Ya existe un administrador."
            )
            return

        password_hash = generar_hash_password(
            ADMIN_PASSWORD
        )

        cur.execute(
            """
            INSERT INTO usuarios (
                usuario,
                password_hash,
                nombre,
                rol,
                activo
            )
            VALUES (%s, %s, %s, 'ADMINISTRADOR', TRUE)
            """,
            (
                ADMIN_USUARIO,
                password_hash,
                ADMIN_NOMBRE
            )
        )
        BaseDatos()._auditar(conn, 'USUARIO_CREADO', f'Administrador inicial: {ADMIN_USUARIO}.', usuario='sistema')

    conn.commit()

    print(
        f"[+] Administrador inicial creado: "
        f"{ADMIN_USUARIO}"
    )


def mostrar_tablas(conn):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'public'
            ORDER BY table_name
            """
        )

        tablas = [
            fila[0]
            for fila in cur.fetchall()
        ]

    print("\nTablas disponibles:")

    for tabla in tablas:
        print(f"  - {tabla}")


def main():
    if not DB["password"]:
        raise SystemExit(
            "[!] DB_PASSWORD no esta definido en .env."
        )

    faltantes = config.faltantes("AGENTE_CLAVE_MAESTRA", "AGENTE_SALT")
    if faltantes:
        raise SystemExit(
            "[!] Faltan variables en .env: " + ", ".join(faltantes)
            + f". Genere el salt con {config.GENERAR_SALT}."
        )
    for aviso in config.advertencias():
        print(f"[!] {aviso}")

    print("=" * 60)
    print(" AGENTE PE - INICIALIZACION DE BASE DE DATOS")
    print("=" * 60)

    try:
        with psycopg.connect(
            **DB,
            connect_timeout=5
        ) as conn:

            propietario = propietario_externo(conn)
            if propietario:
                print(f"[*] Las tablas pertenecen a {propietario} (permisos mínimos): se omite la actualización del esquema.")
            else:
                ejecutar_esquema(conn)
                print(
                    "[+] Esquema de base de datos inicializado."
                )

            crear_administrador(conn)

            mostrar_tablas(conn)

    except (psycopg.Error, ValueError) as e:
        raise SystemExit(
            f"[!] Error de PostgreSQL: {e}"
        )


if __name__ == "__main__":
    main()
