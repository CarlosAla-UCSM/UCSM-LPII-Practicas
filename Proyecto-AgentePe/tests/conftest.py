"""Pruebas unitarias aisladas; integración solo con DSN explícito de laboratorio."""

import os
import sys
import uuid
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
os.environ['AGENTE_CLAVE_MAESTRA'] = 'FraseFicticiaPruebas2026'
os.environ['AGENTE_SALT'] = '00112233445566778899aabbccddeeff'
os.environ['AGENTE_TOKEN_SENSOR'] = 'TokenFicticioPruebas2026'
os.environ['DB_PASSWORD'] = 'ClaveFicticiaPruebas2026'


@pytest.fixture
def db():
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    from db.database import BaseDatos
    dsn = os.getenv('AGENTE_TEST_DSN')
    if not dsn:
        pytest.skip('Integración PostgreSQL: defina AGENTE_TEST_DSN con una base exclusiva de laboratorio.')
    conf = conninfo_to_dict(dsn)
    try:
        conn = psycopg.connect(**conf, connect_timeout=3, autocommit=True)
    except psycopg.Error:
        pytest.skip('PostgreSQL de laboratorio no está disponible en AGENTE_TEST_DSN.')
    esquema = 'prueba_' + uuid.uuid4().hex
    conn.execute(psycopg.sql.SQL('CREATE SCHEMA {}').format(psycopg.sql.Identifier(esquema)))
    try:
        conn.execute(psycopg.sql.SQL('SET search_path TO {}').format(psycopg.sql.Identifier(esquema)))
        conn.execute((RAIZ / 'db/02_esquema.sql').read_text(encoding='utf-8'))
        base = BaseDatos()
        base.conf = dict(conf, options=f'-c search_path={esquema}')
        conn.execute("INSERT INTO usuarios (usuario,password_hash,nombre,rol) VALUES ('admin',%s,'Administrador','ADMINISTRADOR')", (base.generar_hash_password('PruebaAdmin2026'),))
        base.autenticar_usuario('admin', 'PruebaAdmin2026')
        yield base
    finally:
        conn.execute(psycopg.sql.SQL('DROP SCHEMA {} CASCADE').format(psycopg.sql.Identifier(esquema)))
        conn.close()
