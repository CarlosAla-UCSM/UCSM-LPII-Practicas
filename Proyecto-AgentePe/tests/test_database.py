import csv
from datetime import datetime, timedelta

import pytest
from db.database import BaseDatos, ErrorAutenticacion


def test_login_correcto_incorrecto_inactivo(db):
    ident = db.crear_usuario('operador', 'PruebaOperador2026', 'Operador')
    assert db.autenticar_usuario('operador', 'incorrecta') is None
    assert db.autenticar_usuario('operador', 'PruebaOperador2026')['rol'] == 'OPERADOR'
    db.autenticar_usuario('admin', 'PruebaAdmin2026')
    db.actualizar_usuario(ident, 'operador', 'Operador', 'OPERADOR', False)
    assert db.autenticar_usuario('operador', 'PruebaOperador2026') is None


@pytest.mark.parametrize('usuario', ['admin', 'inexistente'])
def test_bloqueo_tras_tres_fallos_sin_revelar_usuario(db, usuario):
    assert db.autenticar_usuario(usuario, 'incorrecta') is None
    assert db.autenticar_usuario(usuario, 'incorrecta') is None
    with pytest.raises(ErrorAutenticacion, match='5 minuto'):
        db.autenticar_usuario(usuario, 'incorrecta')
    with pytest.raises(ErrorAutenticacion, match='minuto'):
        db.autenticar_usuario(usuario, 'PruebaAdmin2026')


def test_expiracion_y_reinicio_contador(db):
    for _ in range(2):
        assert db.autenticar_usuario('admin', 'mala') is None
    with pytest.raises(ErrorAutenticacion):
        db.autenticar_usuario('admin', 'mala')
    with db._conectar() as conn:
        conn.execute("UPDATE usuarios SET bloqueado_hasta=%s WHERE usuario='admin'", (datetime.now() - timedelta(seconds=1),))
    assert db.autenticar_usuario('admin', 'PruebaAdmin2026')
    with db._conectar() as conn:
        assert conn.execute("SELECT intentos_fallidos,bloqueado_hasta FROM usuarios WHERE usuario='admin'").fetchone() == (0, None)


def test_crud_restricciones_y_desbloqueo(db):
    administrador = db.usuario_actual['id']
    with pytest.raises(ValueError, match='cuenta con la que'):
        db.eliminar_usuario(administrador)
    for rol, activo in [('OPERADOR', True), ('ADMINISTRADOR', False)]:
        with pytest.raises(ValueError, match='último administrador'):
            db.actualizar_usuario(administrador, 'admin', 'Admin', rol, activo)
    ident = db.crear_usuario('nuevo', 'PruebaNueva2026', 'Nuevo')
    db.actualizar_usuario(ident, 'editado', 'Editado', 'OPERADOR', False, password='NuevaClave2026')
    fila = next(u for u in db.listar_usuarios() if u['id'] == ident)
    assert fila['usuario'] == 'editado' and not fila['activo']
    with db._conectar() as conn:
        conn.execute('UPDATE usuarios SET intentos_fallidos=3,bloqueado_hasta=%s WHERE id=%s', (datetime.now() + timedelta(minutes=5), ident))
    db.actualizar_usuario(ident, 'editado', 'Editado', 'OPERADOR', True, desbloquear=True)
    fila = next(u for u in db.listar_usuarios() if u['id'] == ident)
    assert fila['intentos_fallidos'] == 0 and fila['bloqueado_hasta'] is None
    db.eliminar_usuario(ident)
    assert not any(u['id'] == ident for u in db.listar_usuarios())


def test_ultimo_admin_protegido_con_sesion_obsoleta(db):
    segundo = db.crear_usuario('admin2', 'PruebaAdmin22026', 'Admin 2', 'ADMINISTRADOR')
    primero = db.usuario_actual['id']
    db.actualizar_usuario(primero, 'admin', 'Admin', 'OPERADOR', True)
    with pytest.raises(ValueError, match='Acceso denegado'):
        db.eliminar_usuario(segundo)
    db.autenticar_usuario('admin2', 'PruebaAdmin22026')
    with pytest.raises(ValueError, match='último administrador'):
        db.actualizar_usuario(segundo, 'admin2', 'Admin 2', 'OPERADOR', True)


def test_csv_completo_orden_y_bom(db, tmp_path):
    db.guardar_alerta('ARP Spoofing', '192.0.2.1', 'Red local', 'Cambio de dirección MAC', 'ALTA')
    db.guardar_alerta('SYN Flood', '192.0.2.2', '192.0.2.3', '100 SYN/s', 'CRITICA')
    ruta = tmp_path / 'alertas.csv'
    assert db.exportar_csv(ruta) == 2
    assert ruta.read_bytes().startswith(b'\xef\xbb\xbf')
    with ruta.open(encoding='utf-8-sig', newline='') as archivo:
        filas = list(csv.reader(archivo))
    assert filas[0] == ['ID', 'Fecha y hora', 'Tipo de ataque', 'Severidad', 'Origen', 'Destino', 'Detalle']
    assert all(len(f) == 7 and all(f) for f in filas[1:])
    assert filas[1][1] <= filas[2][1]
    assert 'dirección' in filas[1][6]


@pytest.mark.parametrize('sql', [
    "UPDATE alertas SET tipo_ataque='Alterada' WHERE id=%s",
    "UPDATE alertas SET fecha_hora=fecha_hora + interval '1 second' WHERE id=%s",
    "UPDATE alertas SET origen_cif='roto' WHERE id=%s",
    "UPDATE alertas SET hash_integridad=repeat('0',64) WHERE id=%s",
])
def test_integridad_detecta_update(db, sql):
    ident = db.guardar_alerta('ARP Spoofing', '192.0.2.1', 'Red local', 'MAC cambió', 'ALTA')
    claves = ('total', 'integras', 'alteradas')
    assert {c: db.verificar_integridad()[c] for c in claves} == {'total': 1, 'integras': 1, 'alteradas': []}
    with db._conectar() as conn:
        conn.execute(sql, (ident,))
    assert {c: db.verificar_integridad()[c] for c in claves} == {'total': 1, 'integras': 0, 'alteradas': [ident]}


def test_cambio_password(db):
    with pytest.raises(ValueError, match='actual es incorrecta'):
        db.cambiar_password('mala', 'NuevaClave2026', 'NuevaClave2026')
    with pytest.raises(ValueError, match='no coinciden'):
        db.cambiar_password('PruebaAdmin2026', 'NuevaClave2026', 'DistintaClave2026')
    db.cambiar_password('PruebaAdmin2026', 'NuevaClave2026', 'NuevaClave2026')
    assert db.autenticar_usuario('admin', 'PruebaAdmin2026') is None
    assert db.autenticar_usuario('admin', 'NuevaClave2026')


def test_auditoria_todos_los_eventos(db, tmp_path):
    ident = db.crear_usuario('persona', 'PruebaPersona2026', 'Persona')
    db.actualizar_usuario(ident, 'persona', 'Persona editada', 'OPERADOR', True)
    db.actualizar_parametro('UMBRAL_PUERTOS', 21)
    db.exportar_csv(tmp_path / 'vacio.csv')
    db.verificar_integridad()
    db.cambiar_password('PruebaAdmin2026', 'NuevaClave2026', 'NuevaClave2026')
    db.eliminar_usuario(ident)
    db.cerrar_sesion()
    assert db.autenticar_usuario('admin', 'incorrecta') is None
    assert db.autenticar_usuario('admin', 'incorrecta') is None
    with pytest.raises(ErrorAutenticacion):
        db.autenticar_usuario('admin', 'incorrecta')
    with db._conectar() as conn:
        eventos = conn.execute('SELECT accion,detalle FROM auditoria').fetchall()
    esperados = {'LOGIN_OK','LOGIN_FALLIDO','LOGIN_BLOQUEADO','LOGOUT','USUARIO_CREADO','USUARIO_EDITADO',
                 'USUARIO_ELIMINADO','PARAMETRO_ACTUALIZADO','EXPORTACION_CSV','CAMBIO_PASSWORD','VERIFICACION_INTEGRIDAD'}
    assert esperados <= {f[0] for f in eventos}
    assert all('PruebaAdmin2026' not in detalle and 'NuevaClave2026' not in detalle for _, detalle in eventos)


def test_parametros_validacion_atomica(db):
    antes = db.leer_parametros()
    with pytest.raises(ValueError):
        db.actualizar_parametros({'UMBRAL_PUERTOS': 5, 'UMBRAL_SYN': 'no-numero'})
    assert db.leer_parametros() == antes


def test_base_exige_salt_propio(monkeypatch):
    import config
    from db.database import BaseDatos, ErrorBaseDatos
    monkeypatch.setattr(config, 'SALT_HEX', '')
    with pytest.raises(ErrorBaseDatos, match='AGENTE_SALT'):
        BaseDatos()


def test_advertencia_salt_de_ejemplo(monkeypatch):
    import config
    monkeypatch.setattr(config, 'SALT_ES_EJEMPLO', True)
    assert any('AGENTE_SALT' in aviso for aviso in config.advertencias())
    monkeypatch.setattr(config, 'SALT_ES_EJEMPLO', False)
    assert config.advertencias() == []


def test_cadena_detecta_alerta_eliminada(db):
    ids = [db.guardar_alerta('SYN Flood', f'10.0.0.{i}', 'srv', 'prueba', 'CRITICA') for i in range(4)]
    resultado = db.verificar_integridad()
    assert resultado['cadena_rota'] == [] and resultado['sin_cadena'] == 0
    with db._conectar() as conn:
        conn.execute('DELETE FROM alertas WHERE id=%s', (ids[1],))
    resultado = db.verificar_integridad()
    assert resultado['alteradas'] == [] and resultado['cadena_rota'] == [ids[2]]


def test_cadena_de_auditoria(db):
    db.registrar_auditoria('EXPORTACION_CSV', 'uno')
    db.registrar_auditoria('EXPORTACION_CSV', 'dos')
    db.registrar_auditoria('EXPORTACION_CSV', 'tres')
    assert db.verificar_auditoria()['cadena_rota'] == []
    with db._conectar() as conn:
        dos = conn.execute("SELECT id FROM auditoria WHERE detalle='dos'").fetchone()[0]
        conn.execute("UPDATE auditoria SET detalle='modificado' WHERE id=%s", (dos,))
    assert dos in db.verificar_auditoria()['cadena_rota']
    with db._conectar() as conn:
        conn.execute("UPDATE auditoria SET detalle='dos' WHERE id=%s", (dos,))
        conn.execute("DELETE FROM auditoria WHERE id=%s", (dos,))
        tres = conn.execute("SELECT id FROM auditoria WHERE detalle='tres'").fetchone()[0]
    assert db.verificar_auditoria()['cadena_rota'] == [tres]


def test_registros_anteriores_sin_cadena(db):
    with db._conectar() as conn:
        conn.execute("INSERT INTO auditoria (usuario, accion, detalle) VALUES ('antiguo', 'LOGIN_OK', 'v2.2')")
    db.registrar_auditoria('EXPORTACION_CSV', 'nuevo')
    resultado = db.verificar_auditoria()
    assert resultado['cadena_rota'] == [] and resultado['sin_cadena'] >= 1


def test_verificar_auditoria_solo_administrador(db):
    db.crear_usuario('operador', 'PruebaOperador2026', 'Operador')
    db.autenticar_usuario('operador', 'PruebaOperador2026')
    with pytest.raises(ValueError, match='administrador'):
        db.verificar_auditoria()
