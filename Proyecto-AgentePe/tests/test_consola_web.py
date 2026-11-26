"""Pruebas de la consola web (Flask) con su cliente de pruebas."""

import re

import pytest

flask = pytest.importorskip('flask')

from consola_web import app as web


def _token(cliente):
    with cliente.session_transaction() as sesion:
        return sesion.get('csrf') or ''


def _ingresar(cliente, usuario, password):
    pagina = cliente.get('/ingresar').get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', pagina).group(1)
    return cliente.post('/ingresar', data={'csrf_token': token, 'usuario': usuario, 'password': password})


def _post(cliente, ruta, datos=None):
    return cliente.post(ruta, json=datos or {}, headers={'X-CSRF-Token': _token(cliente)})


@pytest.fixture
def sin_base(monkeypatch):
    monkeypatch.setattr(web, 'base', lambda: None)
    monkeypatch.setattr(web, '_error_conexion', 'No se pudo conectar con PostgreSQL.')
    web.app.config.update(TESTING=True)
    with web.app.test_client() as cliente:
        yield cliente


@pytest.fixture
def cliente(db, monkeypatch):
    monkeypatch.setattr(web, '_base', db)
    web.app.config.update(TESTING=True)
    with web.app.test_client() as cliente:
        yield cliente


@pytest.fixture
def admin(cliente):
    respuesta = _ingresar(cliente, 'admin', 'PruebaAdmin2026')
    assert respuesta.status_code == 302 and respuesta.headers['Location'].endswith('/panel')
    return cliente


def test_sin_postgresql_muestra_pantalla_de_conexion(sin_base):
    respuesta = sin_base.get('/ingresar')
    assert respuesta.status_code == 302 and respuesta.headers['Location'].endswith('/conexion')
    pagina = sin_base.get('/conexion')
    assert pagina.status_code == 503
    assert 'No se pudo conectar con PostgreSQL.' in pagina.get_data(as_text=True)


def test_api_sin_postgresql_responde_503(sin_base):
    respuesta = sin_base.get('/api/estado')
    assert respuesta.status_code == 503 and respuesta.get_json()['ok'] is False


def test_cabeceras_de_seguridad(sin_base):
    cabeceras = sin_base.get('/conexion').headers
    assert cabeceras['X-Frame-Options'] == 'DENY'
    assert cabeceras['X-Content-Type-Options'] == 'nosniff'
    assert "default-src 'self'" in cabeceras['Content-Security-Policy']


def test_post_sin_token_csrf_es_rechazado(sin_base):
    respuesta = sin_base.post('/api/integridad', json={})
    assert respuesta.status_code == 400 and 'expiró' in respuesta.get_json()['error']
    formulario = sin_base.post('/ingresar', data={'usuario': 'admin', 'password': 'x'})
    assert formulario.status_code == 302 and 'aviso=expirada' in formulario.headers['Location']


def test_paginas_y_api_exigen_sesion(cliente):
    assert cliente.get('/panel').headers['Location'].endswith('/ingresar')
    respuesta = cliente.get('/api/alertas')
    assert respuesta.status_code == 401 and respuesta.get_json()['sesion'] is False


def test_login_incorrecto_y_bloqueo(cliente):
    pagina = _ingresar(cliente, 'admin', 'incorrecta').get_data(as_text=True)
    assert 'Usuario o contraseña incorrectos.' in pagina
    _ingresar(cliente, 'admin', 'incorrecta')
    bloqueo = _ingresar(cliente, 'admin', 'incorrecta').get_data(as_text=True)
    assert '5 minuto' in bloqueo


def test_login_correcto_muestra_panel(admin):
    pagina = admin.get('/panel')
    assert pagina.status_code == 200
    texto = pagina.get_data(as_text=True)
    assert 'Panel de control' in texto and 'Usuarios' in texto


def test_alertas_detalle_integridad_y_exportacion(admin, db):
    ident = db.guardar_alerta('SYN Flood', '10.0.0.5', '192.168.1.20', '150 SYN en 1 s', 'CRITICA')
    lista = admin.get('/api/alertas').get_json()
    assert lista['total'] == 1 and lista['alertas'][0]['origen'] == '10.0.0.5'
    filtrada = admin.get('/api/alertas?severidad=ALTA').get_json()
    assert filtrada['alertas'] == []
    detalle = admin.get(f'/api/alertas/{ident}').get_json()['alerta']
    assert detalle['tipo'] == 'SYN Flood' and len(detalle['hash_integridad']) == 64
    integridad = _post(admin, '/api/integridad').get_json()
    assert integridad['total'] == 1 and integridad['alteradas'] == []
    csv = _post(admin, '/alertas/exportar')
    assert csv.status_code == 200 and csv.headers['X-Cantidad'] == '1'
    assert 'SYN Flood' in csv.get_data().decode('utf-8-sig')


def test_rango_de_fechas_invalido(admin):
    respuesta = admin.get('/api/alertas?desde=2026-12-31&hasta=2026-01-01')
    datos = respuesta.get_json()
    assert respuesta.status_code == 400 and datos['campo'] == 'desde' and 'Rango inválido' in datos['error']


def test_gestion_de_usuarios(admin):
    creado = _post(admin, '/api/usuarios', {'usuario': 'operador', 'nombre': 'Operador', 'password': 'PruebaOperador2026',
                                            'rol': 'OPERADOR', 'activo': True})
    assert creado.get_json()['ok'] is True
    duplicado = _post(admin, '/api/usuarios', {'usuario': 'operador', 'nombre': 'Otro', 'password': 'PruebaOtro2026'})
    assert duplicado.status_code == 400 and duplicado.get_json()['campo'] == 'usuario'
    usuarios = admin.get('/api/usuarios').get_json()['usuarios']
    ident = next(u['id'] for u in usuarios if u['usuario'] == 'operador')
    editado = _post(admin, f'/api/usuarios/{ident}', {'usuario': 'operador', 'nombre': 'Operador de turno',
                                                     'rol': 'OPERADOR', 'activo': False})
    assert editado.get_json()['ok'] is True
    assert _post(admin, f'/api/usuarios/{ident}/eliminar').get_json()['ok'] is True
    propio = next(u['id'] for u in usuarios if u['usuario'] == 'admin')
    assert _post(admin, f'/api/usuarios/{propio}/eliminar').status_code == 400


def test_operador_no_accede_a_administracion(cliente, db):
    db.crear_usuario('operador', 'PruebaOperador2026', 'Operador')
    _ingresar(cliente, 'operador', 'PruebaOperador2026')
    assert cliente.get('/panel').status_code == 200
    assert cliente.get('/usuarios').status_code == 403
    assert cliente.get('/auditoria').status_code == 403
    assert _post(cliente, '/api/parametros', {'MIN_MUESTRAS': '8'}).status_code == 403


def test_parametros_fuera_de_rango(admin):
    datos = {'UMBRAL_PUERTOS': '20', 'VENTANA_ESCANEO': '10', 'UMBRAL_SYN': '100', 'SIGMA_ANOMALIA': '3',
             'MIN_MUESTRAS': '500'}
    respuesta = _post(admin, '/api/parametros', datos)
    assert respuesta.status_code == 400 and respuesta.get_json()['campo'] == 'MIN_MUESTRAS'
    datos['MIN_MUESTRAS'] = '10'
    assert _post(admin, '/api/parametros', datos).get_json()['ok'] is True


def test_cambio_de_password(admin):
    incorrecta = _post(admin, '/api/perfil/password', {'actual': 'mala', 'nueva': 'NuevaClave2026',
                                                      'confirmacion': 'NuevaClave2026'})
    assert incorrecta.status_code == 400 and incorrecta.get_json()['campo'] == 'actual'
    correcta = _post(admin, '/api/perfil/password', {'actual': 'PruebaAdmin2026', 'nueva': 'NuevaClave2026',
                                                    'confirmacion': 'NuevaClave2026'})
    assert correcta.get_json()['ok'] is True


def test_cerrar_sesion_registra_logout(admin, db):
    respuesta = admin.post('/salir', data={'csrf_token': _token(admin)})
    assert respuesta.status_code == 302 and 'aviso=cerrada' in respuesta.headers['Location']
    db.autenticar_usuario('admin', 'PruebaAdmin2026')
    assert any(e['accion'] == 'LOGOUT' for e in db.leer_auditoria())


def test_usuario_desactivado_pierde_acceso_a_la_api(cliente, db):
    ident = db.crear_usuario('operador', 'PruebaOperador2026', 'Operador')
    _ingresar(cliente, 'operador', 'PruebaOperador2026')
    assert cliente.get('/api/alertas').status_code == 200
    db.actualizar_usuario(ident, 'operador', 'Operador', 'OPERADOR', False)
    respuesta = cliente.get('/api/alertas')
    assert respuesta.status_code == 401 and respuesta.get_json()['aviso'] == 'inactiva'
    exportacion = _post(cliente, '/alertas/exportar')
    assert exportacion.status_code != 200 and 'text/csv' not in exportacion.headers.get('Content-Type', '')


def test_sesion_expira_por_inactividad(admin):
    with admin.session_transaction() as sesion:
        sesion['actividad'] -= 31 * 60
    respuesta = admin.get('/api/estado')
    assert respuesta.status_code == 401 and respuesta.get_json()['aviso'] == 'expirada'
    pagina = admin.get('/panel')
    assert pagina.status_code == 302 and '/ingresar' in pagina.headers['Location']


def test_consultas_automaticas_no_renuevan_la_sesion(admin):
    with admin.session_transaction() as sesion:
        sesion['actividad'] -= 20 * 60
        antes = sesion['actividad']
    assert admin.get('/api/estado', headers={'X-Agente-Sondeo': '1'}).status_code == 200
    with admin.session_transaction() as sesion:
        assert sesion['actividad'] == antes
    assert admin.get('/api/estado').status_code == 200
    with admin.session_transaction() as sesion:
        assert sesion['actividad'] > antes


def test_duracion_maxima_de_sesion(admin):
    with admin.session_transaction() as sesion:
        sesion['inicio'] -= 9 * 3600
    assert admin.get('/api/estado').status_code == 401


def test_verificar_auditoria_y_cadena_en_integridad(admin, db):
    db.guardar_alerta('DNS Tunneling', 'pc', 'exfil.com', 'prueba', 'ALTA')
    respuesta = _post(admin, '/api/auditoria/verificar')
    assert respuesta.status_code == 200 and respuesta.get_json()['cadena_rota'] == []
    integridad = _post(admin, '/api/integridad').get_json()
    assert integridad['cadena_rota'] == [] and integridad['total'] == 1
    assert 'boton-verificar-auditoria' in admin.get('/auditoria').get_data(as_text=True)


def test_operador_no_verifica_auditoria(cliente, db):
    db.crear_usuario('operador', 'PruebaOperador2026', 'Operador')
    _ingresar(cliente, 'operador', 'PruebaOperador2026')
    assert _post(cliente, '/api/auditoria/verificar').status_code == 403


def test_parametros_nuevos_en_la_vista_y_guardado_parcial(admin):
    pagina = admin.get('/parametros').get_data(as_text=True)
    assert 'PROPORCION_SEMIABIERTAS' in pagina and 'value="0.8"' in pagina
    assert 'DNS Tunneling' in pagina
    assert _post(admin, '/api/parametros', {'UMBRAL_DNS': '6'}).get_json()['ok'] is True
    assert 'value="6"' in admin.get('/parametros').get_data(as_text=True)
    assert _post(admin, '/api/parametros', {}).status_code == 400
