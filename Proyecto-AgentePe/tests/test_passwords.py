import pytest
from db.database import BaseDatos


def test_hash_y_verificacion():
    resumen = BaseDatos.generar_hash_password('Contraseña2026')
    assert resumen.startswith('pbkdf2_sha256$310000$')
    assert BaseDatos.verificar_password('Contraseña2026', resumen)
    assert not BaseDatos.verificar_password('incorrecta', resumen)
    assert not BaseDatos.verificar_password('Contraseña2026', 'hash-inválido')
    assert resumen != BaseDatos.generar_hash_password('Contraseña2026')


@pytest.mark.parametrize('password', ['corto1', 'sololetras', '123456789', '', '        '])
def test_politica_invalida(password):
    with pytest.raises(ValueError):
        BaseDatos.validar_password(password)


@pytest.mark.parametrize('password', ['abcdefg1', 'Contraseña2026'])
def test_politica_valida(password):
    assert BaseDatos.validar_password(password)
