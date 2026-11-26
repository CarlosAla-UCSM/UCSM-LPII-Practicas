import hashlib
import hmac
import pytest
from cryptography.exceptions import InvalidTag
from crypto import hybrid_crypto as hc


def test_rsa_ida_vuelta():
    privada, publica = hc.generar_par_rsa()
    clave = hc.generar_clave_aes()
    assert hc.descifrar_clave_sesion(privada, hc.cifrar_clave_sesion(publica, clave)) == clave


def test_gcm_ida_vuelta_y_alteracion():
    clave = hc.generar_clave_aes()
    paquete = hc.cifrar_gcm(clave, 'alerta Perú'.encode())
    assert hc.descifrar_gcm(clave, paquete).decode() == 'alerta Perú'
    alterado = bytearray(paquete)
    alterado[-1] ^= 1
    with pytest.raises(InvalidTag):
        hc.descifrar_gcm(clave, bytes(alterado))


def test_cbc_ida_vuelta():
    clave = hc.generar_clave_aes()
    assert hc.descifrar_cbc(clave, hc.cifrar_cbc(clave, 'Dirección y detalle ñ')) == 'Dirección y detalle ñ'


def test_pbkdf2_determinista():
    salt = bytes(range(16))
    uno, sal = hc.derivar_clave_maestra('PruebaFicticia', salt)
    assert uno == hc.derivar_clave_maestra('PruebaFicticia', salt)[0]
    assert sal == salt and len(uno) == 32
    assert uno != hc.derivar_clave_maestra('PruebaFicticia', b'x' * 16)[0]


def test_huella_y_persistencia(tmp_path):
    privada, publica = hc.generar_par_rsa()
    huella = hc.huella_clave_publica(publica)
    assert len(huella.split(':')) == 32
    assert huella == hc.huella_clave_publica(hc.importar_clave_publica(hc.exportar_clave_publica(publica)))
    ruta = tmp_path / 'rsa.pem'
    hc.guardar_clave_privada(privada, ruta, 'FraseFicticia')
    assert b'ENCRYPTED PRIVATE KEY' in ruta.read_bytes()
    assert hc.huella_clave_publica(hc.cargar_clave_privada(ruta, 'FraseFicticia').public_key()) == huella
    with pytest.raises(ValueError):
        hc.cargar_clave_privada(ruta, 'incorrecta')
    with pytest.raises(FileExistsError):
        hc.guardar_clave_privada(privada, ruta, 'FraseFicticia')


def test_hmac_integridad():
    cifrado = hc.generar_clave_aes()
    clave = hc.derivar_clave_integridad(cifrado)
    assert clave != cifrado and len(clave) == 32
    contenido = b'2026-01-01 00:00:00.000000|SYN Flood|a|b|detalle|CRITICA'
    firma = hc.hmac_integridad(clave, contenido)
    assert firma == hmac.new(clave, contenido, hashlib.sha256).hexdigest()
    assert firma != hc.hmac_integridad(clave, contenido.replace(b'2026', b'2025'))


@pytest.mark.parametrize('salt', ['xyz', 'aa' * 15])
def test_salt_invalido(salt):
    import os
    import subprocess
    import sys
    entorno = dict(os.environ, AGENTE_SALT=salt, PYTHONIOENCODING='utf-8')
    p = subprocess.run([sys.executable, '-c', 'import config'], env=entorno, capture_output=True, text=True, encoding='utf-8')
    assert p.returncode != 0 and 'AGENTE_SALT' in p.stderr
