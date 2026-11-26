"""
Agente PE - Modulo Criptografico Hibrido

RSA-2048       -> intercambio de clave de sesion
AES-256-GCM    -> cifrado del canal sensor-servidor
AES-256-CBC    -> cifrado de datos en reposo
HMAC-SHA256    -> integridad (clave HKDF separada)
PBKDF2         -> derivacion de clave maestra
"""

import os
import base64
import hashlib
import hmac
import struct
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    padding as asym_padding
)

from cryptography.hazmat.primitives import (
    serialization,
    hashes,
    padding as sym_padding
)

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes
)

from cryptography.hazmat.primitives.kdf.pbkdf2 import (
    PBKDF2HMAC
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def huella_clave_publica(clave_publica):
    der = clave_publica.public_bytes(serialization.Encoding.DER,
                                    serialization.PublicFormat.SubjectPublicKeyInfo)
    resumen = hashlib.sha256(der).hexdigest()
    return ":".join(resumen[i:i + 2] for i in range(0, len(resumen), 2))


def guardar_clave_privada(clave_privada, ruta, password):
    if not password:
        raise ValueError("AGENTE_CLAVE_MAESTRA es necesaria para proteger la clave RSA.")
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    pem = clave_privada.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")))
    # Creación exclusiva: nunca sobrescribir una identidad ya existente.
    fd = os.open(str(ruta), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as archivo:
        archivo.write(pem)


def cargar_clave_privada(ruta, password):
    clave = serialization.load_pem_private_key(Path(ruta).read_bytes(), password.encode("utf-8"))
    if not isinstance(clave, rsa.RSAPrivateKey) or clave.key_size != 2048:
        raise ValueError("La clave del servidor debe ser RSA-2048.")
    return clave


def derivar_clave_integridad(clave_maestra):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"agente-pe/v2/integridad-alertas").derive(clave_maestra)


def derivar_clave_cadena(clave_maestra):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"agente-pe/v2/cadena-registros").derive(clave_maestra)


def hmac_cadena(clave, anterior, contenido):
    """Eslabón de la cadena: depende del eslabón anterior, así que borrar un registro rompe el siguiente."""
    return hmac_integridad(clave, f"{anterior or 'INICIO'}|{contenido}")


def hmac_integridad(clave, contenido):
    if isinstance(contenido, str):
        contenido = contenido.encode("utf-8")
    return hmac.new(clave, contenido, hashlib.sha256).hexdigest()


def enviar_con_longitud(sock, datos):
    if not 0 < len(datos) <= 1_048_576:
        raise ValueError("Longitud de mensaje inválida.")
    sock.sendall(struct.pack(">I", len(datos)) + datos)


def _recv_exacto(sock, cantidad):
    datos = bytearray()
    while len(datos) < cantidad:
        parte = sock.recv(cantidad - len(datos))
        if not parte:
            if datos:
                raise ConnectionError("Mensaje incompleto.")
            return None
        datos.extend(parte)
    return bytes(datos)


def recibir_con_longitud(sock):
    cabecera = _recv_exacto(sock, 4)
    if cabecera is None:
        return None
    longitud = struct.unpack(">I", cabecera)[0]
    if not 0 < longitud <= 1_048_576:
        raise ValueError("Longitud de mensaje inválida.")
    datos = _recv_exacto(sock, longitud)
    if datos is None:
        raise ConnectionError("Mensaje incompleto.")
    return datos


# ============================================================
# RSA-2048
# ============================================================

def generar_par_rsa():
    """Genera el par de claves RSA-2048 del servidor."""

    clave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    clave_publica = clave_privada.public_key()

    return clave_privada, clave_publica


def exportar_clave_publica(clave_publica):
    """Convierte la clave publica RSA a formato PEM."""

    return clave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def importar_clave_publica(pem_bytes):
    """Reconstruye una clave publica RSA desde PEM."""

    return serialization.load_pem_public_key(
        pem_bytes
    )


def cifrar_clave_sesion(
    clave_publica_servidor,
    clave_aes
):
    """Cifra la clave AES usando RSA-OAEP."""

    return clave_publica_servidor.encrypt(
        clave_aes,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def descifrar_clave_sesion(
    clave_privada_servidor,
    clave_aes_cifrada
):
    """Descifra la clave AES usando la clave privada RSA."""

    return clave_privada_servidor.decrypt(
        clave_aes_cifrada,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# ============================================================
# AES-256-GCM
# ============================================================

def generar_clave_aes():
    """Genera una clave AES-256."""

    return AESGCM.generate_key(
        bit_length=256
    )


def cifrar_gcm(
    clave_aes,
    mensaje_bytes
):
    """Cifra un mensaje mediante AES-256-GCM."""

    aesgcm = AESGCM(clave_aes)

    nonce = os.urandom(12)

    cifrado = aesgcm.encrypt(
        nonce,
        mensaje_bytes,
        None
    )

    return nonce + cifrado


def descifrar_gcm(
    clave_aes,
    paquete_bytes
):
    """Descifra y verifica un mensaje AES-256-GCM."""

    if len(paquete_bytes) < 12:
        raise ValueError(
            "Paquete AES-GCM invalido."
        )

    aesgcm = AESGCM(clave_aes)

    nonce = paquete_bytes[:12]

    cifrado = paquete_bytes[12:]

    return aesgcm.decrypt(
        nonce,
        cifrado,
        None
    )


# ============================================================
# PBKDF2
# ============================================================

def derivar_clave_maestra(
    password: str,
    salt: bytes = None
):
    """
    Deriva una clave AES-256 mediante PBKDF2-SHA256.

    Devuelve:
        (clave_maestra, salt)
    """

    if not password:
        raise ValueError(
            "La clave maestra no puede estar vacia."
        )

    if salt is None:
        salt = os.urandom(16)

    if not isinstance(salt, bytes):
        raise TypeError(
            "El salt debe ser de tipo bytes."
        )

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000
    )

    clave = kdf.derive(
        password.encode("utf-8")
    )

    return clave, salt


# ============================================================
# AES-256-CBC
# ============================================================

def cifrar_cbc(
    clave_maestra,
    texto_plano: str
):
    """Cifra un campo mediante AES-256-CBC."""

    if not isinstance(clave_maestra, bytes):
        raise TypeError(
            "La clave maestra debe ser bytes."
        )

    iv = os.urandom(16)

    datos = texto_plano.encode(
        "utf-8"
    )

    padder = sym_padding.PKCS7(
        128
    ).padder()

    datos = (
        padder.update(datos)
        + padder.finalize()
    )

    cipher = Cipher(
        algorithms.AES(clave_maestra),
        modes.CBC(iv)
    )

    encryptor = cipher.encryptor()

    cifrado = (
        encryptor.update(datos)
        + encryptor.finalize()
    )

    return base64.b64encode(
        iv + cifrado
    ).decode("utf-8")


def descifrar_cbc(
    clave_maestra,
    texto_cifrado_b64: str
):
    """Descifra un campo AES-256-CBC."""

    raw = base64.b64decode(
        texto_cifrado_b64
    )

    if len(raw) < 32:
        raise ValueError(
            "Datos cifrados invalidos."
        )

    iv = raw[:16]

    cifrado = raw[16:]

    cipher = Cipher(
        algorithms.AES(clave_maestra),
        modes.CBC(iv)
    )

    decryptor = cipher.decryptor()

    datos = (
        decryptor.update(cifrado)
        + decryptor.finalize()
    )

    unpadder = sym_padding.PKCS7(
        128
    ).unpadder()

    datos = (
        unpadder.update(datos)
        + unpadder.finalize()
    )

    return datos.decode(
        "utf-8"
    )


# ============================================================
# SHA-256
# ============================================================

def hash_sha256(mensaje_bytes):
    """Calcula el hash SHA-256."""

    return hashlib.sha256(
        mensaje_bytes
    ).hexdigest()


# ============================================================
# DEMOSTRACION
# ============================================================

if __name__ == "__main__":

    print("=" * 70)
    print(
        " Agente PE - Demostracion del modulo criptografico"
    )
    print("=" * 70)

    # RSA
    priv, pub = generar_par_rsa()

    print(
        "\n[1] Par RSA-2048 generado correctamente."
    )

    # AES
    clave_sesion = generar_clave_aes()

    print(
        "[2] Clave AES-256 generada correctamente."
    )

    # RSA -> AES
    clave_cifrada = cifrar_clave_sesion(
        pub,
        clave_sesion
    )

    print(
        "[3] Clave AES cifrada mediante RSA-OAEP."
    )

    clave_recuperada = descifrar_clave_sesion(
        priv,
        clave_cifrada
    )

    print(
        f"[4] Clave AES recuperada. "
        f"Coincide: {clave_recuperada == clave_sesion}"
    )

    # AES-GCM
    mensaje = (
        "ALERTA|escaneo_puertos|"
        "192.168.1.99|severidad=ALTA"
    )

    paquete = cifrar_gcm(
        clave_sesion,
        mensaje.encode()
    )

    print(
        "[5] Mensaje cifrado mediante AES-256-GCM."
    )

    recuperado = descifrar_gcm(
        clave_sesion,
        paquete
    )

    print(
        f"[6] Mensaje recuperado: "
        f"{recuperado.decode()}"
    )

    # Integridad
    alterado = bytearray(
        paquete
    )

    alterado[20] ^= 0x01

    try:
        descifrar_gcm(
            clave_sesion,
            bytes(alterado)
        )

        print(
            "[7] ERROR: mensaje alterado aceptado."
        )

    except Exception:
        print(
            "[7] Mensaje alterado rechazado "
            "correctamente."
        )

    # AES-CBC
    clave_maestra, salt = (
        derivar_clave_maestra(
            "clave_admin_2026"
        )
    )

    campo = "192.168.1.99"

    campo_cifrado = cifrar_cbc(
        clave_maestra,
        campo
    )

    campo_recuperado = descifrar_cbc(
        clave_maestra,
        campo_cifrado
    )

    print(
        "[8] AES-256-CBC funcionando."
    )

    print(
        f"    Original:   {campo}"
    )

    print(
        f"    Recuperado: {campo_recuperado}"
    )

    print(
        "\n" + "=" * 70
    )

    print(
        " Todas las operaciones criptograficas "
        "funcionan correctamente."
    )

    print(
        "=" * 70
    )
