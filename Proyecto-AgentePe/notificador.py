"""
Agente PE - Notificador por correo
===================================
Envia un correo de alerta cuando se detecta un ataque de severidad CRITICA.
Es opcional: si las variables de correo no estan configuradas en el .env,
el notificador simplemente no hace nada (no interrumpe el sistema).

Usa SMTP con TLS. Compatible con servidores como Gmail (con contrasena de
aplicacion), Outlook, u otros.
"""

import smtplib
import ssl
from email.message import EmailMessage

import config


def correo_configurado():
    """Indica si estan presentes las variables minimas para enviar correo."""
    return bool(config.SMTP_USUARIO and config.SMTP_CLAVE and config.SMTP_DESTINO)


def enviar_alerta_critica(tipo, origen, destino, detalle):
    """Envia un correo de alerta. Devuelve True si se envio, False si no."""
    if not correo_configurado():
        return False

    mensaje = EmailMessage()
    mensaje["Subject"] = f"[Agente PE] Alerta CRITICA: {tipo}"
    mensaje["From"] = config.SMTP_USUARIO
    mensaje["To"] = config.SMTP_DESTINO
    mensaje.set_content(
        f"Agente PE ha detectado un ataque de severidad CRITICA.\n\n"
        f"  Tipo de ataque: {tipo}\n"
        f"  Origen:         {origen}\n"
        f"  Destino:        {destino}\n"
        f"  Detalle:        {detalle}\n\n"
        f"Revise la consola de administracion para mas informacion."
    )

    try:
        contexto = ssl.create_default_context()
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PUERTO, timeout=10) as servidor:
            servidor.starttls(context=contexto)
            servidor.login(config.SMTP_USUARIO, config.SMTP_CLAVE)
            servidor.send_message(mensaje)
        return True
    except Exception as e:
        print(f"  [!] No se pudo enviar el correo de alerta: {e}")
        return False
