"""
Agente PE - Consola de Administracion
===========================================
Lee las alertas almacenadas por el servidor y las presenta al administrador,
DESCIFRANDO los campos sensibles con la clave maestra. Ofrece:

  - Listado de las ultimas alertas (descifradas)
  - Resumen por tipo de ataque y severidad
  - Vista "cruda" que demuestra que en la BD los datos estan cifrados

Uso:
    python consola/consola.py            # muestra el panel una vez
    python consola/consola.py --vivo     # se actualiza cada 2 segundos
    python consola/consola.py --crudo    # datos cifrados tal como estan en PostgreSQL
"""

import os
import sys
import time
import argparse
from collections import Counter

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "db"))
from database import BaseDatos, ErrorBaseDatos

if os.name == "nt":
    os.system("")

COLORES = {
    "CRITICA": "\033[91m",  # rojo
    "ALTA":    "\033[93m",  # amarillo
    "MEDIA":   "\033[96m",  # cyan
    "reset":   "\033[0m",
    "titulo":  "\033[1m\033[94m",
}


def limpiar():
    os.system("clear" if os.name != "nt" else "cls")


def mostrar_panel(db, vivo=False):
    alertas = db.leer_alertas(limite=50)

    if vivo:
        limpiar()

    print(COLORES["titulo"] + "=" * 70)
    print("        Agente PE - CONSOLA DE ADMINISTRACION")
    print("=" * 70 + COLORES["reset"])
    print(f"  Actualizado: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Total de alertas registradas: {len(alertas)}")
    print("-" * 70)

    if not alertas:
        print("  (Sin alertas todavia. Ejecuta un ataque de prueba.)")
        print("=" * 70)
        return

    # --- Resumen por severidad ---
    sev_count = Counter(a["severidad"] for a in alertas)
    tipo_count = Counter(a["tipo"] for a in alertas)
    print("  RESUMEN POR SEVERIDAD:")
    for sev in ("CRITICA", "ALTA", "MEDIA"):
        if sev in sev_count:
            c = COLORES.get(sev, "")
            print(f"    {c}{sev:<9}{COLORES['reset']}: {sev_count[sev]}")
    print("\n  RESUMEN POR TIPO DE ATAQUE:")
    for tipo, n in tipo_count.most_common():
        print(f"    - {tipo}: {n}")
    print("-" * 70)

    # --- Ultimas alertas descifradas ---
    print("  ULTIMAS ALERTAS (descifradas):")
    print("-" * 70)
    for a in alertas[:15]:
        c = COLORES.get(a["severidad"], "")
        print(f"  {c}[{a['severidad']:<8}]{COLORES['reset']} {a['fecha']}  {a['tipo']}")
        print(f"             {a['origen']} -> {a['destino']}")
        print(f"             {a['detalle']}")
    print("=" * 70)


def mostrar_crudo(db):
    """Demuestra que en la base de datos los campos estan cifrados."""
    print(COLORES["titulo"] + "\n  VISTA CRUDA DE LA BASE DE DATOS (campos sin descifrar)" + COLORES["reset"])
    print("  " + "-" * 66)
    filas = db.leer_alertas_crudo(limite=5)
    if not filas:
        print("  (Base de datos vacia.)")
        return
    for f in filas:
        print(f"  id={f[0]} | fecha={f[1]} | tipo={f[2]}")
        print(f"     origen_cifrado : {f[4]}")
        print(f"     detalle_cifrado: {f[6]}")
        print("  " + "-" * 66)
    print("  ^ Asi ve los datos quien accede a PostgreSQL sin la clave maestra.\n")


def main():
    parser = argparse.ArgumentParser(description="Agente PE - Consola")
    parser.add_argument("--vivo", action="store_true",
                        help="Actualizacion continua cada 2 segundos")
    parser.add_argument("--crudo", action="store_true",
                        help="Muestra los datos cifrados tal como estan en la BD")
    args = parser.parse_args()

    try:
        db = BaseDatos()
    except ErrorBaseDatos as e:
        sys.exit(f"[!] {e}")

    if args.crudo:
        mostrar_crudo(db)
        return

    if args.vivo:
        try:
            while True:
                mostrar_panel(db, vivo=True)
                time.sleep(2)
        except KeyboardInterrupt:
            print("\n[*] Consola cerrada.")
    else:
        mostrar_panel(db)


if __name__ == "__main__":
    main()
