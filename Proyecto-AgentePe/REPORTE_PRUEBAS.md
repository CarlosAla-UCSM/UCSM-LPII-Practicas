# Reporte de pruebas — Agente PE v2, v2.1, v2.2 y v2.3

Fecha de ejecución: **18 de octubre de 2026**, zona America/Lima (UTC−05:00).

## Criterios y alcance

- **Comprobado:** ejecución real con resultado observado. Cuando hay un sustituto, se identifica expresamente.
- **Solo código:** revisado en las fuentes, sin completar la ejecución de ese escenario.
- **Pendiente:** requiere otro entorno, periférico, proveedor o validación manual.

No se ejecutaron ataques sobre una red externa ni se envió correo a destinatarios. Los datos de prueba, contraseñas y tokens fueron ficticios. Los comandos de tráfico real de la guía no cuentan como pruebas realizadas.

## Entorno utilizado

| Elemento | Versión / condición |
|---|---|
| Sistema | Windows 11, compilación 10.0.26200 |
| Python | 3.12.14 |
| PostgreSQL | 18.3; binarios ya instalados, clúster de prueba nuevo y aislado |
| Base y usuario | agente_pe / agente_app, localhost:55432, credenciales ficticias |
| Servidor NIDS de verificación | localhost:19009 |
| Tcl/Tk | 8.6.12; ventanas Tk reales en Windows |
| Scapy | 2.8.0 |
| cryptography | 50.0.2 |
| psycopg / psycopg-binary | 3.3.6 / 3.3.6 |
| python-dotenv | 1.2.4 |
| pytest | 9.1.1 |

Las dependencias se instalaron en un entorno de trabajo separado. La creación inicial del venv no pudo completar ensurepip; se instaló con el pip del runtime apuntando al venv. El primer intento de mantener PostgreSQL en segundo plano no sobrevivió al cierre del ejecutor, por lo que se mantuvo en una sesión de ejecución activa; después las conexiones y las pruebas se completaron. No se sustituyó PostgreSQL por SQLite.

## Línea base previa a las modificaciones

**Comprobado.** Se ejecutaron `db/init_db.py`, `servidor/servidor.py`, `sensor/sensor.py --demo`, lectura de alertas y exportación contra PostgreSQL. La inicialización creó tablas y administrador; el handshake y la persistencia de cinco alertas funcionaron. Se reprodujeron:

- Demo con texto «generando los 4 ataques» pese a generar cinco.
- ARP Spoofing con CRITICA en vez de ALTA.
- Regla de malware con nombre «Puerto asociado a malware».
- CSV con fecha_hora y tipo_ataque vacíos y orden descendente.

**Solo código en la línea base:** sensor acoplado a BD; salt inválido silenciado; RSA no persistente y sin autenticación/fijación de huella/secuencias; conteo SYN por origen; anomalía real alimentada con muestras de uno; ausencia de bloqueo/auditoría/HMAC y de vistas solicitadas. Estos hallazgos no se presentan como ensayos de ataque contra la versión antigua.

Salida real de la línea base:

```text
$ python db/init_db.py
Código de salida: 0
============================================================
 AGENTE PE - INICIALIZACION DE BASE DE DATOS
============================================================
[+] Esquema de base de datos inicializado.
[+] Administrador inicial creado: admin

Tablas disponibles:
  - alertas
  - parametros
  - usuarios

$ python sensor/sensor.py --demo
Código de salida: 0
[+] Conectado al servidor 127.0.0.1:19009
[+] Handshake completado: clave AES-256 intercambiada via RSA-2048.
[*] Modo DEMOSTRACION: generando los 4 ataques de forma simulada.
==============================================================

--- Simulando escaneo de puertos (25 puertos) ---
  [ALERTA-ALTA] Escaneo de puertos  (192.168.1.99 -> 192.168.1.10)  [enviada cifrada]

--- Simulando ARP spoofing ---
  [ALERTA-CRITICA] ARP Spoofing  (192.168.1.1 -> Red local)  [enviada cifrada]

--- Simulando SYN flood (150 SYN/s) ---
  [ALERTA-CRITICA] SYN Flood  (192.168.1.99 -> 192.168.1.20)  [enviada cifrada]

--- Simulando anomalia estadistica ---
  [ALERTA-MEDIA] Anomalia estadistica  (Red -> N/A)  [enviada cifrada]

--- Simulando trafico a puerto de malware (31337) ---
  [ALERTA-CRITICA] Puerto asociado a malware  (192.168.1.99 -> 192.168.1.15)  [enviada cifrada]

[*] Demostracion finalizada. Revise la consola del servidor.

$ python -c from db.database import BaseDatos; d=BaseDatos(); print([(a['tipo'],a['severidad']) for a in d.leer_alertas()]); d.exportar_csv('../baseline.csv')
Código de salida: 0
[('Puerto asociado a malware', 'CRITICA'), ('Anomalia estadistica', 'MEDIA'), ('SYN Flood', 'CRITICA'), ('ARP Spoofing', 'CRITICA'), ('Escaneo de puertos', 'ALTA')]

==============================================================
 Agente PE - Servidor Central
==============================================================
 Escuchando en 127.0.0.1:19009
 Par RSA-2048 generado. Esperando sensores...
 Base de datos: PostgreSQL 127.0.0.1:55432/agente_pe
==============================================================
[+] Sensor conectado desde 127.0.0.1:50076
[+] Clave de sesion AES-256 establecida con 127.0.0.1 (intercambiada via RSA-2048).
  >> [11:38:01] ALERTA #1 [ALTA] Escaneo de puertos
       192.168.1.99 -> 192.168.1.10 | 20 puertos diferentes en 10 segundos
  >> [11:38:02] ALERTA #2 [CRITICA] ARP Spoofing
       192.168.1.1 -> Red local | La IP 192.168.1.1 cambio de MAC: aa:bb:cc:dd:ee:01 -> 66:66:66:66:66:66
  >> [11:38:03] ALERTA #3 [CRITICA] SYN Flood
       192.168.1.99 -> 192.168.1.20 | 100 solicitudes SYN por segundo
  >> [11:38:04] ALERTA #4 [MEDIA] Anomalia estadistica
       Red -> N/A | Valor=2000, media=503.20, z-score=151.58, umbral=3.0
  >> [11:38:06] ALERTA #5 [CRITICA] Puerto asociado a malware
       192.168.1.99 -> 192.168.1.15 | Puerto 31337: Back Orifice
[-] Sensor 127.0.0.1 desconectado.

CSV BASE:
id,fecha_hora,tipo_ataque,severidad,origen,destino,detalle
5,,,CRITICA,192.168.1.99,192.168.1.15,Puerto 31337: Back Orifice
4,,,MEDIA,Red,N/A,"Valor=2000, media=503.20, z-score=151.58, umbral=3.0"
3,,,CRITICA,192.168.1.99,192.168.1.20,100 solicitudes SYN por segundo
2,,,CRITICA,192.168.1.1,Red local,La IP 192.168.1.1 cambio de MAC: aa:bb:cc:dd:ee:01 -> 66:66:66:66:66:66
1,,,ALTA,192.168.1.99,192.168.1.10,20 puertos diferentes en 10 segundos
```

## Verificación final obligatoria

| Punto de la solicitud | Estado | Resultado observado |
|---|---|---|
| 1. Base nueva e init dos veces | Comprobado | Se recreó agente_pe en el clúster aislado. Ambas ejecuciones terminaron con código 0; primera creó administrador y segunda lo conservó. Cuatro tablas disponibles. |
| 2. Servidor, huella y demo | Comprobado | Servidor mostró huella; sensor configurado con ella; demo terminó con código 0. Cinco filas con nombres/severidades exactos. |
| 3. Token y huella incorrectos | Comprobado | Ambos sensores terminaron con código 1 y mensajes específicos; no se insertaron alertas de esas sesiones. |
| 4. Caída y reinicio durante demo | Comprobado | Se terminó el proceso servidor tras la primera alerta; el sensor conservó pendientes, reintentó en 2 y 4 s, hizo nuevo registro y envió las cuatro restantes en orden. Total de dos demos: 10 filas. |
| 5. Parámetros en vivo | Comprobado | UPDATE de UMBRAL_PUERTOS a 23; el motor recibió 23 sin reinicio en 1,02 s, dentro del ciclo periódico de 5 s. Se restauró 20. |
| 6. CSV | Comprobado | 10 filas; siete columnas llenas, encabezados exactos, orden ascendente y BOM efbbbf. |
| 7. Manipulación SQL | Comprobado | Antes: 10 íntegras. UPDATE de fecha del ID 1: 9 íntegras y alteradas [1]. Los tests adicionales modifican tipo, cifrado y firma. |
| 8. pytest completo | Comprobado | 52 passed in 40.17s, sin omisiones ni fallos, incluida integración PostgreSQL. |
| 9. GUI ambos roles | Comprobado | Ventanas y widgets Tk reales; vistas y acciones recorridas mediante llamadas/invocaciones de widgets; cero excepciones de Tk. Los messagebox y selector de archivo se interceptaron para evitar bloqueos y registrar títulos/mensajes. |

### Evidencia de inicialización y demo final

**01_init_nueva_primera** — código de salida 0.

```text
============================================================
 AGENTE PE - INICIALIZACION DE BASE DE DATOS
============================================================
[+] Esquema de base de datos inicializado.
[+] Administrador inicial creado: admin

Tablas disponibles:
  - alertas
  - auditoria
  - parametros
  - usuarios
```

**01_init_nueva_segunda** — código de salida 0.

```text
============================================================
 AGENTE PE - INICIALIZACION DE BASE DE DATOS
============================================================
[+] Esquema de base de datos inicializado.
[+] Ya existe un administrador.

Tablas disponibles:
  - alertas
  - auditoria
  - parametros
  - usuarios
```

**02_demo_huella** — código de salida 0.

```text
[*] Intento de conexión 1 a 127.0.0.1:19009...[*] Modo DEMOSTRACION: generando los 5 ataques de forma simulada.

[+] Parámetros recibidos: {'MIN_MUESTRAS': 8, 'SIGMA_ANOMALIA': 3.0, 'UMBRAL_PUERTOS': 20, 'UMBRAL_SYN': 100, 'VENTANA_ESCANEO': 10}
[+] Sensor autenticado y conectado a 127.0.0.1:19009. RSA-2048 + AES-256-GCM.
  [ALERTA-ALTA] Escaneo de puertos [guardada en el servidor]
  [ALERTA-ALTA] ARP Spoofing [guardada en el servidor]
  [ALERTA-CRITICA] SYN Flood [guardada en el servidor]
  [ALERTA-MEDIA] Anomalia estadistica [guardada en el servidor]
[*] Ataques generados. Esperando el envío de la cola; Ctrl+C para salir.
  [ALERTA-CRITICA] Trafico a puerto de malware [guardada en el servidor]
```

**03_token_incorrecto** — código de salida 1.

```text
[*] Intento de conexión 1 a 127.0.0.1:19009...[*] Modo DEMOSTRACION: generando los 5 ataques de forma simulada.

[!] Sensor rechazado: token inválido. Revise AGENTE_TOKEN_SENSOR.
[!] Se cierra con 1 alertas pendientes en memoria; se perderán al salir.
```

**03_huella_incorrecta** — código de salida 1.

```text
[*] Intento de conexión 1 a 127.0.0.1:19009...
[*] Modo DEMOSTRACION: generando los 5 ataques de forma simulada.
[!] Huella del servidor no coincide: posible ataque de intermediario
[!] Se cierra con 1 alertas pendientes en memoria; se perderán al salir.
```

Alertas observadas, en orden de generación:

| Tipo | Severidad |
|---|---|
| Escaneo de puertos | ALTA |
| ARP Spoofing | ALTA |
| SYN Flood | CRITICA |
| Anomalia estadistica | MEDIA |
| Trafico a puerto de malware | CRITICA |

### Evidencia de reconexión

```text
[*] Intento de conexión 1 a 127.0.0.1:19009...
[*] Modo DEMOSTRACION: generando los 5 ataques de forma simulada.
[+] Parámetros recibidos: {'MIN_MUESTRAS': 8, 'SIGMA_ANOMALIA': 3.0, 'UMBRAL_PUERTOS': 20, 'UMBRAL_SYN': 100, 'VENTANA_ESCANEO': 10}
[+] Sensor autenticado y conectado a 127.0.0.1:19009. RSA-2048 + AES-256-GCM.
  [ALERTA-ALTA] Escaneo de puertos [guardada en el servidor]
[*] Reintentando conexión en 2 s...
[*] Intento de conexión 2 a 127.0.0.1:19009...
[*] Ataques generados. Esperando el envío de la cola; Ctrl+C para salir.
[!] Canal no disponible; las alertas se conservan en la cola.
[*] Reintentando conexión en 4 s...
[*] Intento de conexión 3 a 127.0.0.1:19009...
[+] Parámetros recibidos: {'MIN_MUESTRAS': 8, 'SIGMA_ANOMALIA': 3.0, 'UMBRAL_PUERTOS': 20, 'UMBRAL_SYN': 100, 'VENTANA_ESCANEO': 10}
[+] Sensor autenticado y conectado a 127.0.0.1:19009. RSA-2048 + AES-256-GCM.
  [ALERTA-ALTA] ARP Spoofing [guardada en el servidor]
  [ALERTA-CRITICA] SYN Flood [guardada en el servidor]
  [ALERTA-MEDIA] Anomalia estadistica [guardada en el servidor]
  [ALERTA-CRITICA] Trafico a puerto de malware [guardada en el servidor]
```

La huella de la clave persistente fue idéntica antes y después de reiniciar. Las esperas completas 2, 4, 8, 16, 30, 30 se comprobaron además con un reloj/espera sustituidos en un test unitario; no se esperaron todos esos intervalos reales durante el corte del demo.

### GUI: recorrido ejecutado

El recorrido automatizado abrió la aplicación, invocó botones y recorrió cada vista con PostgreSQL real. Confirmó:

- Login: campo oculto/visible, binding Enter presente y mensaje por campos vacíos. La interacción física con la tecla Enter no se simuló; se invocó el botón INGRESAR.
- Ambos roles: Dashboard, historial con/sin resultados, filtros inválidos, filtro por severidad/IP, limpieza, orden de todas las columnas, detalle con hash, integridad con IDs rojos y Mi perfil.
- Cambio de contraseña: confirmación inválida, cambio correcto y restauración mediante el formulario.
- Administrador: formulario nuevo/editar usuario, validación de datos, creación, edición con desbloqueo y eliminación; parámetros inválidos/válidos; auditoría con resultados y vacía.
- Operador: menú restringido y acceso denegado al llamar las tres vistas administrativas.
- Ambos roles: exportación, aviso crítico nuevo, ausencia de repetición por ID, supresión de avisos históricos y cierre de sesión.
- PostgreSQL no disponible: pantalla «⚠  Error de conexión» con mensaje controlado, usando un puerto local sin servicio.

Los avisos críticos, detalle, integridad y formularios son Toplevel reales. Los diálogos nativos de confirmación/error/archivo se sustituyeron solo en el script externo de verificación; el código entregado usa messagebox/filedialog normales. Se ejecutó bell, pero no se comprobó auditivamente la salida de sonido. No se incluyen capturas.

Registro de etapas del recorrido:

```text
login_mostrar_password_enter_y_vacio: True
ADMINISTRADOR_login_sin_avisos_historicos: ['_mostrar_dashboard', '_mostrar_alertas', '_mostrar_usuarios', '_mostrar_parametros', '_mostrar_auditoria', '_mostrar_perfil', '_exportar_csv']
ADMINISTRADOR_dashboard: True
ADMINISTRADOR_historial_filtros_orden_detalle_integridad: True
ADMINISTRADOR_perfil_password_validacion_y_guardado: True
ADMINISTRADOR_crud_ventanas_y_desbloqueo: True
ADMINISTRADOR_parametros: True
ADMINISTRADOR_auditoria_con_datos_vacio_filtros: True
ADMINISTRADOR_exportacion: True
ADMINISTRADOR_aviso_critico_unico: True
ADMINISTRADOR_logout: True
OPERADOR_login_sin_avisos_historicos: ['_mostrar_dashboard', '_mostrar_alertas', '_mostrar_perfil', '_exportar_csv']
OPERADOR_dashboard: True
OPERADOR_historial_filtros_orden_detalle_integridad: True
OPERADOR_perfil_password_validacion_y_guardado: True
OPERADOR_restricciones_de_vistas: True
OPERADOR_exportacion: True
OPERADOR_aviso_critico_unico: True
OPERADOR_logout: True
pantalla_error_postgresql_no_disponible: ['⚠  Error de conexión', 'No se pudo conectar con PostgreSQL. Revise el servicio y las variables DB_ de .env.']
Excepciones Tk registradas: []
```

### Compatibilidad y comprobaciones adicionales

| Escenario | Estado | Evidencia / límite |
|---|---|---|
| Consola de texto normal y cruda | Comprobado | Ambos procesos terminaron con código 0; resumen y campos cifrados visibles. |
| Consola --vivo | Solo código | Conserva el bucle anterior y usa el mismo método de lectura comprobado; no se mantuvo una sesión interactiva prolongada. |
| Lanzador sin venv | Comprobado | Mostró mensaje claro y no inició componentes. |
| Lanzador: comillas, argumento, modo demo y fallo de init | Solo código | Revisados; no se abrió el conjunto de terminales del .bat ni se indujo el fallo de init desde él. El init sí se ejecutó directamente. |
| Sensor sin credenciales de BD | Comprobado | Test en proceso separado importa/crea Sensor sin clave maestra/DB_PASSWORD y sin importar psycopg ni db.database. |
| Captura real con Npcap | Pendiente | No se usó tráfico real ni captura elevada. |
| Ctrl+C físico en captura/espera/demo | Pendiente | Cierre por método/evento y sockets comprobado; la pulsación de consola Windows no se ensayó. |
| Correo opcional | Comprobado con sustituto / entrega pendiente | Test verifica que solo CRITICA invoca el envío configurado. SMTP/STARTTLS conserva su implementación; no se probó autenticación ni entrega externa. |
| Compatibilidad Linux | Solo código / ejecución pendiente | Rutas y dependencias compatibles; no se ejecutó Linux ni xvfb-run. |
| Revisión visual manual y diálogos nativos | Pendiente | Widgets reales recorridos, pero sin inspección humana de todas las resoluciones/DPI o confirmaciones nativas. |
| Sintaxis de fuentes | Comprobado | compileall terminó con código 0. |
| ZIP limpio | Comprobado | Empaquetado por lista de exclusión y validación de miembros; sin secretos locales, claves, bases, entornos, cachés ni bytecode. |

## Salida real de pytest final

Comando: `python -m pytest -ra --basetemp=..\pytest-final-temp`, ejecutado desde la raíz del proyecto con `AGENTE_TEST_DSN` apuntando a la base aislada. El valor de contraseña no se reproduce aquí. Cada prueba de BD creó y eliminó un esquema temporal propio.

```text
============================= test session starts =============================
platform win32 -- Python 3.12.14, pytest-9.1.1, pluggy-1.7.0
rootdir: C:\Users\Carlos\Documents\Codex\2026-10-17\revis\work\Proyecto-AgentePe
collected 52 items

tests\test_canal.py ..[-] Sensor 127.0.0.1 desconectado.
....[-] Sensor 127.0.0.1 desconectado.
......                                         [ 23%]
tests\test_crypto.py ........                                            [ 38%]
tests\test_database.py ..............                                    [ 65%]
tests\test_deteccion.py ..........                                       [ 84%]
tests\test_passwords.py ........                                         [100%]

============================= 52 passed in 40.17s =============================
```

La primera ejecución también pasó (49 pruebas); posteriormente se añadieron tres verificaciones de espera máxima, independencia del sensor y correo con sustituto. La salida anterior corresponde a la suite final de 52 casos. No se han inventado resultados de tráfico real, Linux, SMTP ni revisión visual humana.

## Actualización v2.1 — Consola web

Fecha de ejecución: **15 de noviembre de 2026**, zona America/Lima (UTC−05:00).

| Elemento | Versión / condición |
|---|---|
| Sistema | Linux (Ubuntu 24.04), entorno de desarrollo |
| Python | 3.12.3 |
| PostgreSQL | 16.15; base de pruebas aislada `agente_pe_pruebas`, credenciales ficticias |
| Flask / Werkzeug / Jinja2 | 3.1.3 / 3.1.9 / 3.1.6 |
| waitress | 3.0.2 |
| Navegador de verificación | Chromium automatizado con Playwright |

| Escenario | Estado | Evidencia |
|---|---|---|
| Suite completa con PostgreSQL | Comprobado | 66 pruebas aprobadas; salida abajo. |
| Suite sin PostgreSQL | Comprobado | 42 aprobadas y 24 omitidas con motivo explícito. |
| Recorrido de todas las vistas con ADMINISTRADOR y OPERADOR | Comprobado | Navegador automatizado a 1366×820, sin errores de JavaScript. Las respuestas 400 y 403 observadas corresponden a validaciones esperadas. |
| Diseño responsivo | Comprobado | Todas las vistas a 768×1024 y 390×844 sin desbordamiento horizontal; en celular, menú lateral desplegable y tablas en fichas. |
| Instalación limpia | Comprobado | Copia nueva del proyecto, venv nuevo e instalación de `requirements.txt`; la consola web inició y respondió en todas las rutas. |
| PostgreSQL detenido | Comprobado | La consola web muestra la pantalla de error de conexión y la API responde 503. |
| Ejecución en Windows | Pendiente | Debe confirmarse en el equipo del laboratorio al tomar las capturas de los manuales. |
| Acceso desde otro equipo (`--host 0.0.0.0`) | Solo código | Opción implementada; no se probó entre dos equipos. |

Salida real de pytest (`python -m pytest -ra`, con `AGENTE_TEST_DSN` apuntando a la base aislada; la contraseña no se reproduce):

```text
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-9.2.0, pluggy-1.7.0
rootdir: /home/claude/Proyecto-AgentePe
collected 66 items

tests/test_canal.py ..[-] Sensor 127.0.0.1 desconectado.
..........                                         [ 18%]
tests/test_consola_web.py ..............                                 [ 39%]
tests/test_crypto.py ........                                            [ 51%]
tests/test_database.py ..............                                    [ 72%]
tests/test_deteccion.py ..........                                       [ 87%]
tests/test_passwords.py ........                                         [100%]

============================= 66 passed in 24.31s ==============================
```

## Actualización v2.2 — Correcciones de seguridad

Entorno: Linux, Python 3.12, PostgreSQL 16 en localhost, base exclusiva de pruebas.

| Escenario | Resultado |
|---|---|
| 1 000 IP de origen falsificadas con `MAX_ENTRADAS=50` | Ninguna tabla del motor supera 50 entradas |
| Entradas vencidas tras la ventana de escaneo | Se eliminan en la siguiente limpieza |
| Escaneo real con tablas al límite | La alerta de escaneo se sigue generando |
| Sesión completa grabada y reenviada | El servidor cierra la conexión; no se guarda una segunda alerta |
| Registro con un reto distinto | Rechazado |
| Sensor sin `AGENTE_HUELLA_SERVIDOR` | No envía el token; muestra la huella recibida |
| Sensor con `--confiar-primera-vez` | Conecta con advertencia |
| Operador desactivado con sesión abierta | La API responde 401 y no permite exportar |
| 31 minutos sin actividad / 9 horas de sesión | La sesión se cierra (401 en la API, redirección en páginas) |
| Consulta automática con `X-Agente-Sondeo` | No renueva la actividad |
| `init_db.py` sin `AGENTE_SALT` | Se detiene con el mensaje y el comando para generarlo |
| Demostración completa: servidor, sensor con huella y consola web | 5 alertas guardadas y visibles en la consola, sin errores de JavaScript |

Salida real de pytest:

```text
...............[-] Sensor 127.0.0.1 desconectado.
......................................................... [ 91%]
.......                                                                  [100%]
79 passed in 19.67s
```

## Actualización v2.3 — Nuevas detecciones e integridad reforzada

Entorno: Linux, Python 3.12, Scapy, PostgreSQL 16 en localhost, base exclusiva de pruebas, Chromium (Playwright) y Tkinter sobre Xvfb.

| Escenario | Resultado |
|---|---|
| 150 SYN con handshake completo hacia un servidor | Sin alerta |
| 100 SYN sin ACK final (con SYN-ACK del servidor) | SYN Flood con «sin completar el handshake (100%)» |
| Paquetes NULL, FIN y Xmas a 5 puertos | Escaneo sigiloso con las tres técnicas |
| SYN al puerto 445 de 15 IP privadas / de 30 IP públicas al 443 | Escaneo horizontal / sin alerta |
| 1000 UDP por segundo; 20 puertos UDP desde puerto alto | UDP Flood; Escaneo UDP |
| 100 respuestas DNS desde el puerto 53 a puertos efímeros | Sin alerta |
| 100 pings a un destino; ping a 15 equipos | ICMP Flood; Ping Sweep |
| Segundo servidor DHCP tras aprender el primero / fuera de la lista | DHCP Spoofing |
| 60 MAC nuevas al iniciar / 50 tras el aprendizaje / multicast | Sin alerta / MAC Flooding / ignoradas |
| 10 nombres hexadecimales largos a un dominio / dominios comunes repetidos | DNS Tunneling / sin alerta |
| Paquetes reales de Scapy (TCP por banderas, DNS, DHCP, ICMP, ICMPv6, IPv6, ARP) | Cada uno llega a la regla correcta |
| Demostración completa con servidor, sensor y consola web | 14 alertas guardadas y visibles; integridad 14/14 y cadena completa |
| Alerta borrada directamente en la base | La cadena se rompe en el ID siguiente |
| Registro de auditoría modificado y luego borrado | Ruptura detectada en ambos casos |
| Operador intenta verificar la auditoría | Rechazado (403) |
| Permisos mínimos: login, alertas, CRUD de usuarios y parámetros como `agente_app` | Funcionan |
| Permisos mínimos: `UPDATE`/`DELETE`/`TRUNCATE` en alertas o auditoría, `ALTER TABLE`, `CREATE TABLE` | Rechazados por PostgreSQL |
| Consola de escritorio, vista Parámetros | Muestra los 12 parámetros con sus valores |

Salida real de pytest:

```text
...[!] Mensaje o handshake rechazado de 127.0.0.1: datos inválidos o integridad incorrecta.
..................................................................... [ 69%]
................................                                         [100%]
104 passed in 22.52s
```
