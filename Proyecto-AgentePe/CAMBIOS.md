# Cambios aplicados — Agente PE v2, v2.1, v2.2 y v2.3

Se conservan Python, Scapy, cryptography, psycopg v3, python-dotenv, Tkinter y PostgreSQL. No se añadieron dependencias de ejecución. `pytest` se instala únicamente desde `requirements-dev.txt`. El ZIP conserva los directorios originales y añade las pruebas y esta documentación.

## Etapa inicial: línea base

- Se extrajo una copia de trabajo y se conservó otra del código original para la comparación.
- Se reutilizaron los binarios de PostgreSQL 18.3 ya instalados para crear un clúster independiente en localhost:55432. No se modificó la base habitual del equipo.
- Se crearon `agente_app` y `agente_pe` siguiendo `db/01_crear_bd.sql`, con datos ficticios. Se ejecutaron `init_db.py`, servidor y demo originales.
- Se confirmaron cinco alertas, las diferencias de nombre/severidad y las columnas vacías del CSV. La evidencia está en `REPORTE_PRUEBAS.md`.

## Fase 1 — Correcciones

| Archivo | Cambio y motivo |
|---|---|
| `db/database.py` | CSV con siete encabezados solicitados, claves `fecha` y `tipo`, orden cronológico ascendente, UTF-8 con BOM, todas las filas y retorno de cantidad. |
| `consola/consola_gui.py` | El éxito de exportación muestra cantidad y destino. |
| `config.py` | Un salt no hexadecimal o menor de 16 bytes genera un error claro. Se corrigió también el valor de ejemplo anterior, que era demasiado corto. |
| `sensor/detection_engine.py` | ARP Spoofing pasa a ALTA; la regla de malware usa `Trafico a puerto de malware`. |
| `sensor/sensor.py` | El demo anuncia «generando los 5 ataques». |
| `iniciar_agente_pe.bat` | Comillas cerradas; interfaz por argumento o configuración del sensor; modo demo; control de venv y de error de inicialización; aviso de Administrador/Npcap. |

## Fase 2 — Separación del sensor y PostgreSQL

| Archivo | Cambio y motivo |
|---|---|
| `sensor/detection_engine.py` | Se eliminan importación y creación de `BaseDatos`. Valores por defecto y `aplicar_parametros` con validación y exclusión mutua. Instanciación sin red ni credenciales. |
| `servidor/servidor.py` | Parámetros iniciales tras autenticar; lectura cada cinco segundos; envío GCM solo ante cambios; valores ausentes vuelven a sus valores por defecto. |
| `sensor/sensor.py` | Receptor propio para parámetros y confirmaciones; captura independiente del canal. |
| `*/__init__.py` | Paquetes explícitos para importar correctamente tanto en scripts como en pytest y evitar conflictos entre `sensor.py` y el paquete `sensor`. |

Se corrigieron dos diferencias adicionales respecto de las condiciones solicitadas: SYN Flood acumula por **destino**, sumando orígenes, y la anomalía compara el valor actual con **media + sigma·desviación** de muestras anteriores, con desigualdad estricta. En captura real se muestrean paquetes por segundo, incluidos intervalos vacíos; contar cada paquete como una muestra de valor uno impedía detectar variaciones. Se conserva el antirruido de tres segundos.

## Fase 3 — Canal autenticado

| Archivo | Cambio y motivo |
|---|---|
| `crypto/hybrid_crypto.py` | Huella SHA-256 DER/SPKI, guardar/cargar RSA cifrada y funciones comunes de tramas con longitud máxima de 1 MiB. Se mantienen todos los nombres públicos anteriores. |
| `servidor/servidor.py` | RSA-2048 persistente en `servidor/claves/servidor_rsa.pem`, protegida con BestAvailableEncryption y frase maestra. Imprime huella. Token obligatorio comparado en tiempo constante, registro con nombre de equipo, secuencias estrictamente crecientes y validación de tipo/severidad. |
| `sensor/sensor.py` | Huella fijada por configuración, advertencia con huella recibida si está vacía, aborto ante discrepancia, registro GCM con token/equipo/secuencia. |
| `config.py` | Nuevas variables token, huella e interfaz. |
| `.gitignore` | Exclusión de claves privadas generadas. |

## Fase 4 — Robustez del sensor

| Archivo | Cambio y motivo |
|---|---|
| `sensor/sensor.py` | Hilo de conexión con esperas 2, 4, 8, 16, 30… segundos; deque de 1000; envío en orden tras reconectar; nuevo handshake y registro por sesión; cierre mediante evento y sockets cerrables. El demo espera la cola. |
| `servidor/servidor.py` | Confirmación GCM después del INSERT, para no retirar una alerta de la cola solo por haberla escrito al socket. Cierre de conexiones e hilos durante parada. |

La cola es volátil y al llenarse elimina la alerta más antigua con aviso. Un corte entre INSERT y confirmación puede generar un duplicado al reconectar; no se añadió una garantía de unicidad persistente ajena a la solicitud. El correo crítico se ejecuta fuera de la confirmación, conservando el módulo opcional existente.

## Fase 5 — Integridad de alertas

| Archivo | Cambio y motivo |
|---|---|
| `crypto/hybrid_crypto.py` | HKDF con contexto propio para separar la clave de integridad de la clave AES; HMAC-SHA256. `hash_sha256` se conserva por compatibilidad, pero no firma alertas v2. |
| `db/database.py` | Fecha generada antes del INSERT; firma canónica con microsegundos y seis campos en el orden solicitado; `verificar_integridad` devuelve total, íntegras e IDs alteradas, incluyendo campos cifrados ilegibles. |
| `README.md` | Migración de base de prueba mediante `TRUNCATE alertas`, incompatibilidad de firmas anteriores y necesidad de conservar frase/salt. |

## Fase 6 — Usuarios, bloqueo y auditoría

| Archivo | Cambio y motivo |
|---|---|
| `db/02_esquema.sql` | Tabla auditoría e índice por fecha; columnas `intentos_fallidos` y `bloqueado_hasta` mediante ALTER idempotente. |
| `db/database.py` | Registro de los once eventos; bloqueo por tres fallos durante cinco minutos; contador reiniciado al autenticar; mensajes genéricos para cuentas inexistentes/inactivas; bloqueo equivalente para nombres inexistentes respaldado por auditoría. |
| `db/database.py` | Cambio de contraseña con actual, nueva y confirmación; política de ocho caracteres, letra y número; PBKDF2 compatible; opción de desbloquear en edición. |
| `db/database.py` | Protección de propia cuenta y último administrador activo, incluida degradación de rol; validación de permisos en operaciones administrativas y bloqueo transaccional al cambiar/eliminar administradores. |
| `db/database.py` | Actualización atómica de varios parámetros; errores de PostgreSQL convertidos a mensajes aptos para GUI. |
| `db/init_db.py` | Reutiliza hash/política de contraseñas y registra creación del administrador; no altera contraseñas existentes. |

Los detalles de auditoría registran operaciones y objetivos, nunca contraseñas. Las mutaciones administrativas y su auditoría comparten transacción. La exportación escribe el archivo y después registra la operación; si falla ese registro, la GUI informa el error aunque el archivo pueda haberse creado.

## Fase 7 — Interfaz y compatibilidad

| Archivo | Cambio y motivo |
|---|---|
| `consola/consola_gui.py` | Conserva paleta, fuentes, iconos, encabezado, tarjetas KPI y resumen del Dashboard. Menús por rol con opción activa resaltada. |
| `consola/consola_gui.py` | Login: mostrar contraseña, Enter y errores de bloqueo. Comprobación real de PostgreSQL antes de mostrar login. |
| `consola/consola_gui.py` | Historial separado con seis columnas, filtros validados, búsqueda IP descifrada, orden alterno por encabezado, contador, estado vacío, detalle completo y barras de desplazamiento. |
| `consola/consola_gui.py` | Mi perfil con datos de cuenta y cambio de contraseña; Auditoría exclusiva de administrador con filtros. |
| `consola/consola_gui.py` | Verificación de integridad con IDs rojos; aviso crítico no modal y bell solo para IDs nuevos posteriores al inicio de sesión. |
| `consola/consola_gui.py` | Edición de usuario con desbloqueo, columna de bloqueo, restricciones del backend y actualización de sesión al editar la propia cuenta. |
| `consola/consola_gui.py` | Actualización periódica consciente de la vista activa; cancelación de temporizador al cerrar sesión; registro de LOGOUT al cerrar ventana; sin trazas crudas en diálogos. |
| `consola/consola.py` | Corrige índices de origen/detalle en vista cruda; conserva listado, vivo y crudo, sin nuevas funciones. |
| `notificador.py` | Se mantiene sin cambios; continúa usando STARTTLS y configuración opcional. |

## Fase 8 — Pruebas

| Archivo | Cobertura |
|---|---|
| `tests/conftest.py` | Rutas, secretos ficticios y esquemas temporales PostgreSQL solo con DSN explícito. Omisión con motivo si no está disponible. |
| `tests/test_crypto.py` | RSA/GCM/CBC, manipulación GCM, derivación determinista, huella y persistencia cifrada, HMAC, salt inválido. |
| `tests/test_deteccion.py` | Cinco reglas y controles negativos, límites de tiempo, σ=0, antirruido, actualización de umbrales. |
| `tests/test_passwords.py` | Hash/salt, verificación y política. |
| `tests/test_canal.py` | Sockets/hilos reales con almacenamiento sustituido; token/huella/secuencia, parámetros, cola/reconexión, espera máxima, independencia de psycopg y ruta de correo con sustituto. |
| `tests/test_database.py` | Login/bloqueo, expiración/desbloqueo, CRUD y restricciones, CSV, HMAC ante UPDATE, cambio de contraseña, once eventos de auditoría y actualización atómica. |
| `requirements-dev.txt` | Dependencias de desarrollo; `requirements.txt` original no cambia. |

Resultado final: **52 pruebas aprobadas**, sin fallos ni omisiones. Además se ejecutaron procesos completos contra PostgreSQL y un recorrido de widgets Tk con ambos roles. Los detalles y límites están en el reporte.

## Fase 9 — Configuración y documentación

- `.env.example`: token ficticio, huella vacía documentada, interfaz, salt válido y contraseña inicial de ejemplo conforme a política.
- `.gitignore`: claves y caché pytest; conserva exclusiones de secretos y entornos.
- `README.md`: mantiene secciones originales e integrantes y amplía instalación, variables, seguridad, permisos, ejecución y pruebas.
- `GUIA_VALIDACION.md`: topología y comandos acotados para las cinco reglas, controles negativos, tabla en blanco y demostración de manipulación SQL.
- `INVENTARIO_VISTAS.md`: vistas, ventanas, diálogos y estados con códigos y variantes por rol.
- `REPORTE_PRUEBAS.md`: evidencia real y clasificación Comprobado / Solo código / Pendiente.

## Preparación de la entrega

`Agente_PE_v2.zip` incluye fuentes, pruebas, configuración de ejemplo y los cuatro reportes. Excluye `.env`, claves generadas, bases/clústeres, `.git`, entornos, cachés, bytecode, capturas y archivos temporales. Los cuatro reportes también se entregan por separado.

## Versión 2.1 — Consola web

Se añade una consola web responsiva como consola principal. La consola de escritorio y la consola de texto se conservan sin cambios. Se agregan dos dependencias de ejecución, `flask` y `waitress`; `db/database.py` no se modificó.

| Archivo | Cambio y motivo |
|---|---|
| `consola_web/app.py` | Aplicación Flask servida con waitress: inicio de sesión, panel de control, historial con filtros y orden, detalle, verificación de integridad, exportación CSV, usuarios, parámetros, auditoría y perfil. Reutiliza `BaseDatos`, sus permisos y su auditoría. Token CSRF, cookies HttpOnly y SameSite, y cabeceras de seguridad. |
| `consola_web/templates/` | Páginas Jinja de cada vista, pantalla de error de conexión y acceso denegado. |
| `consola_web/static/` | Estilos, JavaScript propio, fuentes Fira Sans y Fira Code (OFL), iconos Lucide (ISC) y Chart.js 4.4.1 (MIT). Funciona sin internet. |
| `config.py` | `VERSION = "2.1"`, `AGENTE_WEB_HOST` (por defecto `127.0.0.1`) y `AGENTE_WEB_PUERTO` (por defecto `5000`). |
| `.env.example` | Variables de ejemplo de la consola web. |
| `requirements.txt` | `flask>=3.0` y `waitress>=3.0`. |
| `iniciar_agente_pe.bat` | El paso 4 abre la consola web en lugar de la consola de escritorio. |
| `iniciar_consola_web.bat` | Lanzador individual de la consola web; acepta las opciones de `app.py`. |
| `tests/test_consola_web.py` | 14 pruebas con el cliente de Flask: conexión, cabeceras, CSRF, sesión, login y bloqueo, alertas, integridad, CSV, usuarios, permisos del operador, parámetros, contraseña y cierre de sesión. |
| `README.md`, `GUIA_VALIDACION.md`, `INVENTARIO_VISTAS.md`, `REPORTE_PRUEBAS.md` | Documentación de la consola web y resultados de la versión 2.1. |

Resultado: **66 pruebas aprobadas** con PostgreSQL (52 anteriores y 14 nuevas).

## Versión 2.2 — Correcciones de seguridad

Corrigen los hallazgos de una revisión de seguridad del código. No cambian el uso de la consola ni las tablas de la base.

| Archivo | Cambio y motivo |
|---|---|
| `sensor/detection_engine.py` | Cada tabla del motor (puertos, SYN, ARP y alertas recientes) admite como máximo 10 000 entradas y se limpia cada segundo. Antes crecían sin límite: un ataque con IP de origen falsificadas podía agotar la memoria del sensor y dejarlo sin detectar. |
| `servidor/servidor.py`, `sensor/sensor.py` | El servidor envía un reto aleatorio de 16 bytes en cada conexión y el sensor lo devuelve dentro del registro cifrado. Una sesión grabada y reenviada se rechaza. |
| `sensor/sensor.py` | La huella del servidor es obligatoria: sin `AGENTE_HUELLA_SERVIDOR` el sensor no envía el token y muestra la huella recibida. Nueva opción `--confiar-primera-vez`, solo para laboratorio. |
| `consola_web/app.py`, `static/js/app.js` | Las rutas de la API también comprueban en PostgreSQL que la cuenta siga activa. Cierre de sesión por inactividad (30 min) y por duración máxima (8 h); las consultas automáticas se marcan con `X-Agente-Sondeo` y no renuevan la sesión. |
| `config.py`, `db/database.py`, `db/init_db.py` | `AGENTE_SALT` ya no tiene un valor por defecto público: la base de datos e `init_db.py` lo exigen con un mensaje que indica cómo generarlo. Si una instalación existente usa el salt del ejemplo anterior, sigue funcionando y se muestra una advertencia al iniciar. |
| `.env.example` | `AGENTE_SALT` vacío con instrucciones; nuevas variables `AGENTE_WEB_INACTIVIDAD_MIN` y `AGENTE_WEB_SESION_MAX_HORAS`. |
| `tests/` | 13 pruebas nuevas: tablas acotadas y limpieza del motor, sesión repetida y reto incorrecto, sensor sin huella, usuario desactivado en la API, inactividad, consultas automáticas, duración máxima y salt obligatorio. |

Resultado: **79 pruebas aprobadas** con PostgreSQL (66 anteriores y 13 nuevas).

**Actualización desde v2.1:** actualice servidor y sensores a la vez, porque el handshake cambió. Agregue `AGENTE_HUELLA_SERVIDOR` en cada sensor. Si su `.env` no define `AGENTE_SALT`, copie el valor del ejemplo anterior (`6167656e74655f70655f73616c745f3136`) para seguir leyendo las alertas existentes; en una instalación nueva genere uno propio.

## Versión 2.3 — Nuevas detecciones e integridad reforzada

### Detección (sensor)

| Archivo | Cambio y motivo |
|---|---|
| `sensor/detection_engine.py` | Nueve reglas nuevas: Escaneo sigiloso (NULL, FIN, Xmas), Escaneo horizontal, Escaneo UDP, UDP Flood, ICMP Flood, Ping Sweep, DHCP Spoofing, MAC Flooding y DNS Tunneling. SYN Flood sigue el handshake TCP: exige que la mayoría de los SYN de un segundo no se completen. Siete parámetros nuevos, con validación (`PROPORCION_SEMIABIERTAS` entre 0 y 1). Todas las tablas nuevas respetan el límite de 10 000 entradas de v2.2. |
| `sensor/sensor.py` | Interpreta Ethernet, ARP, IPv4, IPv6, TCP (por banderas), UDP, ICMP, ICMPv6, DNS y DHCP. El modo de demostración genera los 14 tipos de ataque. |
| `config.py`, `.env.example` | Nueva variable `AGENTE_DHCP_AUTORIZADOS` para el sensor. |
| `db/02_esquema.sql` | Valores por defecto de los parámetros nuevos (sin sobrescribir los existentes). |
| `consola_web/app.py`, `consola/consola_gui.py` | Las dos consolas muestran y guardan los 12 parámetros. La API de parámetros actualiza solo los valores recibidos. El gráfico de tipos muestra solo los tipos con alertas y ajusta su altura. |

### Integridad y permisos

| Archivo | Cambio y motivo |
|---|---|
| `crypto/hybrid_crypto.py`, `db/database.py` | Cadena HMAC en alertas y auditoría (`hash_cadena`), con clave HKDF propia y escritura serializada por bloqueo consultivo. Detecta registros borrados o modificados directamente en la base. `verificar_integridad` informa la cadena; nuevo `verificar_auditoria` (solo administradores). La auditoría también queda firmada. |
| `db/init_db.py` | El registro de creación del administrador inicial entra en la cadena. Si las tablas pertenecen a otro rol (permisos mínimos), omite la migración del esquema. |
| `db/03_permisos_minimos.sql` | Nuevo script opcional: las tablas pasan a `agente_propietario`; `agente_app` solo puede leer e insertar en `alertas` y `auditoria`. |
| `consola_web/` | Botón **Verificar auditoría** con su API (`/api/auditoria/verificar`). La verificación de alertas muestra la cifra «Cadena rota». La consola de escritorio informa la cadena en su ventana de integridad. |
| `tests/` | 25 pruebas nuevas: reglas nuevas y sus casos sin alerta, interpretación de paquetes reales de Scapy, demostración con los 14 tipos, cadena de alertas y auditoría, verificación por rol y parámetros en la consola web. |

Resultado: **104 pruebas aprobadas** con PostgreSQL (79 anteriores y 25 nuevas).

**Actualización desde v2.2:** ejecute `init_db.py` (o el lanzador) para agregar las columnas y los parámetros nuevos. Las alertas y la auditoría existentes quedan «sin cadena» y siguen verificándose por su firma. Actualice servidor y sensores juntos. Si quiere aplicar permisos mínimos, ejecute `03_permisos_minimos.sql` después.
