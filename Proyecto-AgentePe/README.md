# Agente PE — Sistema de Detección de Intrusos en Red (NIDS)

Agente PE v2.3 es un NIDS para PYMES peruanas, desarrollado en la UCSM, curso Gestión de Redes Empresariales, Sección C. Captura tráfico pasivamente (TCP, UDP, ICMP, ARP, DNS, DHCP, Ethernet e IPv6), aplica catorce reglas y envía alertas al servidor central mediante RSA-2048 y AES-256-GCM. PostgreSQL conserva los campos sensibles cifrados con AES-256-CBC y protege la integridad de cada alerta con HMAC-SHA256. Incluye una consola web responsiva (Flask), la consola de escritorio Tkinter, una consola de texto y correo opcional para alertas críticas.

## Integrantes

- Ala Loza, Carlos Eduardo
- Chuma Condo, Jose Adriano
- Mancilla Neyra, Samir Luis
- Melo Aranibar, Gustavo Sebastian
- Mita Mamani, Carlos Alberto

## Tecnologías utilizadas

| Tecnología | Versión mínima / uso |
|---|---|
| Python | 3.10+ |
| Scapy | 2.5+, captura y análisis |
| cryptography | 41+, RSA-OAEP/SHA256, AES-256-GCM, AES-256-CBC/PKCS7, PBKDF2 y HKDF |
| psycopg v3 | `psycopg[binary]>=3.1`; no se usa psycopg2 |
| PostgreSQL | 14+ |
| python-dotenv | 1.0+ |
| Flask | 3.0+, consola web |
| waitress | 3.0+, servidor WSGI de la consola web |
| Chart.js | 4.4.1, incluido en `consola_web/static/vendor/`; gráficos de la consola web |
| Tkinter | Incluido en Python de Windows; paquete `python3-tk` en Linux |
| pytest | 7.4+, solo desarrollo |

## Requisitos

- Windows 10/11 como plataforma principal, Python con Tcl/Tk y PostgreSQL instalado. En Linux, Python, Tk y libpcap.
- Npcap instalado y terminal como Administrador para captura real en Windows; permisos de captura en Linux.
- Acceso TCP del sensor al servidor (9009 por defecto). Solo servidor y consolas necesitan acceso a PostgreSQL.
- Una interfaz que vea el tráfico de laboratorio: equipo destino, puerto espejo del switch o TAP. Una tarjeta en una red conmutada no ve automáticamente el tráfico de los demás equipos.
- Un navegador actualizado (Chrome, Edge o Firefox) para la consola web. Por defecto escucha en `127.0.0.1:5000` y no necesita conexión a internet.
- `.env` local con valores propios. El repositorio no contiene credenciales, claves generadas ni una base de datos.

## Estructura del proyecto

```text
Proyecto-AgentePe/
├── config.py
├── notificador.py
├── crypto/
│   ├── __init__.py
│   └── hybrid_crypto.py
├── sensor/
│   ├── __init__.py
│   ├── detection_engine.py
│   └── sensor.py
├── servidor/
│   ├── __init__.py
│   ├── servidor.py
│   └── claves/servidor_rsa.pem   # Se genera localmente; excluido de Git/ZIP
├── db/
│   ├── __init__.py
│   ├── 01_crear_bd.sql
│   ├── 02_esquema.sql
│   ├── 03_permisos_minimos.sql    # Opcional y recomendado: permisos mínimos para agente_app
│   ├── init_db.py
│   └── database.py
├── consola/
│   ├── __init__.py
│   ├── consola.py
│   └── consola_gui.py
├── consola_web/
│   ├── __init__.py
│   ├── app.py
│   ├── templates/                 # Páginas HTML (Jinja)
│   └── static/                    # CSS, JavaScript, fuentes, iconos y Chart.js
├── tests/
│   ├── conftest.py
│   ├── test_crypto.py
│   ├── test_deteccion.py
│   ├── test_passwords.py
│   ├── test_canal.py
│   ├── test_database.py
│   ├── test_paquetes.py
│   └── test_consola_web.py
├── .env.example
├── .gitignore
├── iniciar_agente_pe.bat
├── iniciar_consola_web.bat
├── requirements.txt
├── requirements-dev.txt
├── README.md
├── CAMBIOS.md
├── REPORTE_PRUEBAS.md
├── GUIA_VALIDACION.md
└── INVENTARIO_VISTAS.md
```

## Instalación y ejecución (resumen)

### Windows

1. Instale Python 3.10+ (incluya Tcl/Tk y añádalo al PATH), PostgreSQL 14+ y, para captura real, Npcap.
2. Extraiga o clone el proyecto y abra **CMD** en su carpeta:

   ```bat
   python -m venv venv
   call venv\Scripts\activate.bat
   python -m pip install -r requirements.txt
   copy .env.example .env
   ```

3. Edite `.env`. Defina contraseña de PostgreSQL, frase maestra, salt, token y contraseña del administrador. Genere secretos localmente, por ejemplo:

   ```bat
   python -c "import secrets; print(secrets.token_hex(16))"
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

   El primer comando sirve para el salt; el segundo, para el token. Use una frase maestra distinta. Conserve la frase y el salt: cambiarlos impide descifrar las alertas anteriores. La clave privada RSA también necesita la frase maestra original.

4. Cree la base y el rol como se explica a continuación. Luego ejecute:

   ```bat
   python db\init_db.py
   ```

5. Inicie el servidor y configure su huella en los sensores. Ejecute los componentes en terminales independientes, con el entorno activado:

   ```bat
   python servidor\servidor.py
   python sensor\sensor.py --demo
   python consola_web\app.py
   ```

   La consola web abre el navegador en `http://127.0.0.1:5000`. La consola de escritorio sigue disponible con `python consola\consola_gui.py`.

### Creación de la base de datos

Abra `db/01_crear_bd.sql`, reemplace localmente `CAMBIAR_ESTA_CLAVE` por la contraseña que usará en `DB_PASSWORD` y ejecútelo con el usuario `postgres` contra la base administrativa `postgres`:

```bat
psql -h localhost -U postgres -d postgres -f db\01_crear_bd.sql
```

Este archivo crea el rol `agente_app` y la base `agente_pe`, cuyo propietario es ese rol. Es una operación inicial; no vuelva a ejecutarla si ya existen. En pgAdmin, ejecute cada sentencia por separado, fuera de una transacción explícita.

`python db/init_db.py` crea/migra tablas e índices de forma idempotente mediante `db/02_esquema.sql`. Puede ejecutarlo varias veces: no sobrescribe parámetros ni restablece contraseñas. Crea el administrador inicial solo si todavía no existe un administrador.

**Permisos mínimos (recomendado, v2.3).** Después del primer `init_db.py`, ejecute como `postgres`:

```bat
psql -h localhost -U postgres -d agente_pe -f db\03_permisos_minimos.sql
```

Las tablas pasan al rol `agente_propietario` (sin inicio de sesión). `agente_app` conserva lectura y escritura sobre usuarios y parámetros, pero sobre `alertas` y `auditoria` solo puede **leer e insertar**: no puede modificar, borrar ni vaciar el historial, ni cambiar el esquema. Desde entonces, `init_db.py` detecta que las tablas pertenecen a otro rol y omite la actualización del esquema; para migrar a una versión futura, ejecute `db/02_esquema.sql` como `postgres`.

**Actualización desde la versión anterior:** en una base de prueba, borre las alertas antiguas con `TRUNCATE alertas;` antes de validar v2. Sus firmas SHA-256 no son compatibles con el HMAC que incluye la fecha. Respaldar y decidir qué conservar corresponde al equipo antes de borrar datos; no hay una conversión automática de firmas. El salt del ejemplo anterior tenía menos de 16 bytes: reemplácelo por uno válido al preparar la base nueva de pruebas.

### Notas de Linux

En Debian/Ubuntu:

```bash
sudo apt install python3-venv python3-tk libpcap0.8 postgresql
python3 -m venv venv
. venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
sudo -u postgres psql -f db/01_crear_bd.sql
python db/init_db.py
python servidor/servidor.py
python consola_web/app.py
```

Prepare primero el SQL y `.env` con valores propios. Use terminales adicionales para consola y sensor. La captura real puede ejecutarse con `sudo ./venv/bin/python sensor/sensor.py --iface eth0`; el demo no necesita privilegios ni Npcap. No se ha ejecutado la validación en Linux en este entorno; véase `REPORTE_PRUEBAS.md`.

## Variables de entorno

Las variables del proceso tienen prioridad sobre `.env`. Todos los valores de `.env.example` son ficticios.

| Variable | Uso / valor de referencia | Componente |
|---|---|---|
| `AGENTE_SERVIDOR_HOST` | Dirección de escucha, `0.0.0.0` | Servidor |
| `AGENTE_SERVIDOR_IP` | Dirección a la que conecta, `127.0.0.1` | Sensor |
| `AGENTE_SERVIDOR_PUERTO` | TCP `9009` | Servidor/sensor |
| `AGENTE_TOKEN_SENSOR` | Secreto compartido obligatorio | Servidor/sensor |
| `AGENTE_HUELLA_SERVIDOR` | SHA-256 de la clave pública DER/SPKI; acepta hexadecimal con/sin `:` | Sensor |
| `AGENTE_INTERFAZ` | Interfaz por defecto, `Wi-Fi` | Sensor/`.bat` |
| `AGENTE_DHCP_AUTORIZADOS` | Servidores DHCP legítimos separados por comas (por ejemplo, la IP del router). Vacío: confía en el primero que observa | Sensor |
| `AGENTE_WEB_HOST` | Dirección de escucha de la consola web, `127.0.0.1`; `0.0.0.0` para otros equipos | Consola web |
| `AGENTE_WEB_PUERTO` | Puerto HTTP de la consola web, `5000` | Consola web |
| `AGENTE_WEB_INACTIVIDAD_MIN` | Minutos sin actividad antes de cerrar la sesión web, `30` | Consola web |
| `AGENTE_WEB_SESION_MAX_HORAS` | Duración máxima de una sesión web, `8` | Consola web |
| `DB_HOST` | Host de PostgreSQL, `localhost` | Servidor/consolas/init |
| `DB_PORT` | Puerto de PostgreSQL, `5432` | Servidor/consolas/init |
| `DB_NAME` | Base `agente_pe` | Servidor/consolas/init |
| `DB_USER` | Rol `agente_app` | Servidor/consolas/init |
| `DB_PASSWORD` | Contraseña del rol | Servidor/consolas/init |
| `AGENTE_CLAVE_MAESTRA` | Frase para derivación AES y protección PEM | Servidor/consolas |
| `AGENTE_SALT` | Obligatorio desde v2.2. Hexadecimal válido, mínimo 16 bytes, generado por cada instalación; mismo valor en servidor y consolas | Servidor/consolas/init |
| `AGENTE_ADMIN_USUARIO` | Usuario inicial, `admin` | init |
| `AGENTE_ADMIN_PASSWORD` | Contraseña inicial, mínimo 8 caracteres, letra y número | init |
| `AGENTE_ADMIN_NOMBRE` | Nombre inicial, `Administrador` | init |
| `SMTP_HOST` | Host SMTP, `smtp.gmail.com` como ejemplo | Servidor |
| `SMTP_PUERTO` | Puerto STARTTLS, `587` | Servidor |
| `SMTP_USUARIO` | Cuenta remitente | Servidor |
| `SMTP_CLAVE` | Contraseña de aplicación SMTP | Servidor |
| `SMTP_DESTINO` | Destinatario de alertas críticas | Servidor |
| `AGENTE_TEST_DSN` | Conexión explícita a una base de laboratorio; no es necesaria en ejecución normal | pytest integración |

Un sensor remoto solo necesita las variables de servidor, token, huella e interfaz. Puede omitir `DB_*`, `AGENTE_CLAVE_MAESTRA` y `AGENTE_SALT`; el motor no importa PostgreSQL ni solicita una clave maestra. Si se define un salt inválido en cualquier `.env`, la configuración lo rechaza con un mensaje claro.

## Ejecución manual y con el lanzador

```bat
python sensor\sensor.py --listar
python sensor\sensor.py --iface "Ethernet"
python sensor\sensor.py --demo --servidor 127.0.0.1
python consola\consola.py
python consola\consola.py --vivo
python consola\consola.py --crudo
```

Para una instalación local de los tres componentes:

```bat
iniciar_agente_pe.bat "Ethernet"
iniciar_agente_pe.bat demo
iniciar_agente_pe.bat
```

El primer argumento prevalece. Sin argumento, el sensor lee `AGENTE_INTERFAZ` de `.env` y usa `Wi-Fi` si falta. El lanzador verifica `venv\Scripts\activate.bat`, se detiene si falla `init_db.py` y abre servidor, sensor y consola web en terminales independientes. En captura real debe abrirse desde una terminal como Administrador con Npcap instalado. El demo genera los catorce ataques una vez, uno por segundo, y espera hasta enviar la cola.

El sensor reintenta ante indisponibilidad con esperas de 2, 4, 8, 16 y hasta 30 segundos. Al reconectar realiza un nuevo handshake y registro. Mantiene hasta 1000 alertas en memoria, en orden, y elimina cada una tras recibir confirmación de persistencia. Si se llena la cola, descarta la más antigua y avisa. La cola se pierde al cerrar el proceso. Un corte justo después del INSERT y antes de recibir su confirmación puede producir un duplicado al reintentar: la garantía es de entrega con reintento, no de unicidad entre sesiones. Ctrl+C solicita el cierre en captura, espera o demo.

## Consola web

`python consola_web\app.py` inicia la consola web con el servidor WSGI waitress y abre el navegador en `http://127.0.0.1:5000`. También puede usarse `iniciar_consola_web.bat`. Para detenerla, presione Ctrl+C en su terminal.

| Opción | Uso |
|---|---|
| `--puerto 8080` | Usa otro puerto. Equivale a definir `AGENTE_WEB_PUERTO` en `.env`. |
| `--host 0.0.0.0` | Acepta conexiones de otros equipos de la red de laboratorio. Equivale a definir `AGENTE_WEB_HOST`. |
| `--sin-navegador` | No abre el navegador al iniciar. |

- Usa `db/database.py` sin cambios: mismos roles, bloqueo, auditoría, cifrado e integridad que la consola de escritorio.
- Se adapta a computadoras, tabletas y celulares. En pantallas pequeñas, el menú se abre con su botón y las tablas se muestran como fichas.
- Actualiza los datos cada tres segundos y muestra un aviso con sonido ante cada alerta CRITICA nueva.
- Protege formularios y API con token CSRF, usa cookies de sesión HttpOnly y SameSite=Lax, y envía cabeceras de seguridad (CSP sin recursos externos, `X-Frame-Options` y `nosniff`).
- La sesión se cierra tras 30 minutos sin actividad y, en cualquier caso, a las 8 horas (`AGENTE_WEB_INACTIVIDAD_MIN` y `AGENTE_WEB_SESION_MAX_HORAS`). Las consultas automáticas cada 3 segundos no cuentan como actividad. Cada petición, también de la API, comprueba en PostgreSQL que la cuenta siga activa: un usuario desactivado pierde el acceso de inmediato.
- La clave de sesión se genera al iniciar: al reiniciar la consola web, las sesiones abiertas terminan. El botón «Cerrar sesión» registra LOGOUT en la auditoría; cerrar solo el navegador no lo registra.
- Para usarla desde otro equipo, inicie con `--host 0.0.0.0`, permita el puerto en el firewall del equipo que la ejecuta y abra `http://IP_DEL_EQUIPO:5000`. La consola usa HTTP: no la exponga a internet.

## Token, clave persistente y huella del servidor

1. Genere un token propio y configure el mismo `AGENTE_TOKEN_SENSOR` en servidor y sensores. El servidor no inicia con el token vacío; compara los registros usando `hmac.compare_digest`.
2. Inicie el servidor con `AGENTE_CLAVE_MAESTRA`. La primera vez crea `servidor/claves/servidor_rsa.pem`, RSA-2048 cifrada con `BestAvailableEncryption`; los siguientes inicios cargan esa misma identidad.
3. Copie la **huella SHA-256** que imprime el servidor a `AGENTE_HUELLA_SERVIDOR` del sensor, verificándola por un canal confiable. Se calcula sobre la clave pública DER/SPKI, no sobre el texto PEM.
4. La huella es obligatoria desde v2.2. Sin ella, el sensor no envía el token: muestra la huella recibida para que se compare con la del servidor y se copie en `.env`. Solo en un laboratorio aislado puede usarse `python sensor\sensor.py --demo --confiar-primera-vez`, que conecta mostrando una advertencia. Con una huella distinta, aborta con `Huella del servidor no coincide: posible ataque de intermediario`.
5. Tras la clave pública, el servidor envía un **reto aleatorio de 16 bytes**, distinto en cada conexión. El sensor lo devuelve dentro del registro cifrado. Así, una sesión grabada y reenviada por un atacante se rechaza, porque contiene un reto antiguo.
6. El primer mensaje GCM es el registro con token, reto, nombre del equipo y secuencia. Los mensajes posteriores llevan secuencias crecientes; una secuencia repetida o menor cierra esa sesión.

Resguarde la clave privada y la frase maestra por separado del repositorio. En Windows, limite el acceso a `servidor/claves/` mediante los permisos NTFS del equipo. La clave privada no se distribuye a los sensores.

## Reglas y parámetros

| Tipo exacto | Condición por defecto (parámetro) | Severidad |
|---|---|---|
| Escaneo de puertos | 20 puertos distintos con SYN por origen/destino en 10 s (`UMBRAL_PUERTOS`, `VENTANA_ESCANEO`) | ALTA |
| Escaneo sigiloso | 5 puertos distintos con paquetes NULL, FIN o Xmas por origen/destino en 10 s (`UMBRAL_SIGILOSO`) | ALTA |
| Escaneo horizontal | Un origen envía SYN al mismo puerto de 15 equipos de la red interna en 10 s (`UMBRAL_HOSTS`) | ALTA |
| Escaneo UDP | 20 puertos UDP distintos por origen/destino en 10 s, desde un puerto de origen ≥ 1024 (`UMBRAL_PUERTOS`) | ALTA |
| ARP Spoofing | Una IP anuncia una MAC diferente a la anterior | ALTA |
| SYN Flood | 100 SYN en el último segundo hacia un destino (`UMBRAL_SYN`) y al menos el 80 % sin completar el handshake (`PROPORCION_SEMIABIERTAS`) | CRITICA |
| UDP Flood | 1000 paquetes UDP por segundo hacia un destino (`UMBRAL_UDP`) | CRITICA |
| ICMP Flood | 100 solicitudes de eco por segundo hacia un destino (`UMBRAL_ICMP`) | ALTA |
| Ping Sweep | Un origen hace ping a 15 equipos distintos en 10 s (`UMBRAL_HOSTS`) | MEDIA |
| DHCP Spoofing | Un OFFER o ACK de un servidor DHCP fuera de `AGENTE_DHCP_AUTORIZADOS` | CRITICA |
| MAC Flooding | 50 direcciones MAC nuevas en 10 s, tras 30 s de aprendizaje (`UMBRAL_MAC`) | ALTA |
| DNS Tunneling | 10 nombres sospechosos distintos hacia un mismo dominio en 60 s (`UMBRAL_DNS`) | ALTA |
| Anomalia estadistica | Muestra actual > media + 3·σ de al menos 8 muestras anteriores (`SIGMA_ANOMALIA`, `MIN_MUESTRAS`) | MEDIA |
| Trafico a puerto de malware | SYN hacia un puerto de `PUERTOS_MALWARE` | CRITICA |

Decisiones para reducir falsos positivos:

- **SYN Flood:** el sensor sigue el handshake (SYN, SYN-ACK del servidor y ACK final del cliente). Un servidor con mucho tráfico legítimo completa sus conexiones y no genera alerta; el detalle informa cuántas conexiones quedaron semiabiertas y cuántos SYN-ACK respondió el servidor.
- **Escaneo horizontal:** solo cuenta destinos con IP privada, porque un navegador se conecta normalmente a muchas IP públicas por el puerto 443.
- **Escaneo UDP:** ignora paquetes con puerto de origen menor que 1024, que corresponden a respuestas de servicios (DNS, NTP, QUIC) hacia puertos efímeros.
- **MAC Flooding:** al iniciar, todas las MAC son nuevas; la regla espera 30 segundos de aprendizaje y descarta direcciones multicast.
- **DNS Tunneling:** un nombre es sospechoso si tiene una etiqueta de 40 caracteres o más, mide 100 caracteres o más, su subdominio tiene 24 caracteres o más con entropía de Shannon ≥ 3,5, o la consulta es TXT o NULL. Se cuentan nombres distintos, porque la caché del sistema evita repetir consultas legítimas.
- **DHCP Spoofing:** si `AGENTE_DHCP_AUTORIZADOS` está vacío, el sensor confía en el primer servidor que responde. Configure la lista para no depender de ese aprendizaje.

Limitaciones conocidas: el escaneo ACK no se distingue del tráfico normal sin seguir cada conexión completa; los escaneos muy lentos (por debajo de los umbrales en 10 s) y los distribuidos entre muchos orígenes no se detectan; un UDP Flood por debajo de 1000 paquetes por segundo o una descarga QUIC muy intensa requieren ajustar `UMBRAL_UDP` a la red.

La anomalía usa totales de paquetes en intervalos de un segundo, incluye intervalos sin tráfico y conserva hasta 100 muestras. La muestra actual se evalúa antes de incorporarse al historial; con σ=0, un valor superior a la media también cumple la condición. El antirruido conserva tres segundos por `(tipo, origen, destino)`.

El servidor consulta `parametros` cada cinco segundos y envía cambios por GCM. El receptor del sensor los aplica sin bloquear la captura. Los valores deben ser positivos y finitos; los contadores/ventanas son enteros, `MIN_MUESTRAS` está entre 2 y 100 y `PROPORCION_SEMIABIERTAS` es un decimal mayor que 0 y hasta 1. Al guardar desde la consola web solo se actualizan los parámetros enviados.

## Primer inicio de sesión

Use el usuario y contraseña definidos por el equipo en `AGENTE_ADMIN_USUARIO` y `AGENTE_ADMIN_PASSWORD` al ejecutar `init_db.py` por primera vez. No existe una contraseña universal incluida. Las consolas web y de escritorio permiten mostrar u ocultar la contraseña y pulsar Enter para ingresar.

Tres errores consecutivos bloquean el acceso durante cinco minutos. El mensaje de credenciales es genérico; el bloqueo muestra minutos restantes y también se aplica a nombres inexistentes para evitar diferencias evidentes. Un acceso correcto reinicia el contador. Una cuenta inactiva no inicia sesión.

En **Mi perfil**, la contraseña actual es obligatoria; nueva contraseña y confirmación deben coincidir y cumplir ocho caracteres, una letra y un número. Las contraseñas se almacenan con PBKDF2-SHA256, 310 000 iteraciones y salt aleatorio.

## Roles y permisos

| Acción | ADMINISTRADOR | OPERADOR |
|---|---|---|
| Dashboard, Alertas y detalle | Sí | Sí |
| Filtros, orden, verificar integridad | Sí | Sí |
| Mi perfil y cambio de contraseña | Sí | Sí |
| Exportación CSV de todas las alertas | Sí | Sí |
| Crear, editar, desactivar, desbloquear o eliminar usuarios | Sí | No |
| Parámetros | Sí | No |
| Auditoría | Sí | No |

Un administrador no puede eliminar su propia cuenta ni eliminar, desactivar o degradar al último administrador activo. La edición puede restablecer la contraseña y desbloquear una cuenta. Los controles se aplican también en la capa de base de datos de la aplicación; la consola web, además, responde HTTP 403 a las páginas y operaciones administrativas solicitadas por un OPERADOR.

La consola de texto conserva sus funciones anteriores: lectura, actualización continua y vista cifrada. No tiene login ni gestión de usuarios; requiere las credenciales de BD y la clave maestra en el equipo de confianza.

## Historial, integridad y auditoría

**Alertas** permite filtrar severidad, tipo, rango de fechas inclusivo y coincidencia parcial de IP, ordenar cada encabezado y abrir el detalle completo con doble clic (en la consola web, con un clic en la fila del historial). La búsqueda de IP ocurre en Python tras descifrar. **Exportar** guarda todas las alertas, independientemente del filtro, de más antigua a más reciente, con siete columnas y BOM UTF-8 para Excel; informa la cantidad.

El HMAC usa una clave HKDF diferente de la clave AES. Firma `fecha_hora|tipo|origen|destino|detalle|severidad`, con fecha generada en Python y representación fija con microsegundos. **Verificar integridad** informa total, íntegras e IDs alteradas; incluye errores de descifrado.

Desde v2.3, alertas y auditoría forman además una **cadena HMAC**: cada registro guarda `hash_cadena`, calculado con una clave HKDF propia sobre el eslabón anterior y su contenido. Si alguien borra o modifica un registro directamente en la base, el siguiente deja de coincidir y la verificación indica el ID donde se rompe la cadena. **Verificar integridad** (alertas) y **Verificar auditoría** (página Auditoría, solo administradores) muestran ese resultado. Los registros anteriores a v2.3 quedan como «sin cadena» y solo se verifica su firma. Límites: borrar los últimos registros no deja un eslabón posterior que lo delate, y quien posee la clave maestra puede recalcular la cadena; por eso se recomienda además `03_permisos_minimos.sql`.

La auditoría registra accesos, bloqueos, cierre de sesión, CRUD de usuarios, cambios de parámetros/contraseña, exportación y verificación. No incluye contraseñas en sus detalles. Las alertas CRITICA nuevas generan un aviso no modal y `bell` (en la consola web, un aviso con sonido); las existentes al iniciar sesión no generan avisos y un mismo ID no se repite.

El correo es opcional: si faltan usuario, clave o destino SMTP, no se envía. El envío usa STARTTLS y se ejecuta fuera de la confirmación de persistencia; no se probó una entrega real con un proveedor externo.

## Cómo ejecutar las pruebas

```bat
python -m pip install -r requirements-dev.txt
python -m pytest -ra
```

Sin `AGENTE_TEST_DSN`, las pruebas de integración se omiten con un motivo explícito; las de canal usan un sustituto de almacenamiento y sockets reales en localhost. Para incluir PostgreSQL, use una base **exclusiva de laboratorio** cuyo usuario pueda crear esquemas:

```bat
set "AGENTE_TEST_DSN=host=127.0.0.1 port=5432 dbname=agente_pe_pruebas user=agente_app password=SU_CLAVE_LOCAL"
python -m pytest -ra
```

En PowerShell: `$env:AGENTE_TEST_DSN="host=..."`; en Linux: `export AGENTE_TEST_DSN='host=...'`. Cada caso de integración crea un esquema temporal y lo elimina al terminar. `tests/test_consola_web.py` usa el cliente de pruebas de Flask: sus casos de conexión, cabeceras y CSRF se ejecutan sin PostgreSQL y los demás requieren `AGENTE_TEST_DSN`. No use credenciales ni bases de producción. Las claves criptográficas de las pruebas son ficticias e independientes de `.env`.

El resultado real, versiones del entorno y límites de validación están en `REPORTE_PRUEBAS.md`. La guía de laboratorio está en `GUIA_VALIDACION.md`; el inventario exacto de la consola de escritorio, en `INVENTARIO_VISTAS.md`. Los cambios por fase y archivo se detallan en `CAMBIOS.md`.
