# Inventario de vistas, ventanas, diálogos y estados — Agente PE v2

> Este inventario corresponde a la consola de escritorio (`consola/consola_gui.py`). Desde la versión 2.1, la consola principal es la consola web (`consola_web/`), descrita en la sección «Consola web» del README; ambas usan los mismos mensajes controlados de `db/database.py`.

Fuente de verdad: `consola/consola_gui.py` y los mensajes controlados de `db/database.py` del ZIP entregado. Cada código identifica una variante concreta. Las variantes compartidas se enumeran separadamente para ADMINISTRADOR y OPERADOR. «Sin sesión» significa acceso previo a autenticar y no un rol adicional.

La ventana principal se llama **Agente PE — Sistema de Detección de Intrusos**; tamaño inicial 1200×720, mínimo 1050×650. Se conservan Segoe UI/Consolas, fondo azul oscuro, paneles originales, cian de acento y rojo/ámbar/cian por severidad. Los títulos mostrados en las fichas con «— estado» usan el sufijo solo para distinguir el inventario; cada ficha indica el título exacto del diálogo cuando difiere.

Los cuadros `messagebox` y el selector `filedialog` son nativos: sus botones de aceptación/cancelación/sobrescritura dependen del sistema. Las ventanas propias de detalle, integridad, aviso crítico y edición se describen expresamente. No existen paginación, edición de alertas ni una vista adicional de exportación.

## Índice

| Código | Vista / estado | Rol |
|---|---|---|
| V-001 | ⚠  Error de conexión | Sin sesión |
| V-002 | AGENTE PE — Inicio de sesión (inicial) | Sin sesión |
| V-003 | Inicio de sesión — Datos incompletos | Sin sesión |
| V-004 | Inicio de sesión — Credenciales inválidas / cuenta inactiva / nombre inexistente | Sin sesión |
| V-005 | Inicio de sesión — Bloqueo temporal | Sin sesión |
| V-006 | Inicio de sesión — Error de PostgreSQL | Sin sesión |
| V-007 | Interfaz principal — Encabezado, menú y pie | ADMINISTRADOR |
| V-008 | Interfaz principal — Encabezado, menú y pie | OPERADOR |
| V-009 | Dashboard — Con datos | ADMINISTRADOR |
| V-010 | Dashboard — Con datos | OPERADOR |
| V-011 | Dashboard — Vacío | ADMINISTRADOR |
| V-012 | Dashboard — Vacío | OPERADOR |
| V-013 | Interfaz principal — PostgreSQL desconectado durante la sesión | ADMINISTRADOR |
| V-014 | Interfaz principal — PostgreSQL desconectado durante la sesión | OPERADOR |
| V-015 | Historial de alertas — Con datos | ADMINISTRADOR |
| V-016 | Historial de alertas — Con datos | OPERADOR |
| V-017 | Historial de alertas — Sin resultados | ADMINISTRADOR |
| V-018 | Historial de alertas — Sin resultados | OPERADOR |
| V-019 | Fecha inválida | ADMINISTRADOR |
| V-020 | Fecha inválida | OPERADOR |
| V-021 | Rango inválido | ADMINISTRADOR |
| V-022 | Rango inválido | OPERADOR |
| V-023 | Detalle de alerta | ADMINISTRADOR |
| V-024 | Detalle de alerta | OPERADOR |
| V-025 | Detalle de alerta / historial — Error de cifrado | ADMINISTRADOR |
| V-026 | Detalle de alerta / historial — Error de cifrado | OPERADOR |
| V-027 | Verificación de integridad — Todas íntegras | ADMINISTRADOR |
| V-028 | Verificación de integridad — Todas íntegras | OPERADOR |
| V-029 | Verificación de integridad — Alteradas | ADMINISTRADOR |
| V-030 | Verificación de integridad — Alteradas | OPERADOR |
| V-031 | Verificación de integridad — Sin alertas | ADMINISTRADOR |
| V-032 | Verificación de integridad — Sin alertas | OPERADOR |
| V-033 | Error de verificación | ADMINISTRADOR |
| V-034 | Error de verificación | OPERADOR |
| V-035 | Mi perfil | ADMINISTRADOR |
| V-036 | Mi perfil | OPERADOR |
| V-037 | Contraseña actualizada | ADMINISTRADOR |
| V-038 | Contraseña actualizada | OPERADOR |
| V-039 | Error al cambiar contraseña — Confirmación distinta | ADMINISTRADOR |
| V-040 | Error al cambiar contraseña — Confirmación distinta | OPERADOR |
| V-041 | Error al cambiar contraseña — Política incumplida | ADMINISTRADOR |
| V-042 | Error al cambiar contraseña — Política incumplida | OPERADOR |
| V-043 | Error al cambiar contraseña — Actual incorrecta | ADMINISTRADOR |
| V-044 | Error al cambiar contraseña — Actual incorrecta | OPERADOR |
| V-045 | Error al cambiar contraseña — Fallo de base de datos | ADMINISTRADOR |
| V-046 | Error al cambiar contraseña — Fallo de base de datos | OPERADOR |
| V-047 | Error de perfil | ADMINISTRADOR |
| V-048 | Error de perfil | OPERADOR |
| V-049 | Gestión de usuarios — Con datos | ADMINISTRADOR |
| V-050 | Gestión de usuarios — Tabla vacía / carga fallida | ADMINISTRADOR |
| V-051 | Seleccione un usuario | ADMINISTRADOR |
| V-052 | Nuevo usuario | ADMINISTRADOR |
| V-053 | Editar usuario | ADMINISTRADOR |
| V-054 | Datos incompletos — Usuario o nombre vacío | ADMINISTRADOR |
| V-055 | Datos incompletos — Contraseña inicial vacía | ADMINISTRADOR |
| V-056 | Error — Gestión de usuarios: Usuario duplicado | ADMINISTRADOR |
| V-057 | Error — Gestión de usuarios: Contraseña inválida | ADMINISTRADOR |
| V-058 | Error — Gestión de usuarios: Longitud excedida | ADMINISTRADOR |
| V-059 | Error — Gestión de usuarios: Rol inválido | ADMINISTRADOR |
| V-060 | Error — Gestión de usuarios: Último administrador activo | ADMINISTRADOR |
| V-061 | Error — Gestión de usuarios: Cuenta ya eliminada | ADMINISTRADOR |
| V-062 | Error — Gestión de usuarios: Permisos cambiados | ADMINISTRADOR |
| V-063 | Error — Gestión de usuarios: Fallo de BD | ADMINISTRADOR |
| V-064 | Operación completada | ADMINISTRADOR |
| V-065 | Operación no permitida | ADMINISTRADOR |
| V-066 | Confirmar eliminación — Confirmación / cancelación | ADMINISTRADOR |
| V-067 | Parámetros de detección | ADMINISTRADOR |
| V-068 | Error — Parámetros: No numérico o vacío | ADMINISTRADOR |
| V-069 | Error — Parámetros: Cero, negativo o no finito | ADMINISTRADOR |
| V-070 | Error — Parámetros: Decimal donde se exige entero | ADMINISTRADOR |
| V-071 | Error — Parámetros: MIN_MUESTRAS fuera de rango | ADMINISTRADOR |
| V-072 | Error — Parámetros: Fallo de BD/permisos | ADMINISTRADOR |
| V-073 | Guardado | ADMINISTRADOR |
| V-074 | Auditoría — Con datos | ADMINISTRADOR |
| V-075 | Auditoría — Sin resultados | ADMINISTRADOR |
| V-076 | Error de auditoría | ADMINISTRADOR |
| V-077 | Acceso denegado — Usuarios | OPERADOR |
| V-078 | Acceso denegado — Parámetros | OPERADOR |
| V-079 | Acceso denegado — Auditoría | OPERADOR |
| V-080 | Exportar alertas a CSV — Selección de archivo / cancelación | ADMINISTRADOR |
| V-081 | Exportar alertas a CSV — Selección de archivo / cancelación | OPERADOR |
| V-082 | Exportación completada — Con filas / CSV vacío | ADMINISTRADOR |
| V-083 | Exportación completada — Con filas / CSV vacío | OPERADOR |
| V-084 | Error al exportar | ADMINISTRADOR |
| V-085 | Error al exportar | OPERADOR |
| V-086 | Nueva alerta CRÍTICA | ADMINISTRADOR |
| V-087 | Nueva alerta CRÍTICA | OPERADOR |
| V-088 | Cerrar sesión — Confirmación / cancelación | ADMINISTRADOR |
| V-089 | Cerrar sesión — Confirmación / cancelación | OPERADOR |
| V-090 | Error al cerrar sesión | ADMINISTRADOR |
| V-091 | Error al cerrar sesión | OPERADOR |
| V-092 | Cierre de aplicación con X — Auditoría no disponible | ADMINISTRADOR |
| V-093 | Cierre de aplicación con X — Auditoría no disponible | OPERADOR |

## Fichas detalladas

### V-001 — ⚠  Error de conexión

**Rol con acceso:** Sin sesión.

**Cómo llegar:** Ejecutar consola/consola_gui.py con configuración incompleta o PostgreSQL inaccesible.

**Elementos visibles:** Ventana principal «Agente PE — Sistema de Detección de Intrusos», encabezado «⚠  Error de conexión», explicación centrada. No hay menú ni formulario.

**Acciones y resultado:** Cerrar con la X. Corregir servicio/.env y volver a abrir; no hay botón Reintentar.

**Mensajes:** Faltan variables en .env: {variables}; o No se pudo conectar con PostgreSQL. Revise el servicio y las variables DB_ de .env.; o error controlado de operación/esquema.

**Relación con otras vistas:** Sustituye al login durante el arranque. Un salt inválido se rechaza al cargar configuración, antes de construir esta ventana.

### V-002 — AGENTE PE — Inicio de sesión (inicial)

**Rol con acceso:** Sin sesión.

**Cómo llegar:** Abrir la consola con PostgreSQL disponible, o cerrar una sesión.

**Elementos visibles:** Icono 🛡; AGENTE PE; Sistema de Detección de Intrusos en Red; Usuario; Contraseña oculta con •; Mostrar contraseña; INGRESAR; área de mensaje; Autenticación mediante PostgreSQL.

**Acciones y resultado:** Escribir credenciales. Mostrar contraseña alterna visible/oculta. Enter o INGRESAR autentican. Un éxito abre Dashboard y crea LOGIN_OK; X cierra.

**Mensajes:** Sin mensaje inicial. No se publica una contraseña por defecto.

**Relación con otras vistas:** Acceso a Dashboard del rol autenticado; errores conservan el login.

### V-003 — Inicio de sesión — Datos incompletos

**Rol con acceso:** Sin sesión.

**Cómo llegar:** Login → dejar usuario o contraseña vacíos → INGRESAR/Enter.

**Elementos visibles:** Mismo formulario y mensaje rojo bajo contraseña.

**Acciones y resultado:** Completar campos y reintentar; no consulta la autenticación si faltan datos.

**Mensajes:** Ingrese usuario y contraseña.

**Relación con otras vistas:** Regresa al formulario inicial al corregir datos.

### V-004 — Inicio de sesión — Credenciales inválidas / cuenta inactiva / nombre inexistente

**Rol con acceso:** Sin sesión.

**Cómo llegar:** Login → enviar credenciales no válidas antes del bloqueo.

**Elementos visibles:** Formulario, usuario conservado y contraseña vaciada.

**Acciones y resultado:** Reintentar; el backend registra LOGIN_FALLIDO. El mensaje no distingue inexistente, inactivo o contraseña errónea.

**Mensajes:** Usuario o contraseña incorrectos.

**Relación con otras vistas:** Tres fallos llevan al estado bloqueado; un acceso correcto reinicia el contador.

### V-005 — Inicio de sesión — Bloqueo temporal

**Rol con acceso:** Sin sesión.

**Cómo llegar:** Tercer fallo consecutivo o intento durante los cinco minutos de bloqueo.

**Elementos visibles:** Formulario con mensaje rojo de bloqueo y minutos restantes.

**Acciones y resultado:** Esperar expiración o solicitar desbloqueo al administrador. Reintentar al terminar. El evento queda auditado.

**Mensajes:** Acceso bloqueado temporalmente. Intente de nuevo en {N} minuto(s).

**Relación con otras vistas:** Se desbloquea por tiempo o desde Editar usuario. La respuesta también se aplica a nombres inexistentes.

### V-006 — Inicio de sesión — Error de PostgreSQL

**Rol con acceso:** Sin sesión.

**Cómo llegar:** Abrir el login, detener PostgreSQL y pulsar INGRESAR.

**Elementos visibles:** El formulario permanece; mensaje controlado en área de validación.

**Acciones y resultado:** Restablecer PostgreSQL y reintentar.

**Mensajes:** No se pudo conectar con PostgreSQL. Revise el servicio y las variables DB_ de .env.; o No se pudo completar la operación en PostgreSQL. Revise la conexión y ejecute db/init_db.py.

**Relación con otras vistas:** Se diferencia de la pantalla de error inicial porque aquí ya existe el formulario.

### V-007 — Interfaz principal — Encabezado, menú y pie

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Autenticarse con un administrador activo.

**Elementos visibles:** 🛡 Agente PE; descripción NIDS; usuario; insignia ADMINISTRADOR; Cerrar sesión; reloj. Menú: 📊 Dashboard, 🚨 Alertas, 👥 Usuarios, ⚙ Parámetros, 📋 Auditoría, 👤 Mi perfil, ⬇ Exportar. Pie de estado.

**Acciones y resultado:** Navegar; opción activa con fondo COLOR_BOTON y texto COLOR_ACENTO. Exportar abre un diálogo y conserva activa la vista de origen. Reloj/datos se refrescan cada 3 s.

**Mensajes:** ● Conectado a PostgreSQL {destino} — AES-256 activo.

**Relación con otras vistas:** Marco compartido por las seis vistas; Exportar, Cerrar sesión y avisos abren diálogos/ventanas.

### V-008 — Interfaz principal — Encabezado, menú y pie

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Autenticarse con un operador activo.

**Elementos visibles:** Mismo encabezado, insignia OPERADOR y pie. Menú: 📊 Dashboard, 🚨 Alertas, 👤 Mi perfil, ⬇ Exportar.

**Acciones y resultado:** Navegar y exportar; resaltado activo; refresco cada 3 s.

**Mensajes:** ● Conectado a PostgreSQL {destino} — AES-256 activo.

**Relación con otras vistas:** No se muestran Usuarios, Parámetros ni Auditoría. Las llamadas a esas vistas también rechazan el acceso.

### V-009 — Dashboard — Con datos

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Login exitoso o menú 📊 Dashboard.

**Elementos visibles:** Tarjetas TOTAL DE ALERTAS, CRÍTICAS, ALTAS, MEDIAS; panel Alertas en tiempo real; tabla Hora, Severidad, Tipo de ataque, Origen, Destino; texto de detalle; Resumen por tipo de ataque con barras.

**Acciones y resultado:** Las tarjetas/resumen cuentan todas las alertas leídas. La tabla muestra las 60 más recientes. Seleccionar fila muestra fecha, tipo, origen, destino y detalle bajo la tabla.

**Mensajes:** Seleccione una alerta para ver el detalle. Filas CRITICA rojas, ALTA ámbar y MEDIA cian.

**Relación con otras vistas:** Historial completo y hash se consultan en Alertas. Las alertas críticas nuevas pueden abrir un aviso mientras esta vista está activa.

### V-010 — Dashboard — Con datos

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Login exitoso o menú 📊 Dashboard.

**Elementos visibles:** Tarjetas TOTAL DE ALERTAS, CRÍTICAS, ALTAS, MEDIAS; panel Alertas en tiempo real; tabla Hora, Severidad, Tipo de ataque, Origen, Destino; texto de detalle; Resumen por tipo de ataque con barras.

**Acciones y resultado:** Las tarjetas/resumen cuentan todas las alertas leídas. La tabla muestra las 60 más recientes. Seleccionar fila muestra fecha, tipo, origen, destino y detalle bajo la tabla.

**Mensajes:** Seleccione una alerta para ver el detalle. Filas CRITICA rojas, ALTA ámbar y MEDIA cian.

**Relación con otras vistas:** Historial completo y hash se consultan en Alertas. Las alertas críticas nuevas pueden abrir un aviso mientras esta vista está activa.

### V-011 — Dashboard — Vacío

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Abrir Dashboard sin alertas en la BD.

**Elementos visibles:** Cuatro tarjetas en 0; tabla sin filas; resumen sin barras; texto de selección.

**Acciones y resultado:** Esperar nuevos datos o ejecutar un sensor/demo.

**Mensajes:** Sin datos aún.; Seleccione una alerta para ver el detalle.

**Relación con otras vistas:** Una actualización con nuevas filas pasa a Dashboard con datos.

### V-012 — Dashboard — Vacío

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Abrir Dashboard sin alertas en la BD.

**Elementos visibles:** Cuatro tarjetas en 0; tabla sin filas; resumen sin barras; texto de selección.

**Acciones y resultado:** Esperar nuevos datos o ejecutar un sensor/demo.

**Mensajes:** Sin datos aún.; Seleccione una alerta para ver el detalle.

**Relación con otras vistas:** Una actualización con nuevas filas pasa a Dashboard con datos.

### V-013 — Interfaz principal — PostgreSQL desconectado durante la sesión

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Con sesión abierta, detener PostgreSQL y esperar un refresco.

**Elementos visibles:** Vista actual conservada con sus últimos datos; pie rojo.

**Acciones y resultado:** Restablecer servicio; el siguiente ciclo reintenta automáticamente. No se repiten cuadros de error por cada refresco.

**Mensajes:** ● Sin conexión con PostgreSQL — reintentando...

**Relación con otras vistas:** Al recuperarse vuelve el pie conectado; las acciones manuales pueden mostrar sus propios errores.

### V-014 — Interfaz principal — PostgreSQL desconectado durante la sesión

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Con sesión abierta, detener PostgreSQL y esperar un refresco.

**Elementos visibles:** Vista actual conservada con sus últimos datos; pie rojo.

**Acciones y resultado:** Restablecer servicio; el siguiente ciclo reintenta automáticamente. No se repiten cuadros de error por cada refresco.

**Mensajes:** ● Sin conexión con PostgreSQL — reintentando...

**Relación con otras vistas:** Al recuperarse vuelve el pie conectado; las acciones manuales pueden mostrar sus propios errores.

### V-015 — Historial de alertas — Con datos

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Menú 🚨 Alertas.

**Elementos visibles:** Título Historial de alertas; Severidad (Todas/CRITICA/ALTA/MEDIA); Tipo de ataque (Todos y cinco nombres exactos); Fecha desde (AAAA-MM-DD); Fecha hasta (AAAA-MM-DD); Búsqueda por IP; Aplicar filtros; Limpiar filtros; Verificar integridad; Mostrando N alertas; tabla ID, Fecha y hora, Severidad, Tipo de ataque, Origen, Destino; desplazamiento vertical/horizontal.

**Acciones y resultado:** Aplicar valida fechas y conserva filtros hasta otra aplicación. IP busca coincidencia parcial en origen o destino descifrados. Fecha inclusiva. Limpiar restaura valores vacíos/Todas/Todos. Clic en encabezado alterna ascendente/descendente; orden inicial ID descendente. Doble clic abre detalle. Refresco mantiene filtros y selección por ID.

**Mensajes:** Mostrando {N} alertas; estado vacío en blanco cuando hay filas.

**Relación con otras vistas:** Detalle de alerta, Verificación de integridad, exportación global y avisos críticos.

### V-016 — Historial de alertas — Con datos

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Menú 🚨 Alertas.

**Elementos visibles:** Título Historial de alertas; Severidad (Todas/CRITICA/ALTA/MEDIA); Tipo de ataque (Todos y cinco nombres exactos); Fecha desde (AAAA-MM-DD); Fecha hasta (AAAA-MM-DD); Búsqueda por IP; Aplicar filtros; Limpiar filtros; Verificar integridad; Mostrando N alertas; tabla ID, Fecha y hora, Severidad, Tipo de ataque, Origen, Destino; desplazamiento vertical/horizontal.

**Acciones y resultado:** Aplicar valida fechas y conserva filtros hasta otra aplicación. IP busca coincidencia parcial en origen o destino descifrados. Fecha inclusiva. Limpiar restaura valores vacíos/Todas/Todos. Clic en encabezado alterna ascendente/descendente; orden inicial ID descendente. Doble clic abre detalle. Refresco mantiene filtros y selección por ID.

**Mensajes:** Mostrando {N} alertas; estado vacío en blanco cuando hay filas.

**Relación con otras vistas:** Detalle de alerta, Verificación de integridad, exportación global y avisos críticos.

### V-017 — Historial de alertas — Sin resultados

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Alertas sin datos, o aplicar filtros que no coinciden.

**Elementos visibles:** Mismos filtros/botones/encabezados; tabla vacía; contador 0 y mensaje.

**Acciones y resultado:** Limpiar/cambiar filtros o esperar nuevas alertas. Verificar integridad sigue revisando toda la BD.

**Mensajes:** Mostrando 0 alertas; No se encontraron alertas con los filtros aplicados

**Relación con otras vistas:** No hay detalle disponible hasta seleccionar una fila existente.

### V-018 — Historial de alertas — Sin resultados

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Alertas sin datos, o aplicar filtros que no coinciden.

**Elementos visibles:** Mismos filtros/botones/encabezados; tabla vacía; contador 0 y mensaje.

**Acciones y resultado:** Limpiar/cambiar filtros o esperar nuevas alertas. Verificar integridad sigue revisando toda la BD.

**Mensajes:** Mostrando 0 alertas; No se encontraron alertas con los filtros aplicados

**Relación con otras vistas:** No hay detalle disponible hasta seleccionar una fila existente.

### V-019 — Fecha inválida

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Alertas → fecha mal formada o inexistente → Aplicar filtros.

**Elementos visibles:** Diálogo de error nativo con botón de cierre/aceptación; filtros visibles detrás.

**Acciones y resultado:** Aceptar y corregir. Los filtros previamente aplicados siguen vigentes.

**Mensajes:** Ingrese fechas válidas con formato AAAA-MM-DD.

**Relación con otras vistas:** Vuelve al historial sin aplicar la entrada inválida.

### V-020 — Fecha inválida

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Alertas → fecha mal formada o inexistente → Aplicar filtros.

**Elementos visibles:** Diálogo de error nativo con botón de cierre/aceptación; filtros visibles detrás.

**Acciones y resultado:** Aceptar y corregir. Los filtros previamente aplicados siguen vigentes.

**Mensajes:** Ingrese fechas válidas con formato AAAA-MM-DD.

**Relación con otras vistas:** Vuelve al historial sin aplicar la entrada inválida.

### V-021 — Rango inválido

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Alertas → fecha desde posterior a fecha hasta → Aplicar filtros.

**Elementos visibles:** Diálogo nativo de error.

**Acciones y resultado:** Aceptar y corregir el rango; no aplica el rango inválido.

**Mensajes:** La fecha desde no puede ser posterior a la fecha hasta.

**Relación con otras vistas:** Historial conserva la última consulta válida.

### V-022 — Rango inválido

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Alertas → fecha desde posterior a fecha hasta → Aplicar filtros.

**Elementos visibles:** Diálogo nativo de error.

**Acciones y resultado:** Aceptar y corregir el rango; no aplica el rango inválido.

**Mensajes:** La fecha desde no puede ser posterior a la fecha hasta.

**Relación con otras vistas:** Historial conserva la última consulta válida.

### V-023 — Detalle de alerta

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Alertas → seleccionar/doble clic sobre una fila.

**Elementos visibles:** Toplevel 760×450; título Detalle de alerta; área de texto de solo lectura con scroll; ID, Fecha y hora, Severidad, Tipo de ataque, Origen, Destino, Detalle y Hash de integridad (HMAC-SHA256); Cerrar.

**Acciones y resultado:** Leer/copiar texto, desplazarse; Cerrar o X destruyen la ventana. No modifica la alerta ni bloquea el resto de la consola.

**Mensajes:** Campos completos sin truncar el detalle ni hash.

**Relación con otras vistas:** Proviene del historial y conserva su filtro/selección al cerrar.

### V-024 — Detalle de alerta

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Alertas → seleccionar/doble clic sobre una fila.

**Elementos visibles:** Toplevel 760×450; título Detalle de alerta; área de texto de solo lectura con scroll; ID, Fecha y hora, Severidad, Tipo de ataque, Origen, Destino, Detalle y Hash de integridad (HMAC-SHA256); Cerrar.

**Acciones y resultado:** Leer/copiar texto, desplazarse; Cerrar o X destruyen la ventana. No modifica la alerta ni bloquea el resto de la consola.

**Mensajes:** Campos completos sin truncar el detalle ni hash.

**Relación con otras vistas:** Proviene del historial y conserva su filtro/selección al cerrar.

### V-025 — Detalle de alerta / historial — Error de cifrado

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Leer una fila cuyo contenido cifrado no se puede descifrar.

**Elementos visibles:** En origen, destino y detalle se muestra un marcador; el ID, fecha, tipo, severidad y hash permanecen consultables.

**Acciones y resultado:** Abrir detalle y usar Verificar integridad; no se muestran excepciones de descifrado.

**Mensajes:** [ERROR DE CIFRADO]

**Relación con otras vistas:** Verificación de integridad incluye esa fila entre las alteradas; cambiar la clave maestra también puede provocar este estado.

### V-026 — Detalle de alerta / historial — Error de cifrado

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Leer una fila cuyo contenido cifrado no se puede descifrar.

**Elementos visibles:** En origen, destino y detalle se muestra un marcador; el ID, fecha, tipo, severidad y hash permanecen consultables.

**Acciones y resultado:** Abrir detalle y usar Verificar integridad; no se muestran excepciones de descifrado.

**Mensajes:** [ERROR DE CIFRADO]

**Relación con otras vistas:** Verificación de integridad incluye esa fila entre las alteradas; cambiar la clave maestra también puede provocar este estado.

### V-027 — Verificación de integridad — Todas íntegras

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Alertas → Verificar integridad.

**Elementos visibles:** Toplevel 760×450; título Verificación de integridad; texto de solo lectura con scroll y botón Cerrar. Título rojo cuando hay alteradas; IDs rojos.

**Acciones y resultado:** Revisar totales/IDs y cerrar con botón o X. Registra VERIFICACION_INTEGRIDAD sobre todas las filas, sin aplicar los filtros del historial.

**Mensajes:** Total revisado: N; Íntegras: N; Alteradas: 0; Todas las alertas revisadas conservan su integridad.

**Relación con otras vistas:** Se abre sobre Alertas; el evento es visible en Auditoría para administradores.

### V-028 — Verificación de integridad — Todas íntegras

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Alertas → Verificar integridad.

**Elementos visibles:** Toplevel 760×450; título Verificación de integridad; texto de solo lectura con scroll y botón Cerrar. Título rojo cuando hay alteradas; IDs rojos.

**Acciones y resultado:** Revisar totales/IDs y cerrar con botón o X. Registra VERIFICACION_INTEGRIDAD sobre todas las filas, sin aplicar los filtros del historial.

**Mensajes:** Total revisado: N; Íntegras: N; Alteradas: 0; Todas las alertas revisadas conservan su integridad.

**Relación con otras vistas:** Se abre sobre Alertas; el evento es visible en Auditoría para administradores.

### V-029 — Verificación de integridad — Alteradas

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Alertas → Verificar integridad.

**Elementos visibles:** Toplevel 760×450; título Verificación de integridad; texto de solo lectura con scroll y botón Cerrar. Título rojo cuando hay alteradas; IDs rojos.

**Acciones y resultado:** Revisar totales/IDs y cerrar con botón o X. Registra VERIFICACION_INTEGRIDAD sobre todas las filas, sin aplicar los filtros del historial.

**Mensajes:** Total revisado: N; Íntegras: M; Alteradas: K; IDs alteradas: {lista}, resaltada en rojo.

**Relación con otras vistas:** Se abre sobre Alertas; el evento es visible en Auditoría para administradores.

### V-030 — Verificación de integridad — Alteradas

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Alertas → Verificar integridad.

**Elementos visibles:** Toplevel 760×450; título Verificación de integridad; texto de solo lectura con scroll y botón Cerrar. Título rojo cuando hay alteradas; IDs rojos.

**Acciones y resultado:** Revisar totales/IDs y cerrar con botón o X. Registra VERIFICACION_INTEGRIDAD sobre todas las filas, sin aplicar los filtros del historial.

**Mensajes:** Total revisado: N; Íntegras: M; Alteradas: K; IDs alteradas: {lista}, resaltada en rojo.

**Relación con otras vistas:** Se abre sobre Alertas; el evento es visible en Auditoría para administradores.

### V-031 — Verificación de integridad — Sin alertas

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Alertas → Verificar integridad.

**Elementos visibles:** Toplevel 760×450; título Verificación de integridad; texto de solo lectura con scroll y botón Cerrar. Título rojo cuando hay alteradas; IDs rojos.

**Acciones y resultado:** Revisar totales/IDs y cerrar con botón o X. Registra VERIFICACION_INTEGRIDAD sobre todas las filas, sin aplicar los filtros del historial.

**Mensajes:** Total revisado: 0; Íntegras: 0; Alteradas: 0; Todas las alertas revisadas conservan su integridad.

**Relación con otras vistas:** Se abre sobre Alertas; el evento es visible en Auditoría para administradores.

### V-032 — Verificación de integridad — Sin alertas

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Alertas → Verificar integridad.

**Elementos visibles:** Toplevel 760×450; título Verificación de integridad; texto de solo lectura con scroll y botón Cerrar. Título rojo cuando hay alteradas; IDs rojos.

**Acciones y resultado:** Revisar totales/IDs y cerrar con botón o X. Registra VERIFICACION_INTEGRIDAD sobre todas las filas, sin aplicar los filtros del historial.

**Mensajes:** Total revisado: 0; Íntegras: 0; Alteradas: 0; Todas las alertas revisadas conservan su integridad.

**Relación con otras vistas:** Se abre sobre Alertas; el evento es visible en Auditoría para administradores.

### V-033 — Error de verificación

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Alertas → Verificar integridad cuando falla la BD o la auditoría.

**Elementos visibles:** Diálogo nativo de error.

**Acciones y resultado:** Aceptar, corregir conexión y reintentar. No aparece un resultado exitoso.

**Mensajes:** Mensaje controlado E-BD o E-GENERAL del catálogo final.

**Relación con otras vistas:** Regresa a Alertas.

### V-034 — Error de verificación

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Alertas → Verificar integridad cuando falla la BD o la auditoría.

**Elementos visibles:** Diálogo nativo de error.

**Acciones y resultado:** Aceptar, corregir conexión y reintentar. No aparece un resultado exitoso.

**Mensajes:** Mensaje controlado E-BD o E-GENERAL del catálogo final.

**Relación con otras vistas:** Regresa a Alertas.

### V-035 — Mi perfil

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Menú 👤 Mi perfil.

**Elementos visibles:** Título Mi perfil; Usuario, Nombre, Rol, Fecha de creación; campos ocultos Contraseña actual, Nueva contraseña, Confirmación de nueva contraseña; Mínimo 8 caracteres, una letra y un número.; Cambiar contraseña.

**Acciones y resultado:** Completar los tres campos y cambiar contraseña; el backend exige la actual y confirmación. No permite editar nombre ni rol desde esta vista.

**Mensajes:** La información se carga al abrir la vista; errores se muestran en diálogos relacionados.

**Relación con otras vistas:** Éxito limpia los tres campos y registra CAMBIO_PASSWORD; datos de usuario se administran en Usuarios.

### V-036 — Mi perfil

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Menú 👤 Mi perfil.

**Elementos visibles:** Título Mi perfil; Usuario, Nombre, Rol, Fecha de creación; campos ocultos Contraseña actual, Nueva contraseña, Confirmación de nueva contraseña; Mínimo 8 caracteres, una letra y un número.; Cambiar contraseña.

**Acciones y resultado:** Completar los tres campos y cambiar contraseña; el backend exige la actual y confirmación. No permite editar nombre ni rol desde esta vista.

**Mensajes:** La información se carga al abrir la vista; errores se muestran en diálogos relacionados.

**Relación con otras vistas:** Éxito limpia los tres campos y registra CAMBIO_PASSWORD; datos de usuario se administran en Usuarios.

### V-037 — Contraseña actualizada

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Mi perfil → valores válidos → Cambiar contraseña.

**Elementos visibles:** Diálogo informativo nativo; formulario ya limpiado.

**Acciones y resultado:** Aceptar y continuar la sesión; usar la nueva contraseña en el próximo login.

**Mensajes:** Su contraseña fue cambiada correctamente.

**Relación con otras vistas:** Regresa a Mi perfil y deja CAMBIO_PASSWORD en auditoría.

### V-038 — Contraseña actualizada

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Mi perfil → valores válidos → Cambiar contraseña.

**Elementos visibles:** Diálogo informativo nativo; formulario ya limpiado.

**Acciones y resultado:** Aceptar y continuar la sesión; usar la nueva contraseña en el próximo login.

**Mensajes:** Su contraseña fue cambiada correctamente.

**Relación con otras vistas:** Regresa a Mi perfil y deja CAMBIO_PASSWORD en auditoría.

### V-039 — Error al cambiar contraseña — Confirmación distinta

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Mi perfil → enviar el formulario con la condición indicada.

**Elementos visibles:** Diálogo nativo con título exacto Error al cambiar contraseña; campos conservados.

**Acciones y resultado:** Aceptar y corregir/reintentar; no confirma el cambio.

**Mensajes:** La nueva contraseña y su confirmación no coinciden.

**Relación con otras vistas:** Regresa a Mi perfil.

### V-040 — Error al cambiar contraseña — Confirmación distinta

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Mi perfil → enviar el formulario con la condición indicada.

**Elementos visibles:** Diálogo nativo con título exacto Error al cambiar contraseña; campos conservados.

**Acciones y resultado:** Aceptar y corregir/reintentar; no confirma el cambio.

**Mensajes:** La nueva contraseña y su confirmación no coinciden.

**Relación con otras vistas:** Regresa a Mi perfil.

### V-041 — Error al cambiar contraseña — Política incumplida

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Mi perfil → enviar el formulario con la condición indicada.

**Elementos visibles:** Diálogo nativo con título exacto Error al cambiar contraseña; campos conservados.

**Acciones y resultado:** Aceptar y corregir/reintentar; no confirma el cambio.

**Mensajes:** La contraseña debe tener al menos 8 caracteres, una letra y un número.

**Relación con otras vistas:** Regresa a Mi perfil.

### V-042 — Error al cambiar contraseña — Política incumplida

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Mi perfil → enviar el formulario con la condición indicada.

**Elementos visibles:** Diálogo nativo con título exacto Error al cambiar contraseña; campos conservados.

**Acciones y resultado:** Aceptar y corregir/reintentar; no confirma el cambio.

**Mensajes:** La contraseña debe tener al menos 8 caracteres, una letra y un número.

**Relación con otras vistas:** Regresa a Mi perfil.

### V-043 — Error al cambiar contraseña — Actual incorrecta

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Mi perfil → enviar el formulario con la condición indicada.

**Elementos visibles:** Diálogo nativo con título exacto Error al cambiar contraseña; campos conservados.

**Acciones y resultado:** Aceptar y corregir/reintentar; no confirma el cambio.

**Mensajes:** La contraseña actual es incorrecta.

**Relación con otras vistas:** Regresa a Mi perfil.

### V-044 — Error al cambiar contraseña — Actual incorrecta

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Mi perfil → enviar el formulario con la condición indicada.

**Elementos visibles:** Diálogo nativo con título exacto Error al cambiar contraseña; campos conservados.

**Acciones y resultado:** Aceptar y corregir/reintentar; no confirma el cambio.

**Mensajes:** La contraseña actual es incorrecta.

**Relación con otras vistas:** Regresa a Mi perfil.

### V-045 — Error al cambiar contraseña — Fallo de base de datos

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Mi perfil → enviar el formulario con la condición indicada.

**Elementos visibles:** Diálogo nativo con título exacto Error al cambiar contraseña; campos conservados.

**Acciones y resultado:** Aceptar y corregir/reintentar; no confirma el cambio.

**Mensajes:** Mensaje E-BD del catálogo final.

**Relación con otras vistas:** Regresa a Mi perfil.

### V-046 — Error al cambiar contraseña — Fallo de base de datos

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Mi perfil → enviar el formulario con la condición indicada.

**Elementos visibles:** Diálogo nativo con título exacto Error al cambiar contraseña; campos conservados.

**Acciones y resultado:** Aceptar y corregir/reintentar; no confirma el cambio.

**Mensajes:** Mensaje E-BD del catálogo final.

**Relación con otras vistas:** Regresa a Mi perfil.

### V-047 — Error de perfil

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Abrir Mi perfil cuando la cuenta fue desactivada/eliminada o falla la consulta.

**Elementos visibles:** Título Mi perfil y diálogo de error; no se construye el formulario si falla la consulta.

**Acciones y resultado:** Aceptar; corregir conexión o cerrar sesión.

**Mensajes:** La cuenta está inactiva o ya no existe. Cierre la sesión.; Debe iniciar sesión.; o mensaje E-BD.

**Relación con otras vistas:** La vista se puede volver a abrir desde el menú.

### V-048 — Error de perfil

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Abrir Mi perfil cuando la cuenta fue desactivada/eliminada o falla la consulta.

**Elementos visibles:** Título Mi perfil y diálogo de error; no se construye el formulario si falla la consulta.

**Acciones y resultado:** Aceptar; corregir conexión o cerrar sesión.

**Mensajes:** La cuenta está inactiva o ya no existe. Cierre la sesión.; Debe iniciar sesión.; o mensaje E-BD.

**Relación con otras vistas:** La vista se puede volver a abrir desde el menú.

### V-049 — Gestión de usuarios — Con datos

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Menú 👥 Usuarios.

**Elementos visibles:** Gestión de usuarios; Administración de cuentas, roles y permisos del sistema.; + Nuevo usuario, Editar, Eliminar; tabla ID, Usuario, Nombre, Rol, Estado, Creación, Bloqueado hasta.

**Acciones y resultado:** Seleccionar una cuenta; crear, editar o eliminar. Estado muestra ACTIVO/INACTIVO; bloqueo muestra fecha o —. La tabla se recarga tras guardar/eliminar.

**Mensajes:** No hay contador ni mensaje especial de lista vacía.

**Relación con otras vistas:** Nuevo usuario y Editar usuario son modales; eliminación pide confirmación.

### V-050 — Gestión de usuarios — Tabla vacía / carga fallida

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Abrir Usuarios sin filas o con error de lectura.

**Elementos visibles:** Botones y encabezados de la tabla, sin filas. Si falla la consulta, cuadro Error.

**Acciones y resultado:** Aceptar el error y volver a abrir Usuarios tras recuperar la conexión.

**Mensajes:** En fallo: mensaje E-BD. Sin filas: no aparece un mensaje adicional.

**Relación con otras vistas:** Normalmente al menos un administrador existe; el estado vacío está representado por la tabla sin filas.

### V-051 — Seleccione un usuario

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Usuarios → Editar o Eliminar sin una selección.

**Elementos visibles:** Advertencia nativa.

**Acciones y resultado:** Aceptar y seleccionar una fila.

**Mensajes:** Seleccione un usuario de la lista.

**Relación con otras vistas:** Vuelve a Gestión de usuarios.

### V-052 — Nuevo usuario

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Usuarios → + Nuevo usuario.

**Elementos visibles:** Toplevel modal 470×610; título Nuevo usuario; Usuario, Nombre, Contraseña oculta, Rol (ADMINISTRADOR/OPERADOR), Usuario activo, GUARDAR. Rol inicial OPERADOR; activo marcado.

**Acciones y resultado:** Crear con campos válidos; X cancela sin guardar. La casilla activo se respeta al crear.

**Mensajes:** Validaciones en Datos incompletos o Error; éxito en Operación completada.

**Relación con otras vistas:** Al guardar cierra el formulario, recarga Usuarios y registra USUARIO_CREADO.

### V-053 — Editar usuario

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Usuarios → seleccionar fila → Editar.

**Elementos visibles:** Toplevel modal 470×610; Usuario y Nombre precargados; Contraseña (dejar vacía para conservarla), Rol, Usuario activo, Desbloquear usuario al guardar, GUARDAR.

**Acciones y resultado:** Cambiar datos/rol/estado; contraseña vacía conserva hash; nueva contraseña válida restablece; marcar desbloqueo limpia contador y fecha al guardar. X cancela.

**Mensajes:** Errores de duplicado, política, límites de texto, permisos y protección de administrador se muestran como Error.

**Relación con otras vistas:** Guarda USUARIO_EDITADO y, si cambia contraseña, CAMBIO_PASSWORD. Edición propia activa recarga identidad/menú; propia desactivación permitida solo si existe otro administrador y vuelve al login.

### V-054 — Datos incompletos — Usuario o nombre vacío

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Nuevo usuario/Editar usuario → GUARDAR con datos faltantes; contraseña obligatoria solo al crear.

**Elementos visibles:** Advertencia nativa asociada al formulario modal.

**Acciones y resultado:** Aceptar y completar; formulario permanece abierto.

**Mensajes:** Complete usuario y nombre.

**Relación con otras vistas:** Nuevo usuario o Editar usuario.

### V-055 — Datos incompletos — Contraseña inicial vacía

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Nuevo usuario/Editar usuario → GUARDAR con datos faltantes; contraseña obligatoria solo al crear.

**Elementos visibles:** Advertencia nativa asociada al formulario modal.

**Acciones y resultado:** Aceptar y completar; formulario permanece abierto.

**Mensajes:** Debe establecer una contraseña.

**Relación con otras vistas:** Nuevo usuario o Editar usuario.

### V-056 — Error — Gestión de usuarios: Usuario duplicado

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar formulario o eliminar bajo la condición indicada.

**Elementos visibles:** Cuadro nativo con título exacto Error; está asociado al formulario al guardar.

**Acciones y resultado:** Aceptar, corregir datos o actualizar/reabrir Usuarios; la operación que falló no se confirma.

**Mensajes:** El nombre de usuario ya existe.

**Relación con otras vistas:** Relación con Nuevo usuario, Editar usuario y eliminación. El rol inválido normalmente solo aparece por llamada programática; la lista de roles es de solo lectura.

### V-057 — Error — Gestión de usuarios: Contraseña inválida

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar formulario o eliminar bajo la condición indicada.

**Elementos visibles:** Cuadro nativo con título exacto Error; está asociado al formulario al guardar.

**Acciones y resultado:** Aceptar, corregir datos o actualizar/reabrir Usuarios; la operación que falló no se confirma.

**Mensajes:** La contraseña debe tener al menos 8 caracteres, una letra y un número.

**Relación con otras vistas:** Relación con Nuevo usuario, Editar usuario y eliminación. El rol inválido normalmente solo aparece por llamada programática; la lista de roles es de solo lectura.

### V-058 — Error — Gestión de usuarios: Longitud excedida

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar formulario o eliminar bajo la condición indicada.

**Elementos visibles:** Cuadro nativo con título exacto Error; está asociado al formulario al guardar.

**Acciones y resultado:** Aceptar, corregir datos o actualizar/reabrir Usuarios; la operación que falló no se confirma.

**Mensajes:** Usuario: máximo 50 caracteres. Nombre: máximo 100 caracteres.

**Relación con otras vistas:** Relación con Nuevo usuario, Editar usuario y eliminación. El rol inválido normalmente solo aparece por llamada programática; la lista de roles es de solo lectura.

### V-059 — Error — Gestión de usuarios: Rol inválido

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar formulario o eliminar bajo la condición indicada.

**Elementos visibles:** Cuadro nativo con título exacto Error; está asociado al formulario al guardar.

**Acciones y resultado:** Aceptar, corregir datos o actualizar/reabrir Usuarios; la operación que falló no se confirma.

**Mensajes:** Rol no válido.

**Relación con otras vistas:** Relación con Nuevo usuario, Editar usuario y eliminación. El rol inválido normalmente solo aparece por llamada programática; la lista de roles es de solo lectura.

### V-060 — Error — Gestión de usuarios: Último administrador activo

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar formulario o eliminar bajo la condición indicada.

**Elementos visibles:** Cuadro nativo con título exacto Error; está asociado al formulario al guardar.

**Acciones y resultado:** Aceptar, corregir datos o actualizar/reabrir Usuarios; la operación que falló no se confirma.

**Mensajes:** No puede eliminar, desactivar ni cambiar el rol del último administrador activo.

**Relación con otras vistas:** Relación con Nuevo usuario, Editar usuario y eliminación. El rol inválido normalmente solo aparece por llamada programática; la lista de roles es de solo lectura.

### V-061 — Error — Gestión de usuarios: Cuenta ya eliminada

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar formulario o eliminar bajo la condición indicada.

**Elementos visibles:** Cuadro nativo con título exacto Error; está asociado al formulario al guardar.

**Acciones y resultado:** Aceptar, corregir datos o actualizar/reabrir Usuarios; la operación que falló no se confirma.

**Mensajes:** El usuario ya no existe. Actualice la lista.

**Relación con otras vistas:** Relación con Nuevo usuario, Editar usuario y eliminación. El rol inválido normalmente solo aparece por llamada programática; la lista de roles es de solo lectura.

### V-062 — Error — Gestión de usuarios: Permisos cambiados

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar formulario o eliminar bajo la condición indicada.

**Elementos visibles:** Cuadro nativo con título exacto Error; está asociado al formulario al guardar.

**Acciones y resultado:** Aceptar, corregir datos o actualizar/reabrir Usuarios; la operación que falló no se confirma.

**Mensajes:** Acceso denegado: se requiere un administrador activo.

**Relación con otras vistas:** Relación con Nuevo usuario, Editar usuario y eliminación. El rol inválido normalmente solo aparece por llamada programática; la lista de roles es de solo lectura.

### V-063 — Error — Gestión de usuarios: Fallo de BD

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar formulario o eliminar bajo la condición indicada.

**Elementos visibles:** Cuadro nativo con título exacto Error; está asociado al formulario al guardar.

**Acciones y resultado:** Aceptar, corregir datos o actualizar/reabrir Usuarios; la operación que falló no se confirma.

**Mensajes:** Mensaje E-BD del catálogo final.

**Relación con otras vistas:** Relación con Nuevo usuario, Editar usuario y eliminación. El rol inválido normalmente solo aparece por llamada programática; la lista de roles es de solo lectura.

### V-064 — Operación completada

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Guardar Nuevo usuario o Editar usuario con éxito.

**Elementos visibles:** Diálogo informativo nativo.

**Acciones y resultado:** Aceptar; formulario cerrado y lista recargada o sesión propia actualizada.

**Mensajes:** Los datos del usuario fueron guardados.

**Relación con otras vistas:** Vuelve a Usuarios; si se editó la propia cuenta puede mostrar Dashboard del rol nuevo o login al desactivarse.

### V-065 — Operación no permitida

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Usuarios → seleccionar la propia cuenta → Eliminar.

**Elementos visibles:** Advertencia nativa, sin abrir confirmación de eliminación.

**Acciones y resultado:** Aceptar; no borra la cuenta.

**Mensajes:** No puede eliminar la cuenta con la que está conectado.

**Relación con otras vistas:** Vuelve a Usuarios; la misma restricción existe en el backend por ID.

### V-066 — Confirmar eliminación — Confirmación / cancelación

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Usuarios → seleccionar otra cuenta → Eliminar.

**Elementos visibles:** Diálogo nativo sí/no con título Confirmar eliminación.

**Acciones y resultado:** No/cerrar conserva la cuenta. Sí solicita eliminación; si se permite, recarga tabla sin un cuadro de éxito adicional y registra USUARIO_ELIMINADO.

**Mensajes:** ¿Desea eliminar al usuario '{usuario}'?

**Relación con otras vistas:** Errores de permisos, último administrador o BD se muestran como Error; retorna a Usuarios.

### V-067 — Parámetros de detección

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Menú ⚙ Parámetros.

**Elementos visibles:** Parámetros de detección; Configuración de los umbrales utilizados por el sistema de detección.; campos Umbral de puertos, Ventana de escaneo, Umbral SYN, Sigma de anomalía, Mínimo de muestras; GUARDAR PARÁMETROS.

**Acciones y resultado:** Editar y guardar el conjunto de forma atómica. Los cambios se auditan y el servidor los distribuye en su siguiente ciclo de cinco segundos.

**Mensajes:** Valores iniciales desde PostgreSQL. Si no puede leerlos, cuadro Error y panel sin formulario.

**Relación con otras vistas:** Cambia el comportamiento del motor remoto sin reiniciarlo.

### V-068 — Error — Parámetros: No numérico o vacío

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Parámetros → GUARDAR PARÁMETROS con la condición indicada.

**Elementos visibles:** Diálogo nativo con título Error; entradas conservadas.

**Acciones y resultado:** Aceptar/corregir; no guarda parcialmente un conjunto inválido.

**Mensajes:** El parámetro {clave} debe ser numérico.

**Relación con otras vistas:** Regresa a Parámetros de detección.

### V-069 — Error — Parámetros: Cero, negativo o no finito

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Parámetros → GUARDAR PARÁMETROS con la condición indicada.

**Elementos visibles:** Diálogo nativo con título Error; entradas conservadas.

**Acciones y resultado:** Aceptar/corregir; no guarda parcialmente un conjunto inválido.

**Mensajes:** El parámetro {clave} debe ser mayor que cero y finito.

**Relación con otras vistas:** Regresa a Parámetros de detección.

### V-070 — Error — Parámetros: Decimal donde se exige entero

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Parámetros → GUARDAR PARÁMETROS con la condición indicada.

**Elementos visibles:** Diálogo nativo con título Error; entradas conservadas.

**Acciones y resultado:** Aceptar/corregir; no guarda parcialmente un conjunto inválido.

**Mensajes:** El parámetro {clave} debe ser un entero.

**Relación con otras vistas:** Regresa a Parámetros de detección.

### V-071 — Error — Parámetros: MIN_MUESTRAS fuera de rango

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Parámetros → GUARDAR PARÁMETROS con la condición indicada.

**Elementos visibles:** Diálogo nativo con título Error; entradas conservadas.

**Acciones y resultado:** Aceptar/corregir; no guarda parcialmente un conjunto inválido.

**Mensajes:** MIN_MUESTRAS debe estar entre 2 y 100.

**Relación con otras vistas:** Regresa a Parámetros de detección.

### V-072 — Error — Parámetros: Fallo de BD/permisos

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Parámetros → GUARDAR PARÁMETROS con la condición indicada.

**Elementos visibles:** Diálogo nativo con título Error; entradas conservadas.

**Acciones y resultado:** Aceptar/corregir; no guarda parcialmente un conjunto inválido.

**Mensajes:** Mensaje E-BD o Acceso denegado: se requiere un administrador activo.

**Relación con otras vistas:** Regresa a Parámetros de detección.

### V-073 — Guardado

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Parámetros → GUARDAR PARÁMETROS con datos válidos.

**Elementos visibles:** Diálogo informativo nativo.

**Acciones y resultado:** Aceptar; conserva la vista y sus entradas.

**Mensajes:** Los parámetros fueron actualizados correctamente. Los sensores los recibirán en unos 5 segundos.

**Relación con otras vistas:** Genera PARAMETRO_ACTUALIZADO por cada parámetro guardado.

### V-074 — Auditoría — Con datos

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Menú 📋 Auditoría.

**Elementos visibles:** Título Auditoría; Acción (Todas y once eventos); Usuario (coincidencia parcial); Actualizar; Mostrando N eventos; tabla Fecha y hora, Usuario, Acción, Detalle; barras vertical/horizontal.

**Acciones y resultado:** Filtrar por acción exacta y usuario parcial sin distinguir mayúsculas; Actualizar vuelve a consultar. Orden fijo más reciente primero. No hay doble clic ni edición de eventos.

**Mensajes:** Mostrando {N} eventos.

**Relación con otras vistas:** Lee operaciones del resto de la consola. El refresco general mantiene reloj/avisos; la tabla de auditoría cambia con Actualizar o al abrir la vista.

### V-075 — Auditoría — Sin resultados

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Auditoría → filtro sin coincidencias → Actualizar.

**Elementos visibles:** Mismos filtros y encabezados; tabla sin filas.

**Acciones y resultado:** Limpiar usuario/seleccionar Todas y Actualizar.

**Mensajes:** No se encontraron eventos con los filtros aplicados

**Relación con otras vistas:** Regresa a Auditoría con datos cuando la consulta encuentra coincidencias.

### V-076 — Error de auditoría

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Auditoría → abrir/Actualizar con PostgreSQL inaccesible o permisos revocados.

**Elementos visibles:** Diálogo nativo de error; conserva controles.

**Acciones y resultado:** Aceptar y reintentar tras corregir conexión/permisos.

**Mensajes:** Mensaje E-BD o Acceso denegado: se requiere un administrador activo.

**Relación con otras vistas:** Vuelve a Auditoría; no hay cambios de datos.

### V-077 — Acceso denegado — Usuarios

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Intentar invocar directamente la vista administrativa; su botón no existe en el menú del operador.

**Elementos visibles:** Diálogo nativo con título exacto Acceso denegado; vista anterior permanece.

**Acciones y resultado:** Aceptar; no se construye la vista restringida.

**Mensajes:** Solo los administradores pueden gestionar usuarios.

**Relación con otras vistas:** Conserva Dashboard, Alertas o Mi perfil según la navegación anterior.

### V-078 — Acceso denegado — Parámetros

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Intentar invocar directamente la vista administrativa; su botón no existe en el menú del operador.

**Elementos visibles:** Diálogo nativo con título exacto Acceso denegado; vista anterior permanece.

**Acciones y resultado:** Aceptar; no se construye la vista restringida.

**Mensajes:** Solo los administradores pueden modificar parámetros.

**Relación con otras vistas:** Conserva Dashboard, Alertas o Mi perfil según la navegación anterior.

### V-079 — Acceso denegado — Auditoría

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Intentar invocar directamente la vista administrativa; su botón no existe en el menú del operador.

**Elementos visibles:** Diálogo nativo con título exacto Acceso denegado; vista anterior permanece.

**Acciones y resultado:** Aceptar; no se construye la vista restringida.

**Mensajes:** Solo los administradores pueden consultar la auditoría.

**Relación con otras vistas:** Conserva Dashboard, Alertas o Mi perfil según la navegación anterior.

### V-080 — Exportar alertas a CSV — Selección de archivo / cancelación

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Menú ⬇ Exportar desde cualquier vista.

**Elementos visibles:** Diálogo nativo de guardar, título Exportar alertas a CSV; tipo Archivo CSV (*.csv); nombre propuesto alertas_agente_pe_AAAAMMDD_HHMM.csv; controles de carpetas, guardar y cancelar del sistema.

**Acciones y resultado:** Elegir ruta y guardar exporta todas las alertas, independientemente del filtro; cancelar o cerrar no escribe ni audita. Sobrescritura de archivo existente usa la confirmación del sistema, cuyo texto depende de Windows/Tk.

**Mensajes:** Los nombres de botones y confirmación de sobrescritura dependen de la localización del sistema.

**Relación con otras vistas:** No cambia la opción activa del menú. Abre éxito o error al terminar.

### V-081 — Exportar alertas a CSV — Selección de archivo / cancelación

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Menú ⬇ Exportar desde cualquier vista.

**Elementos visibles:** Diálogo nativo de guardar, título Exportar alertas a CSV; tipo Archivo CSV (*.csv); nombre propuesto alertas_agente_pe_AAAAMMDD_HHMM.csv; controles de carpetas, guardar y cancelar del sistema.

**Acciones y resultado:** Elegir ruta y guardar exporta todas las alertas, independientemente del filtro; cancelar o cerrar no escribe ni audita. Sobrescritura de archivo existente usa la confirmación del sistema, cuyo texto depende de Windows/Tk.

**Mensajes:** Los nombres de botones y confirmación de sobrescritura dependen de la localización del sistema.

**Relación con otras vistas:** No cambia la opción activa del menú. Abre éxito o error al terminar.

### V-082 — Exportación completada — Con filas / CSV vacío

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Exportar → guardar archivo con éxito.

**Elementos visibles:** Cuadro informativo nativo con título Exportación completada.

**Acciones y resultado:** Aceptar; el CSV tiene siete encabezados, orden ascendente y UTF-8 con BOM. Cero alertas produce solo encabezados.

**Mensajes:** Se exportaron {cantidad} alertas a:
{ruta}

**Relación con otras vistas:** Vuelve a la vista previa y registra EXPORTACION_CSV.

### V-083 — Exportación completada — Con filas / CSV vacío

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Exportar → guardar archivo con éxito.

**Elementos visibles:** Cuadro informativo nativo con título Exportación completada.

**Acciones y resultado:** Aceptar; el CSV tiene siete encabezados, orden ascendente y UTF-8 con BOM. Cero alertas produce solo encabezados.

**Mensajes:** Se exportaron {cantidad} alertas a:
{ruta}

**Relación con otras vistas:** Vuelve a la vista previa y registra EXPORTACION_CSV.

### V-084 — Error al exportar

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Exportar → ruta sin acceso, fallo de lectura o fallo de auditoría.

**Elementos visibles:** Cuadro nativo de error.

**Acciones y resultado:** Aceptar y corregir destino/conexión. Si el archivo se escribió antes del fallo de auditoría, puede existir aunque se informe error.

**Mensajes:** No se pudo acceder al archivo. Revise la ruta, los permisos y si está abierto en otra aplicación.; o mensaje E-BD/E-GENERAL.

**Relación con otras vistas:** Vuelve a la vista previa; no confirma éxito si falla alguna etapa.

### V-085 — Error al exportar

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Exportar → ruta sin acceso, fallo de lectura o fallo de auditoría.

**Elementos visibles:** Cuadro nativo de error.

**Acciones y resultado:** Aceptar y corregir destino/conexión. Si el archivo se escribió antes del fallo de auditoría, puede existir aunque se informe error.

**Mensajes:** No se pudo acceder al archivo. Revise la ruta, los permisos y si está abierto en otra aplicación.; o mensaje E-BD/E-GENERAL.

**Relación con otras vistas:** Vuelve a la vista previa; no confirma éxito si falla alguna etapa.

### V-086 — Nueva alerta CRÍTICA

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Con sesión iniciada, un ciclo de actualización encuentra una alerta CRITICA con ID mayor al último visto.

**Elementos visibles:** Toplevel no modal 520×270; título Nueva alerta CRÍTICA; 🚨 Nueva alerta CRÍTICA; tipo; Origen; Destino; Fecha y hora; Cerrar. Se invoca bell.

**Acciones y resultado:** Leer y cerrar con botón/X. No bloquea la consola. Puede haber una ventana por cada alerta nueva del ciclo.

**Mensajes:** No hay avisos por alertas existentes al iniciar sesión ni repetición de un ID ya visto.

**Relación con otras vistas:** Puede aparecer sobre cualquier vista activa; no cambia su menú ni sus filtros.

### V-087 — Nueva alerta CRÍTICA

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Con sesión iniciada, un ciclo de actualización encuentra una alerta CRITICA con ID mayor al último visto.

**Elementos visibles:** Toplevel no modal 520×270; título Nueva alerta CRÍTICA; 🚨 Nueva alerta CRÍTICA; tipo; Origen; Destino; Fecha y hora; Cerrar. Se invoca bell.

**Acciones y resultado:** Leer y cerrar con botón/X. No bloquea la consola. Puede haber una ventana por cada alerta nueva del ciclo.

**Mensajes:** No hay avisos por alertas existentes al iniciar sesión ni repetición de un ID ya visto.

**Relación con otras vistas:** Puede aparecer sobre cualquier vista activa; no cambia su menú ni sus filtros.

### V-088 — Cerrar sesión — Confirmación / cancelación

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Encabezado → Cerrar sesión.

**Elementos visibles:** Diálogo sí/no nativo con título Cerrar sesión.

**Acciones y resultado:** No/cerrar conserva sesión. Sí registra LOGOUT, cancela temporizador y vuelve al login; se destruyen ventanas asociadas.

**Mensajes:** ¿Desea cerrar la sesión actual?

**Relación con otras vistas:** Retorna al login solo después de registrar el cierre. Puede abrir Error al cerrar sesión.

### V-089 — Cerrar sesión — Confirmación / cancelación

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Encabezado → Cerrar sesión.

**Elementos visibles:** Diálogo sí/no nativo con título Cerrar sesión.

**Acciones y resultado:** No/cerrar conserva sesión. Sí registra LOGOUT, cancela temporizador y vuelve al login; se destruyen ventanas asociadas.

**Mensajes:** ¿Desea cerrar la sesión actual?

**Relación con otras vistas:** Retorna al login solo después de registrar el cierre. Puede abrir Error al cerrar sesión.

### V-090 — Error al cerrar sesión

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Confirmar cierre cuando falla PostgreSQL/auditoría.

**Elementos visibles:** Diálogo nativo de error; sesión permanece.

**Acciones y resultado:** Aceptar y reintentar cuando vuelva la BD; X de la aplicación sigue permitiendo salir.

**Mensajes:** Mensaje E-BD del catálogo final.

**Relación con otras vistas:** Regresa a la vista previa; evita presentar como auditado un cierre fallido.

### V-091 — Error al cerrar sesión

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Confirmar cierre cuando falla PostgreSQL/auditoría.

**Elementos visibles:** Diálogo nativo de error; sesión permanece.

**Acciones y resultado:** Aceptar y reintentar cuando vuelva la BD; X de la aplicación sigue permitiendo salir.

**Mensajes:** Mensaje E-BD del catálogo final.

**Relación con otras vistas:** Regresa a la vista previa; evita presentar como auditado un cierre fallido.

### V-092 — Cierre de aplicación con X — Auditoría no disponible

**Rol con acceso:** ADMINISTRADOR.

**Cómo llegar:** Cerrar la ventana principal con sesión iniciada y PostgreSQL inaccesible.

**Elementos visibles:** Advertencia nativa antes de destruir la aplicación.

**Acciones y resultado:** Aceptar; se cierra aun sin poder registrar LOGOUT. En cierre normal conectado, registra LOGOUT y cierra sin advertencia ni confirmación.

**Mensajes:** No se pudo registrar LOGOUT porque PostgreSQL no responde. La consola se cerrará.

**Relación con otras vistas:** Fin de la aplicación; título exacto de advertencia: Auditoría no disponible.

### V-093 — Cierre de aplicación con X — Auditoría no disponible

**Rol con acceso:** OPERADOR.

**Cómo llegar:** Cerrar la ventana principal con sesión iniciada y PostgreSQL inaccesible.

**Elementos visibles:** Advertencia nativa antes de destruir la aplicación.

**Acciones y resultado:** Aceptar; se cierra aun sin poder registrar LOGOUT. En cierre normal conectado, registra LOGOUT y cierra sin advertencia ni confirmación.

**Mensajes:** No se pudo registrar LOGOUT porque PostgreSQL no responde. La consola se cerrará.

**Relación con otras vistas:** Fin de la aplicación; título exacto de advertencia: Auditoría no disponible.

## Catálogo transversal de mensajes y opciones

Los siguientes mensajes se referencian desde las fichas para no atribuir textos internos de psycopg a la interfaz:

- **E-BD, conexión:** `No se pudo conectar con PostgreSQL. Revise el servicio y las variables DB_ de .env.`
- **E-BD, operación/esquema:** `No se pudo completar la operación en PostgreSQL. Revise la conexión y ejecute db/init_db.py.`
- **E-GENERAL:** `No se pudo completar la operación. Cierre esta ventana y vuelva a intentarlo.`
- **E-ARCHIVO:** `No se pudo acceder al archivo. Revise la ruta, los permisos y si está abierto en otra aplicación.`
- **Sesión ausente en backend administrativo:** `Acceso denegado: se requiere una sesión de administrador.`
- **Sesión ausente en perfil/password:** `Debe iniciar sesión.`
- **Parámetro desconocido por llamada programática:** `Parámetro desconocido: {clave}.` La GUI solo ofrece los cinco parámetros conocidos.

**Tipos de ataque exactos en el filtro:** Escaneo de puertos; ARP Spoofing; SYN Flood; Anomalia estadistica; Trafico a puerto de malware. A ellos se antepone Todos.

**Acciones exactas en Auditoría:** LOGIN_OK, LOGIN_FALLIDO, LOGIN_BLOQUEADO, LOGOUT, USUARIO_CREADO, USUARIO_EDITADO, USUARIO_ELIMINADO, PARAMETRO_ACTUALIZADO, EXPORTACION_CSV, CAMBIO_PASSWORD, VERIFICACION_INTEGRIDAD. A ellas se antepone Todas.

**Estados de interacción sin una vista adicional:** escribir filtros no los aplica hasta pulsar Aplicar filtros; un clic simple en encabezado cambia el orden; un doble clic sin fila seleccionada no abre detalle; cancelar un formulario con X no guarda; la X en un aviso crítico no altera el ID ya visto; cerrar las ventanas de detalle/integridad no vuelve a ejecutar su operación.

## Alcance de validación del inventario

El recorrido de widgets real en Windows cubrió las vistas principales de ambos roles y sus formularios, detalle, integridad y aviso crítico. Los estados y textos restantes se contrastaron con las ramas implementadas. Los diálogos nativos se interceptaron durante el recorrido automatizado y no se inspeccionaron visualmente todos sus botones. El inventario describe el código entregado; no implica que cada error de esta lista haya sido inducido en una sesión visual. Véase `REPORTE_PRUEBAS.md`.
