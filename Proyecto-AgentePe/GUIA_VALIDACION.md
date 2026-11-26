# Guía de validación de Agente PE v2 en laboratorio

Esta guía propone pruebas acotadas para una red de laboratorio del equipo. Los comandos de tráfico real siguientes **no se ejecutaron** durante la preparación de esta entrega; el demo y las pruebas con sockets locales sí se ejecutaron, según `REPORTE_PRUEBAS.md`.

## Preparación y topología

| Equipo | Dirección de ejemplo | Función |
|---|---|---|
| A, generador Linux/Kali | 192.168.56.20 | Ejecuta nmap, hping3 y arpspoof |
| B, destino del laboratorio | 192.168.56.10 | Recibe los paquetes; puede alojar el sensor |
| R, router del laboratorio | 192.168.56.1 | IP usada en la prueba ARP |
| S, servidor central | 192.168.56.40 | PostgreSQL, servidor y consola |

Use una red privada aislada y equipos autorizados. Las direcciones son ejemplos: cámbielas por las del laboratorio. En A, `eth0` representa la interfaz conectada a esa red. El sensor debe estar en B o recibir una copia bidireccional del tráfico mediante un puerto espejo/TAP. Una máquina cualquiera en el mismo switch no garantiza visibilidad.

1. Instale las dependencias del proyecto y configure token, huella y base según README.
2. En A (Debian/Kali), instale las herramientas del laboratorio:

   ```bash
   sudo apt install nmap hping3 dsniff
   ```

3. En S, inicie servidor y consola web (`python consola_web\app.py`; la consola de escritorio también es válida). En B, enumere interfaces y capture en la correspondiente:

   ```bat
   python sensor\sensor.py --listar
   python sensor\sensor.py --servidor 192.168.56.40 --iface "Ethernet"
   ```

   En Linux: `sudo ./venv/bin/python sensor/sensor.py --servidor 192.168.56.40 --iface eth0`. En Windows, use una terminal como Administrador con Npcap.

4. En Parámetros, confirme `UMBRAL_PUERTOS=20`, `VENTANA_ESCANEO=10`, `UMBRAL_SYN=100`, `SIGMA_ANOMALIA=3`, `MIN_MUESTRAS=8`; espere al menos cinco segundos y observe el mensaje de recepción en el sensor.
5. Anote los IDs existentes. Reinicie el sensor entre ensayos que necesiten historial limpio; de lo contrario espere más de diez segundos entre pruebas de escaneo y más de tres segundos entre alertas iguales.
6. Para medir tiempo, sincronice relojes y registre inicio del comando y aparición en la consola. Ambas consolas se actualizan cada tres segundos; su tiempo incluye detección, transmisión, escritura y refresco. Si hubo desconexión, la fecha almacenada corresponde a la recepción en el servidor.

## 1. Escaneo de puertos — ALTA

Desde A hacia B:

```bash
sudo nmap -sS -Pn -n -p 10000-10024 --min-rate 20 --max-rate 30 --max-retries 0 192.168.56.10
```

Envía sondas SYN a 25 puertos. Debe aparecer **Escaneo de puertos**, severidad **ALTA**, origen `192.168.56.20`, destino `192.168.56.10`, al observar 20 puertos distintos dentro de diez segundos. No es necesario que estén abiertos. Confirme visibilidad si hay pérdida de paquetes.

Control por debajo del umbral, con sensor recién iniciado o ventana previa vencida:

```bash
sudo nmap -sS -Pn -n -p 10000-10018 --min-rate 20 --max-rate 30 --max-retries 0 192.168.56.10
```

Son 19 puertos: no debe aparecer esa regla. Puede aparecer anomalía estadística por el cambio de volumen, lo cual se registra aparte. La selección de SYN, puertos y límites de velocidad corresponde a las [opciones oficiales de Nmap](https://nmap.org/book/man-briefoptions.html) y su [descripción del escaneo SYN](https://nmap.org/book/man-port-scanning-techniques.html).

## 2. ARP Spoofing — ALTA

El sensor necesita observar primero un anuncio legítimo de R y después la misma IP con otra MAC. Con el sensor activo en B, provoque una resolución ARP de R:

```bash
# En B Linux, únicamente en la interfaz de laboratorio:
sudo ip neigh del 192.168.56.1 dev eth0
ping -c 2 192.168.56.1
```

Si la entrada no existía, `ip neigh del` puede informar ese hecho; continúe con ping. En B Windows puede usar `arp -d 192.168.56.1` y `ping -n 2 192.168.56.1` desde terminal elevada. Luego, desde A, durante seis segundos:

```bash
sudo timeout --signal=INT 6s arpspoof -i eth0 -t 192.168.56.10 192.168.56.1
```

Debe aparecer **ARP Spoofing**, **ALTA**, origen `192.168.56.1`, destino `Red local`, con MAC anterior y nueva. El ensayo cambia temporalmente la asociación ARP de B; al finalizar revise `ip neigh show 192.168.56.1` o `arp -a`, elimine esa entrada de laboratorio si es necesario y vuelva a hacer ping al router real. No habilite reenvío ni capture credenciales: no hacen falta para demostrar la regla.

Control negativo: después de reiniciar el sensor, repita únicamente los anuncios legítimos/ping con la misma MAC; no debe aparecer ARP Spoofing. La sintaxis de interfaz, objetivo e IP anunciada se documenta en [dsniff/arpspoof, Kali Tools](https://www.kali.org/tools/dsniff/).

## 3. SYN Flood — CRITICA

Desde A hacia un único puerto de B, envío limitado a 120 SYN, separación nominal de 5 ms:

```bash
sudo hping3 -S -p 8080 -c 120 -i u5000 192.168.56.10
```

Debe aparecer **SYN Flood**, **CRITICA**, cuando el sensor observe al menos 100 SYN dentro de un segundo hacia B. La regla suma orígenes para el mismo destino. La velocidad real depende del planificador y la red; confirme que se alcanzó el umbral observado, sin usar un envío ilimitado.

Control negativo, con ventana anterior vencida:

```bash
sudo hping3 -S -p 8080 -c 99 -i u5000 192.168.56.10
```

No debe disparar SYN Flood si no existe otro tráfico SYN simultáneo hacia B. Las banderas `-S`, `-c`, `-p` y el intervalo en microsegundos están en la [ayuda publicada de hping3](https://www.kali.org/tools/hping3/).

## 4. Anomalia estadistica — MEDIA

Use un sensor recién iniciado y una red tranquila. Desde A, mantenga primero un tráfico ICMP moderado durante unos doce segundos:

```bash
sudo hping3 --icmp -c 120 -i u100000 192.168.56.10
```

Luego genere una ráfaga limitada:

```bash
sudo hping3 --icmp -c 500 -i u2000 192.168.56.10
```

Debe aparecer **Anomalia estadistica**, **MEDIA**, origen `Red`, destino `N/A`, si el total observado en un segundo supera la media más tres desviaciones estándar de al menos ocho muestras previas. El detalle muestra valor, media, sigma y límite calculados. Se usa ICMP para no disparar las reglas TCP por el mismo comando.

El resultado depende del tráfico de fondo y de dónde caiga la ráfaga respecto a los intervalos del sensor. Si no supera el límite, registre la observación y repita con historial limpio; no cambie la etiqueta del resultado. Control negativo: mantenga solo la cadencia moderada tras estabilizar el historial. Fluctuaciones o ráfagas legítimas pueden disparar esta regla: anótelas como falsos positivos según el escenario. El modo ICMP y las cadencias acotadas están documentados por [hping3](https://www.kali.org/tools/hping3/).

## 5. Trafico a puerto de malware — CRITICA

Desde A hacia B, un único SYN al puerto asociado a Back Orifice:

```bash
sudo hping3 -S -p 31337 -c 1 192.168.56.10
```

Debe aparecer **Trafico a puerto de malware**, **CRITICA**, con detalle `Puerto 31337: Back Orifice`. No se instala ni ejecuta malware: la regla reconoce el número de puerto del SYN. No requiere un servicio escuchando.

Control negativo, un puerto fuera del diccionario:

```bash
sudo hping3 -S -p 31336 -c 1 192.168.56.10
```

No debe disparar esa regla. El diccionario implementado incluye 1243, 4444, 5554, 6667, 9996, 12345, 12346, 20034, 27374 y 31337.

## Antirruido, conexión y parámetros

- Repita el mismo SYN a 31337 dos veces separadas por un segundo: se espera una sola alerta del mismo tipo/origen/destino. Tras esperar más de tres segundos, una nueva sonda debe poder emitir otra.
- Inicie el sensor con el servidor apagado; genere tráfico acotado o use `--demo`. Encienda el servidor y compruebe el registro, los parámetros y el envío ordenado de pendientes.
- Detenga el servidor durante el demo y vuelva a iniciarlo. Debe conservar su huella y el sensor debe hacer un nuevo handshake, con esperas crecientes y cola de hasta 1000 alertas.
- Cambie temporalmente `UMBRAL_PUERTOS` a 5 desde la consola (vista Parámetros) y confirme recepción en unos cinco segundos; un escaneo de cinco puertos debe activar la regla. Restaure 20.
- Use un token incorrecto en un sensor de prueba: debe ser rechazado. Use una huella incorrecta: debe abortar antes del registro. No cambie el token del servidor de laboratorio mientras valida otros sensores.
- Cierre con Ctrl+C durante espera, demo y captura. Verifique ausencia de procesos residuales y el aviso si quedan alertas en memoria.

## Prueba de manipulación de la base de datos

En una **base exclusiva de prueba**, genere alertas, abra Alertas → Verificar integridad y confirme que todas están íntegras. Elija un ID de esa base. Desde S, abra psql con `agente_app`:

```bash
psql -h 127.0.0.1 -U agente_app -d agente_pe
```

Ejecute, sustituyendo `1` por el ID elegido:

```sql
SELECT id, fecha_hora, tipo_ataque, severidad, hash_integridad
FROM alertas ORDER BY id;

UPDATE alertas
SET fecha_hora = fecha_hora + INTERVAL '1 second'
WHERE id = 1;
```

Vuelva a Verificar integridad. El total revisado debe mantenerse, disminuir las íntegras en una y mostrar ese ID en rojo. En Auditoría, filtre `VERIFICACION_INTEGRIDAD` para comprobar el registro. El HMAC no se recalcula al hacer un UPDATE externo. También puede alterar `tipo_ataque` en otra fila para demostrar detección de contenido, sin necesidad de conocer los campos cifrados.

Restaure la fecha mediante `- INTERVAL '1 second'` si esta fue la única modificación, o recree la base de laboratorio. Para migrar datos de la versión previa, siga la indicación de `TRUNCATE alertas;` del README. No haga esta prueba contra datos de producción.

## Registro de resultados

Complete una fila por ejecución, separando los ensayos positivos de los controles negativos. «Detectados» cuenta eventos del tipo esperado; no confunda alertas adicionales de anomalía con la regla que está midiendo.

| Ataque | Herramienta | Intentos | Detectados | Falsos positivos | Tiempo hasta la alerta (s) |
|---|---|---|---|---|---|
| | | | | | |
| | | | | | |
| | | | | | |
| | | | | | |
| | | | | | |
| | | | | | |
| | | | | | |
| | | | | | |
| | | | | | |
| | | | | | |

Registre además fecha, responsables, topología, interfaz, versiones, umbrales, IDs resultantes y si hubo pérdidas, desconexión o tráfico de fondo. Las alertas por puertos y estadísticas son indicadores heurísticos; el resultado del ensayo debe reflejar lo observado.
