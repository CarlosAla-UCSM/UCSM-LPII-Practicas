-- Agente PE - Creacion del usuario y la base de datos
-- Ejecutar como superusuario (postgres).
-- Antes de ejecutar, reemplace CAMBIAR_ESTA_CLAVE por la misma contrasena
-- que colocara en la variable DB_PASSWORD del archivo .env.
-- En pgAdmin, ejecute cada sentencia por separado (seleccionela y presione F5).

CREATE ROLE agente_app WITH LOGIN PASSWORD 'CAMBIAR_ESTA_CLAVE';

CREATE DATABASE agente_pe OWNER agente_app;
