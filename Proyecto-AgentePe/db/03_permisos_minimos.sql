-- Agente PE - Permisos mínimos para la cuenta de la aplicación (recomendado)
-- Ejecutar como superusuario (postgres), conectado a la base agente_pe,
-- DESPUÉS de db/init_db.py. En psql: \c agente_pe   En pgAdmin: Query Tool sobre agente_pe.
--
-- Resultado: las tablas pasan a un rol propietario sin inicio de sesión. agente_app puede
-- leer y registrar alertas y auditoría, pero no modificarlas ni borrarlas, ni cambiar el esquema.
-- Para actualizar el esquema en una versión futura, ejecute 02_esquema.sql como postgres.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agente_propietario') THEN
        CREATE ROLE agente_propietario NOLOGIN;
    END IF;
END
$$;

ALTER DATABASE agente_pe OWNER TO agente_propietario;
ALTER TABLE parametros OWNER TO agente_propietario;
ALTER TABLE usuarios OWNER TO agente_propietario;
ALTER TABLE alertas OWNER TO agente_propietario;
ALTER TABLE auditoria OWNER TO agente_propietario;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE agente_pe TO agente_app;
GRANT USAGE ON SCHEMA public TO agente_app;

REVOKE ALL ON parametros, usuarios, alertas, auditoria FROM agente_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON parametros, usuarios TO agente_app;
GRANT SELECT, INSERT ON alertas, auditoria TO agente_app;
GRANT USAGE ON SEQUENCE usuarios_id_seq, alertas_id_seq, auditoria_id_seq TO agente_app;
