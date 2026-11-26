-- ============================================================
-- AGENTE PE - ESQUEMA DE BASE DE DATOS
-- ============================================================

-- ------------------------------------------------------------
-- PARAMETROS DEL MOTOR DE DETECCION
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS parametros (
    clave  VARCHAR(50) PRIMARY KEY,
    valor  TEXT NOT NULL
);

INSERT INTO parametros (clave, valor)
VALUES
    ('UMBRAL_PUERTOS', '20'),
    ('VENTANA_ESCANEO', '10'),
    ('UMBRAL_SYN', '100'),
    ('SIGMA_ANOMALIA', '3'),
    ('MIN_MUESTRAS', '8'),
    ('PROPORCION_SEMIABIERTAS', '0.8'),
    ('UMBRAL_SIGILOSO', '5'),
    ('UMBRAL_HOSTS', '15'),
    ('UMBRAL_UDP', '1000'),
    ('UMBRAL_ICMP', '100'),
    ('UMBRAL_MAC', '50'),
    ('UMBRAL_DNS', '10')
ON CONFLICT (clave) DO NOTHING;


-- ------------------------------------------------------------
-- USUARIOS DEL SISTEMA
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS usuarios (
    id              SERIAL PRIMARY KEY,
    usuario         VARCHAR(50) UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,
    nombre          VARCHAR(100) NOT NULL,
    rol             VARCHAR(20) NOT NULL
                    CHECK (rol IN ('ADMINISTRADOR', 'OPERADOR')),
    activo          BOOLEAN NOT NULL DEFAULT TRUE,
    fecha_creacion  TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_usuarios_usuario
ON usuarios (usuario);

CREATE INDEX IF NOT EXISTS idx_usuarios_rol
ON usuarios (rol);


-- ------------------------------------------------------------
-- ALERTAS
-- ------------------------------------------------------------

CREATE TABLE IF NOT EXISTS alertas (
    id               SERIAL PRIMARY KEY,
    fecha_hora       TIMESTAMP NOT NULL DEFAULT NOW(),
    tipo_ataque      VARCHAR(100) NOT NULL,
    severidad        VARCHAR(10) NOT NULL
                     CHECK (severidad IN ('CRITICA', 'ALTA', 'MEDIA')),
    origen_cif       TEXT NOT NULL,
    destino_cif      TEXT NOT NULL,
    detalle_cif      TEXT NOT NULL,
    hash_integridad  CHAR(64) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alertas_fecha
ON alertas (fecha_hora DESC);

ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS intentos_fallidos INTEGER NOT NULL DEFAULT 0;
ALTER TABLE usuarios ADD COLUMN IF NOT EXISTS bloqueado_hasta TIMESTAMP;

CREATE TABLE IF NOT EXISTS auditoria (
    id BIGSERIAL PRIMARY KEY,
    fecha_hora TIMESTAMP NOT NULL DEFAULT NOW(),
    usuario VARCHAR(50) NOT NULL,
    accion VARCHAR(40) NOT NULL,
    detalle TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_auditoria_fecha ON auditoria (fecha_hora DESC);

-- Cadena HMAC (v2.3): cada registro depende del anterior para detectar eliminaciones.
ALTER TABLE alertas ADD COLUMN IF NOT EXISTS hash_cadena CHAR(64);
ALTER TABLE auditoria ADD COLUMN IF NOT EXISTS hash_cadena CHAR(64);
