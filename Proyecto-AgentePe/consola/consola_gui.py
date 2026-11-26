"""
Agente PE - Consola de Administración
======================================

Interfaz gráfica del NIDS Agente PE.

Funciones:
- Login contra PostgreSQL.
- Control de acceso por rol.
- Dashboard de alertas.
- Gestión de usuarios.
- Gestión de parámetros.
- Exportación de alertas.
- Cierre de sesión.

Roles:
- ADMINISTRADOR
- OPERADOR

Uso:
    python consola/consola_gui.py
"""

import os
import sys
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from datetime import datetime
from collections import Counter

# RUTAS

RAIZ = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

DB_PATH = os.path.join(
    RAIZ,
    "db"
)

if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

if DB_PATH not in sys.path:
    sys.path.insert(0, DB_PATH)

from database import BaseDatos, ErrorBaseDatos, ErrorAutenticacion, ACCIONES_AUDITORIA
from sensor.detection_engine import NOMBRES_PARAMETROS, PARAMETROS_DEFECTO, TIPOS_ATAQUE
import re

# COLORES

COLOR_FONDO       = "#0f172a"
COLOR_PANEL       = "#1e293b"
COLOR_PANEL_2     = "#172033"
COLOR_TEXTO       = "#e2e8f0"
COLOR_TEXTO_SUAVE = "#94a3b8"
COLOR_ACENTO      = "#38bdf8"
COLOR_CRITICA     = "#ef4444"
COLOR_ALTA        = "#f59e0b"
COLOR_MEDIA       = "#22d3ee"
COLOR_OK          = "#22c55e"
COLOR_BOTON       = "#334155"
COLOR_BORDE       = "#475569"

# FUENTES

FUENTE_TITULO = ("Segoe UI", 18, "bold")
FUENTE_SUB = ("Segoe UI", 10)
FUENTE_TABLA = ("Consolas", 10)
FUENTE_KPI = ("Segoe UI", 22, "bold")

# APLICACION PRINCIPAL

class ConsolaNIDS(tk.Tk):

    def __init__(self):

        super().__init__()

        self.title(
            "Agente PE — Sistema de Detección de Intrusos"
        )

        self.geometry(
            "1200x720"
        )

        self.minsize(
            1050,
            650
        )

        self.configure(
            bg=COLOR_FONDO
        )

        self.usuario_actual = None
        self.rol_actual = None

        self.db = None
        self._ciclo_id = None
        self.ultimo_id_visto = None
        self.vista_actual = None
        self.botones_menu = {}
        self.protocol("WM_DELETE_WINDOW", self._salir)

        # CONEXION

        try:

            self.db = BaseDatos()
            self.db.comprobar_conexion()

        except ErrorBaseDatos as e:

            self._pantalla_error(
                self._mensaje_error(e)
            )

            return

        # MOSTRAR LOGIN

        self._mostrar_login()

    # LIMPIAR VENTANA

    def _limpiar(self):

        for widget in self.winfo_children():
            widget.destroy()

    # ERROR

    def _pantalla_error(self, mensaje):

        self._limpiar()

        frame = tk.Frame(
            self,
            bg=COLOR_FONDO
        )

        frame.pack(
            expand=True,
            fill="both"
        )

        tk.Label(
            frame,
            text="⚠  Error de conexión",
            font=FUENTE_TITULO,
            fg=COLOR_CRITICA,
            bg=COLOR_FONDO
        ).pack(
            pady=(200, 15)
        )

        tk.Label(
            frame,
            text=mensaje,
            font=FUENTE_SUB,
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_FONDO,
            wraplength=900,
            justify="center"
        ).pack(
            padx=40
        )

    # LOGIN

    def _mostrar_login(self):

        self._limpiar()

        self.unbind(
            "<Return>"
        )

        contenedor = tk.Frame(
            self,
            bg=COLOR_FONDO
        )

        contenedor.pack(
            expand=True,
            fill="both"
        )

        panel = tk.Frame(
            contenedor,
            bg=COLOR_PANEL,
            width=430,
            height=480
        )

        panel.place(
            relx=0.5,
            rely=0.5,
            anchor="center"
        )

        # TITULO

        tk.Label(
            panel,
            text="🛡",
            font=("Segoe UI", 42),
            fg=COLOR_ACENTO,
            bg=COLOR_PANEL
        ).pack(
            pady=(35, 5)
        )

        tk.Label(
            panel,
            text="AGENTE PE",
            font=("Segoe UI", 24, "bold"),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL
        ).pack()

        tk.Label(
            panel,
            text="Sistema de Detección de Intrusos en Red",
            font=("Segoe UI", 10),
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_PANEL
        ).pack(
            pady=(0, 30)
        )

        # USUARIO

        tk.Label(
            panel,
            text="Usuario",
            font=("Segoe UI", 10, "bold"),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL
        ).pack(
            anchor="w",
            padx=55
        )

        self.entry_usuario = tk.Entry(
            panel,
            font=("Segoe UI", 11),
            bg="#0b1220",
            fg=COLOR_TEXTO,
            insertbackground=COLOR_TEXTO,
            relief="flat"
        )

        self.entry_usuario.pack(
            fill="x",
            padx=55,
            pady=(6, 18),
            ipady=9
        )

        # CONTRASEÑA

        tk.Label(
            panel,
            text="Contraseña",
            font=("Segoe UI", 10, "bold"),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL
        ).pack(
            anchor="w",
            padx=55
        )

        self.entry_password = tk.Entry(
            panel,
            font=("Segoe UI", 11),
            bg="#0b1220",
            fg=COLOR_TEXTO,
            insertbackground=COLOR_TEXTO,
            relief="flat",
            show="•"
        )

        self.entry_password.pack(
            fill="x",
            padx=55,
            pady=(6, 22),
            ipady=9
        )

        # MENSAJE

        mostrar = tk.BooleanVar(value=False)
        tk.Checkbutton(panel, text="Mostrar contraseña", variable=mostrar,
                       command=lambda: self.entry_password.configure(show="" if mostrar.get() else "•"),
                       bg=COLOR_PANEL, fg=COLOR_TEXTO, selectcolor="#0b1220",
                       activebackground=COLOR_PANEL, activeforeground=COLOR_TEXTO).pack(anchor="w", padx=55)

        self.lbl_login = tk.Label(
            panel,
            text="",
            font=("Segoe UI", 9),
            fg=COLOR_CRITICA,
            bg=COLOR_PANEL
        )

        self.lbl_login.pack(
            pady=(0, 10)
        )

        # BOTON

        tk.Button(
            panel,
            text="INGRESAR",
            font=("Segoe UI", 10, "bold"),
            bg=COLOR_ACENTO,
            fg="#0f172a",
            activebackground=COLOR_ACENTO,
            activeforeground="#0f172a",
            relief="flat",
            cursor="hand2",
            command=self._login
        ).pack(
            fill="x",
            padx=55,
            ipady=9
        )

        tk.Label(
            panel,
            text="Autenticación mediante PostgreSQL",
            font=("Segoe UI", 8),
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_PANEL
        ).pack(
            pady=(25, 0)
        )

        self.entry_usuario.focus_set()

        self.bind(
            "<Return>",
            lambda evento: self._login()
        )

    # LOGIN

    def _login(self):

        usuario = self.entry_usuario.get().strip()
        password = self.entry_password.get()

        if not usuario or not password:

            self.lbl_login.config(
                text="Ingrese usuario y contraseña."
            )

            return

        try:

            datos = self.db.autenticar_usuario(
                usuario,
                password
            )

        except (ErrorBaseDatos, ErrorAutenticacion) as e:

            self.lbl_login.config(
                text=self._mensaje_error(e)
            )

            return

        if not datos:

            self.lbl_login.config(
                text="Usuario o contraseña incorrectos."
            )

            self.entry_password.delete(
                0,
                tk.END
            )

            return

        # SESION

        self.ultimo_id_visto = None
        self.usuario_actual = datos
        self.rol_actual = datos["rol"]

        self.unbind(
            "<Return>"
        )

        self._construir_interfaz()

        self._actualizar()

        self._ciclo_id = self.after(3000, self._ciclo_actualizacion)

    # INTERFAZ PRINCIPAL

    def _construir_interfaz(self):

        self._limpiar()

        # HEADER

        header = tk.Frame(
            self,
            bg=COLOR_PANEL,
            height=70
        )

        header.pack(
            fill="x",
            side="top"
        )

        tk.Label(
            header,
            text="🛡  Agente PE",
            font=FUENTE_TITULO,
            fg=COLOR_ACENTO,
            bg=COLOR_PANEL
        ).pack(
            side="left",
            padx=20,
            pady=12
        )

        tk.Label(
            header,
            text="Sistema de Detección de Intrusos en Red",
            font=FUENTE_SUB,
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_PANEL
        ).pack(
            side="left"
        )

        # USUARIO ACTUAL

        info_usuario = tk.Frame(
            header,
            bg=COLOR_PANEL
        )

        info_usuario.pack(
            side="right",
            padx=10
        )

        tk.Label(
            info_usuario,
            text=self.usuario_actual["usuario"],
            font=("Segoe UI", 9, "bold"),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL
        ).pack(
            side="left",
            padx=5
        )

        color_rol = (
            COLOR_ACENTO
            if self.rol_actual == "ADMINISTRADOR"
            else COLOR_OK
        )

        tk.Label(
            info_usuario,
            text=self.rol_actual,
            font=("Segoe UI", 8, "bold"),
            fg=color_rol,
            bg=COLOR_PANEL
        ).pack(
            side="left",
            padx=8
        )

        tk.Button(
            info_usuario,
            text="Cerrar sesión",
            font=("Segoe UI", 8, "bold"),
            bg=COLOR_BOTON,
            fg=COLOR_TEXTO,
            relief="flat",
            cursor="hand2",
            command=self._cerrar_sesion
        ).pack(
            side="left",
            padx=8
        )

        # RELOJ

        self.lbl_reloj = tk.Label(
            header,
            text="",
            font=FUENTE_SUB,
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_PANEL
        )

        self.lbl_reloj.pack(
            side="right",
            padx=10
        )

        # MENU

        menu = tk.Frame(
            self,
            bg="#0b1220",
            height=48
        )

        menu.pack(
            fill="x"
        )

        self.botones_menu = {}
        opciones = [("📊 Dashboard", self._mostrar_dashboard), ("🚨 Alertas", self._mostrar_alertas)]
        if self.rol_actual == "ADMINISTRADOR":
            opciones += [("👥 Usuarios", self._mostrar_usuarios), ("⚙ Parámetros", self._mostrar_parametros),
                         ("📋 Auditoría", self._mostrar_auditoria)]
        opciones += [("👤 Mi perfil", self._mostrar_perfil), ("⬇ Exportar", self._exportar_csv)]
        for texto, comando in opciones:
            self._crear_boton_menu(menu, texto, comando)

        self.contenido = tk.Frame(
            self,
            bg=COLOR_FONDO
        )

        self.contenido.pack(
            fill="both",
            expand=True
        )

        # FOOTER

        footer = tk.Frame(
            self,
            bg=COLOR_PANEL,
            height=28
        )

        footer.pack(
            fill="x",
            side="bottom"
        )

        self.lbl_estado = tk.Label(
            footer,
            text="",
            font=("Segoe UI", 9),
            fg=COLOR_OK,
            bg=COLOR_PANEL
        )

        self.lbl_estado.pack(
            side="left",
            padx=14,
            pady=4
        )

        self._mostrar_dashboard()

    # BOTON MENU

    def _crear_boton_menu(self, padre, texto, comando):
        boton = tk.Button(padre, text=texto, font=("Segoe UI", 9, "bold"), bg="#0b1220",
                          fg=COLOR_TEXTO, activebackground=COLOR_BOTON, activeforeground=COLOR_ACENTO,
                          relief="flat", cursor="hand2", command=comando)
        boton.pack(side="left", padx=3, pady=7, ipadx=6, ipady=3)
        self.botones_menu[comando.__name__] = boton

    # LIMPIAR CONTENIDO

    def _limpiar_contenido(self):

        for widget in self.contenido.winfo_children():
            widget.destroy()

    # DASHBOARD

    def _mostrar_dashboard(self):

        self._activar_menu("_mostrar_dashboard")
        self._limpiar_contenido()

        # KPIs

        kpis = tk.Frame(
            self.contenido,
            bg=COLOR_FONDO
        )

        kpis.pack(
            fill="x",
            padx=16,
            pady=(14, 6)
        )

        self.kpi_total = self._tarjeta_kpi(
            kpis,
            "TOTAL DE ALERTAS",
            COLOR_ACENTO
        )

        self.kpi_critica = self._tarjeta_kpi(
            kpis,
            "CRÍTICAS",
            COLOR_CRITICA
        )

        self.kpi_alta = self._tarjeta_kpi(
            kpis,
            "ALTAS",
            COLOR_ALTA
        )

        self.kpi_media = self._tarjeta_kpi(
            kpis,
            "MEDIAS",
            COLOR_MEDIA
        )

        # CUERPO

        cuerpo = tk.Frame(
            self.contenido,
            bg=COLOR_FONDO
        )

        cuerpo.pack(
            fill="both",
            expand=True,
            padx=16,
            pady=(6, 14)
        )

        cuerpo.columnconfigure(
            0,
            weight=3
        )

        cuerpo.columnconfigure(
            1,
            weight=1
        )

        cuerpo.rowconfigure(
            0,
            weight=1
        )

        # TABLA

        panel_tabla = tk.Frame(
            cuerpo,
            bg=COLOR_PANEL
        )

        panel_tabla.grid(
            row=0,
            column=0,
            sticky="nsew",
            padx=(0, 10)
        )

        tk.Label(
            panel_tabla,
            text="  Alertas en tiempo real",
            font=("Segoe UI", 11, "bold"),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL,
            anchor="w"
        ).pack(
            fill="x",
            pady=(10, 6)
        )

        estilo = ttk.Style()

        estilo.theme_use(
            "default"
        )

        estilo.configure(
            "Treeview",
            background=COLOR_PANEL,
            fieldbackground=COLOR_PANEL,
            foreground=COLOR_TEXTO,
            rowheight=26,
            font=FUENTE_TABLA,
            borderwidth=0
        )

        estilo.configure(
            "Treeview.Heading",
            background="#0b1220",
            foreground=COLOR_ACENTO,
            font=("Segoe UI", 10, "bold"),
            borderwidth=0
        )

        estilo.map(
            "Treeview",
            background=[
                ("selected", "#334155")
            ]
        )

        columnas = (
            "hora",
            "severidad",
            "tipo",
            "origen",
            "destino"
        )

        self.tabla = ttk.Treeview(
            panel_tabla,
            columns=columnas,
            show="headings"
        )

        anchos = {
            "hora": 80,
            "severidad": 85,
            "tipo": 300,
            "origen": 150,
            "destino": 150
        }

        titulos = {
            "hora": "Hora",
            "severidad": "Severidad",
            "tipo": "Tipo de ataque",
            "origen": "Origen",
            "destino": "Destino"
        }

        for columna in columnas:

            self.tabla.heading(
                columna,
                text=titulos[columna]
            )

            self.tabla.column(
                columna,
                width=anchos[columna],
                anchor="w"
            )

        self.tabla.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=(0, 10)
        )

        self.tabla.tag_configure(
            "CRITICA",
            foreground=COLOR_CRITICA
        )

        self.tabla.tag_configure(
            "ALTA",
            foreground=COLOR_ALTA
        )

        self.tabla.tag_configure(
            "MEDIA",
            foreground=COLOR_MEDIA
        )

        self.lbl_detalle = tk.Label(
            panel_tabla,
            text="Seleccione una alerta para ver el detalle.",
            font=("Segoe UI", 9),
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_PANEL,
            anchor="w",
            justify="left",
            wraplength=760
        )

        self.lbl_detalle.pack(
            fill="x",
            padx=12,
            pady=(0, 10)
        )

        self.tabla.bind(
            "<<TreeviewSelect>>",
            self._mostrar_detalle
        )

        # RESUMEN

        panel_resumen = tk.Frame(
            cuerpo,
            bg=COLOR_PANEL
        )

        panel_resumen.grid(
            row=0,
            column=1,
            sticky="nsew"
        )

        tk.Label(
            panel_resumen,
            text="  Resumen por tipo de ataque",
            font=("Segoe UI", 11, "bold"),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL,
            anchor="w"
        ).pack(
            fill="x",
            pady=(10, 6)
        )

        self.frame_barras = tk.Frame(
            panel_resumen,
            bg=COLOR_PANEL
        )

        self.frame_barras.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=(0, 10)
        )

        self._actualizar()

    # TARJETAS KPI

    def _tarjeta_kpi(
        self,
        padre,
        titulo,
        color
    ):

        card = tk.Frame(
            padre,
            bg=COLOR_PANEL,
            width=250,
            height=80
        )

        card.pack(
            side="left",
            expand=True,
            fill="both",
            padx=6
        )

        tk.Label(
            card,
            text=titulo,
            font=("Segoe UI", 9, "bold"),
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_PANEL
        ).pack(
            anchor="w",
            padx=14,
            pady=(10, 0)
        )

        valor = tk.Label(
            card,
            text="0",
            font=FUENTE_KPI,
            fg=color,
            bg=COLOR_PANEL
        )

        valor.pack(
            anchor="w",
            padx=14,
            pady=(0, 8)
        )

        return valor

    # DETALLE

    def _mostrar_detalle(
        self,
        evento
    ):

        sel = self.tabla.selection()

        if not sel:
            return

        idx = self.tabla.index(
            sel[0]
        )

        if idx < len(
            self.alertas_actuales
        ):

            alerta = self.alertas_actuales[
                idx
            ]

            self.lbl_detalle.config(
                text=(
                    f"[{alerta['fecha']}]  "
                    f"{alerta['tipo']}  —  "
                    f"{alerta['origen']} → "
                    f"{alerta['destino']}\n"
                    f"{alerta['detalle']}"
                )
            )

    # BARRAS

    def _dibujar_barras(
        self,
        tipo_count,
        total
    ):

        for widget in self.frame_barras.winfo_children():
            widget.destroy()

        if total == 0:

            tk.Label(
                self.frame_barras,
                text="Sin datos aún.",
                fg=COLOR_TEXTO_SUAVE,
                bg=COLOR_PANEL,
                font=FUENTE_SUB
            ).pack(
                pady=10
            )

            return

        max_val = max(
            tipo_count.values()
        )

        for tipo, cantidad in tipo_count.most_common():

            fila = tk.Frame(
                self.frame_barras,
                bg=COLOR_PANEL
            )

            fila.pack(
                fill="x",
                pady=6
            )

            tk.Label(
                fila,
                text=tipo,
                font=("Segoe UI", 9),
                fg=COLOR_TEXTO,
                bg=COLOR_PANEL,
                anchor="w",
                wraplength=200,
                justify="left"
            ).pack(
                fill="x"
            )

            barra_fondo = tk.Frame(
                fila,
                bg="#0b1220",
                height=10
            )

            barra_fondo.pack(
                fill="x",
                pady=(2, 0)
            )

            ancho_pct = max(
                6,
                int(
                    (cantidad / max_val) * 100
                )
            )

            tk.Frame(
                barra_fondo,
                bg=COLOR_ACENTO,
                height=10
            ).place(
                relx=0,
                rely=0,
                relwidth=ancho_pct / 100,
                relheight=1
            )

            tk.Label(
                fila,
                text=str(cantidad),
                font=("Segoe UI", 8),
                fg=COLOR_TEXTO_SUAVE,
                bg=COLOR_PANEL
            ).pack(
                anchor="e"
            )

    # ACTUALIZAR DASHBOARD

    def _actualizar(self):

        if not self.usuario_actual:
            return

        self.lbl_reloj.config(
            text=datetime.now().strftime(
                "%d/%m/%Y  %H:%M:%S"
            )
        )

        try:

            alertas = self.db.leer_alertas(
                limite=None
            )

        except Exception:

            if hasattr(
                self,
                "lbl_estado"
            ):

                self.lbl_estado.config(
                    text=(
                        "● Sin conexión con PostgreSQL "
                        "— reintentando..."
                    ),
                    fg=COLOR_CRITICA
                )

            return

        if hasattr(
            self,
            "lbl_estado"
        ):

            self.lbl_estado.config(
                text=(
                    f"● Conectado a PostgreSQL "
                    f"{self.db.destino} "
                    f"— AES-256 activo"
                ),
                fg=COLOR_OK
            )

        if self.ultimo_id_visto is not None:
            nuevas = [a for a in alertas if a["id"] > self.ultimo_id_visto and a["severidad"] == "CRITICA"]
            for alerta in sorted(nuevas, key=lambda a: a["id"]):
                self._aviso_critico(alerta)
        self.ultimo_id_visto = max([self.ultimo_id_visto or 0] + [a["id"] for a in alertas])
        if self.vista_actual == "_mostrar_alertas":
            self._cargar_historial(alertas)
            return
        if self.vista_actual != "_mostrar_dashboard":
            return
        self.alertas_actuales = alertas

        sev_count = Counter(
            a["severidad"]
            for a in alertas
        )

        tipo_count = Counter(
            a["tipo"]
            for a in alertas
        )

        self.kpi_total.config(
            text=str(
                len(alertas)
            )
        )

        self.kpi_critica.config(
            text=str(
                sev_count.get(
                    "CRITICA",
                    0
                )
            )
        )

        self.kpi_alta.config(
            text=str(
                sev_count.get(
                    "ALTA",
                    0
                )
            )
        )

        self.kpi_media.config(
            text=str(
                sev_count.get(
                    "MEDIA",
                    0
                )
            )
        )

        # TABLA

        for fila in self.tabla.get_children():

            self.tabla.delete(
                fila
            )

        for alerta in alertas[:60]:

            fecha = alerta["fecha"]

            if " " in fecha:

                hora = fecha.split(
                    " "
                )[1]

            else:

                hora = fecha

            self.tabla.insert(
                "",
                "end",
                values=(
                    hora,
                    alerta["severidad"],
                    alerta["tipo"],
                    alerta["origen"],
                    alerta["destino"]
                ),
                tags=(
                    alerta["severidad"],
                )
            )

        self._dibujar_barras(
            tipo_count,
            len(alertas)
        )

    # ACTUALIZACION AUTOMATICA

    def _ciclo_actualizacion(self):
        self._ciclo_id = None
        if self.usuario_actual:
            self._actualizar()
            self._ciclo_id = self.after(3000, self._ciclo_actualizacion)

    # EXPORTAR

    def _exportar_csv(self):

        ruta = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[
                ("Archivo CSV", "*.csv")
            ],
            initialfile=(
                "alertas_agente_pe_"
                f"{datetime.now().strftime('%Y%m%d_%H%M')}.csv"
            ),
            title="Exportar alertas a CSV"
        )

        if not ruta:
            return

        try:

            cantidad = self.db.exportar_csv(
                ruta
            )

            messagebox.showinfo(
                "Exportación completada",
                f"Se exportaron {cantidad} alertas a:\n{ruta}"
            )

        except Exception as e:

            messagebox.showerror(
                "Error al exportar",
                self._mensaje_error(e)
            )

    # USUARIOS

    def _mostrar_usuarios(self):

        if self.rol_actual != "ADMINISTRADOR":

            messagebox.showerror(
                "Acceso denegado",
                "Solo los administradores pueden gestionar usuarios."
            )

            return

        self._activar_menu("_mostrar_usuarios")
        self._limpiar_contenido()

        tk.Label(
            self.contenido,
            text="Gestión de usuarios",
            font=FUENTE_TITULO,
            fg=COLOR_TEXTO,
            bg=COLOR_FONDO
        ).pack(
            anchor="w",
            padx=20,
            pady=(20, 5)
        )

        tk.Label(
            self.contenido,
            text=(
                "Administración de cuentas, roles y permisos "
                "del sistema."
            ),
            font=FUENTE_SUB,
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_FONDO
        ).pack(
            anchor="w",
            padx=20,
            pady=(0, 15)
        )

        barra = tk.Frame(
            self.contenido,
            bg=COLOR_FONDO
        )

        barra.pack(
            fill="x",
            padx=20,
            pady=5
        )

        tk.Button(
            barra,
            text="+ Nuevo usuario",
            font=("Segoe UI", 9, "bold"),
            bg=COLOR_ACENTO,
            fg="#0f172a",
            relief="flat",
            cursor="hand2",
            command=self._nuevo_usuario
        ).pack(
            side="left",
            padx=(0, 8)
        )

        tk.Button(
            barra,
            text="Editar",
            font=("Segoe UI", 9, "bold"),
            bg=COLOR_BOTON,
            fg=COLOR_TEXTO,
            relief="flat",
            cursor="hand2",
            command=self._editar_usuario
        ).pack(
            side="left",
            padx=5
        )

        tk.Button(
            barra,
            text="Eliminar",
            font=("Segoe UI", 9, "bold"),
            bg=COLOR_CRITICA,
            fg="white",
            relief="flat",
            cursor="hand2",
            command=self._eliminar_usuario
        ).pack(
            side="left",
            padx=5
        )

        panel = tk.Frame(
            self.contenido,
            bg=COLOR_PANEL
        )

        panel.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=10
        )

        columnas = (
            "id",
            "usuario",
            "nombre",
            "rol",
            "activo",
            "fecha",
            "bloqueo"
        )

        self.tabla_usuarios = ttk.Treeview(
            panel,
            columns=columnas,
            show="headings"
        )

        encabezados = {
            "id": "ID",
            "usuario": "Usuario",
            "nombre": "Nombre",
            "rol": "Rol",
            "activo": "Estado",
            "fecha": "Creación",
            "bloqueo": "Bloqueado hasta"
        }

        anchos = {
            "id": 50,
            "usuario": 150,
            "nombre": 200,
            "rol": 150,
            "activo": 100,
            "fecha": 180,
            "bloqueo": 180
        }

        for columna in columnas:

            self.tabla_usuarios.heading(
                columna,
                text=encabezados[columna]
            )

            self.tabla_usuarios.column(
                columna,
                width=anchos[columna]
            )

        self.tabla_usuarios.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        self._cargar_usuarios()

    # CARGAR USUARIOS

    def _cargar_usuarios(self):

        for fila in self.tabla_usuarios.get_children():

            self.tabla_usuarios.delete(
                fila
            )

        try:

            usuarios = self.db.listar_usuarios()

        except Exception as e:

            messagebox.showerror(
                "Error",
                self._mensaje_error(e)
            )

            return

        for usuario in usuarios:

            estado = (
                "ACTIVO"
                if usuario["activo"]
                else "INACTIVO"
            )

            fecha = str(
                usuario["fecha_creacion"]
            )

            self.tabla_usuarios.insert(
                "",
                "end",
                values=(
                    usuario["id"],
                    usuario["usuario"],
                    usuario["nombre"],
                    usuario["rol"],
                    estado,
                    fecha,
                    str(usuario["bloqueado_hasta"] or "—")
                )
            )

    # NUEVO USUARIO

    def _nuevo_usuario(self):

        self._ventana_usuario()

    # EDITAR USUARIO

    def _editar_usuario(self):

        seleccion = (
            self.tabla_usuarios.selection()
        )

        if not seleccion:

            messagebox.showwarning(
                "Seleccione un usuario",
                "Seleccione un usuario de la lista."
            )

            return

        valores = self.tabla_usuarios.item(
            seleccion[0],
            "values"
        )

        self._ventana_usuario(
            valores
        )

    # VENTANA USUARIO

    def _ventana_usuario(
        self,
        valores=None
    ):

        editar = valores is not None

        ventana = tk.Toplevel(
            self
        )

        ventana.title(
            "Editar usuario"
            if editar
            else "Nuevo usuario"
        )

        ventana.geometry(
            "470x610"
        )

        ventana.configure(
            bg=COLOR_PANEL
        )

        ventana.transient(
            self
        )

        ventana.grab_set()

        # CAMPOS

        tk.Label(
            ventana,
            text=(
                "Editar usuario"
                if editar
                else "Nuevo usuario"
            ),
            font=("Segoe UI", 18, "bold"),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL
        ).pack(
            pady=(25, 20)
        )

        def campo(
            titulo,
            mostrar=None
        ):

            tk.Label(
                ventana,
                text=titulo,
                font=("Segoe UI", 9, "bold"),
                fg=COLOR_TEXTO,
                bg=COLOR_PANEL
            ).pack(
                anchor="w",
                padx=45
            )

            entrada = tk.Entry(
                ventana,
                font=("Segoe UI", 10),
                bg="#0b1220",
                fg=COLOR_TEXTO,
                insertbackground=COLOR_TEXTO,
                relief="flat"
            )

            if mostrar:
                entrada.config(
                    show=mostrar
                )

            entrada.pack(
                fill="x",
                padx=45,
                pady=(5, 14),
                ipady=7
            )

            return entrada

        entry_usuario = campo(
            "Usuario"
        )

        entry_nombre = campo(
            "Nombre"
        )

        entry_password = campo(
            "Contraseña "
            + (
                "(dejar vacía para conservarla)"
                if editar
                else ""
            ),
            "•"
        )

        tk.Label(
            ventana,
            text="Rol",
            font=("Segoe UI", 9, "bold"),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL
        ).pack(
            anchor="w",
            padx=45
        )

        combo_rol = ttk.Combobox(
            ventana,
            values=[
                "ADMINISTRADOR",
                "OPERADOR"
            ],
            state="readonly"
        )

        combo_rol.pack(
            fill="x",
            padx=45,
            pady=(5, 14)
        )

        activo_var = tk.BooleanVar(
            value=True
        )

        tk.Checkbutton(
            ventana,
            text="Usuario activo",
            variable=activo_var,
            font=("Segoe UI", 9),
            fg=COLOR_TEXTO,
            bg=COLOR_PANEL,
            selectcolor="#0b1220",
            activebackground=COLOR_PANEL,
            activeforeground=COLOR_TEXTO
        ).pack(
            anchor="w",
            padx=45,
            pady=5
        )

        if editar:

            entry_usuario.insert(
                0,
                valores[1]
            )

            entry_nombre.insert(
                0,
                valores[2]
            )

            combo_rol.set(
                valores[3]
            )

            activo_var.set(
                valores[4] == "ACTIVO"
            )

        else:

            combo_rol.set(
                "OPERADOR"
            )

        # GUARDAR

        desbloquear_var = tk.BooleanVar(value=False)
        if editar:
            tk.Checkbutton(ventana, text="Desbloquear usuario al guardar", variable=desbloquear_var,
                           bg=COLOR_PANEL, fg=COLOR_TEXTO, selectcolor="#0b1220",
                           activebackground=COLOR_PANEL, activeforeground=COLOR_TEXTO).pack(anchor="w", padx=45, pady=5)

        def guardar():

            usuario = entry_usuario.get().strip()
            nombre = entry_nombre.get().strip()
            password = entry_password.get()
            rol = combo_rol.get()
            activo = activo_var.get()

            if not usuario or not nombre:

                messagebox.showwarning(
                    "Datos incompletos",
                    "Complete usuario y nombre.",
                    parent=ventana
                )

                return

            if not editar and not password:

                messagebox.showwarning(
                    "Datos incompletos",
                    "Debe establecer una contraseña.",
                    parent=ventana
                )

                return

            try:

                if editar:

                    self.db.actualizar_usuario(
                        int(valores[0]),
                        usuario,
                        nombre,
                        rol,
                        activo,
                        password if password else None,
                        desbloquear=desbloquear_var.get()
                    )

                else:

                    self.db.crear_usuario(
                        usuario,
                        password,
                        nombre,
                        rol,
                        activo=activo
                    )

                ventana.destroy()

                if editar and int(valores[0]) == self.usuario_actual["id"]:
                    if not activo:
                        self.db.cerrar_sesion()
                        self.usuario_actual = None
                        self.rol_actual = None
                        if self._ciclo_id:
                            self.after_cancel(self._ciclo_id)
                            self._ciclo_id = None
                        self._mostrar_login()
                    else:
                        self.usuario_actual = self.db.obtener_perfil()
                        self.db.usuario_actual = self.usuario_actual
                        self.rol_actual = self.usuario_actual["rol"]
                        self._construir_interfaz()
                else:
                    self._cargar_usuarios()

                messagebox.showinfo(
                    "Operación completada",
                    "Los datos del usuario fueron guardados."
                )

            except Exception as e:

                messagebox.showerror(
                    "Error",
                    self._mensaje_error(e),
                    parent=ventana
                )

        tk.Button(
            ventana,
            text="GUARDAR",
            font=("Segoe UI", 10, "bold"),
            bg=COLOR_ACENTO,
            fg="#0f172a",
            relief="flat",
            cursor="hand2",
            command=guardar
        ).pack(
            fill="x",
            padx=45,
            pady=20,
            ipady=8
        )

    # ELIMINAR USUARIO

    def _eliminar_usuario(self):

        seleccion = (
            self.tabla_usuarios.selection()
        )

        if not seleccion:

            messagebox.showwarning(
                "Seleccione un usuario",
                "Seleccione un usuario de la lista."
            )

            return

        valores = self.tabla_usuarios.item(
            seleccion[0],
            "values"
        )

        usuario_id = int(
            valores[0]
        )

        usuario = valores[1]

        if usuario == self.usuario_actual["usuario"]:

            messagebox.showwarning(
                "Operación no permitida",
                "No puede eliminar la cuenta con la que está conectado."
            )

            return

        confirmar = messagebox.askyesno(
            "Confirmar eliminación",
            f"¿Desea eliminar al usuario '{usuario}'?"
        )

        if not confirmar:
            return

        try:

            self.db.eliminar_usuario(
                usuario_id
            )

            self._cargar_usuarios()

        except Exception as e:

            messagebox.showerror(
                "Error",
                self._mensaje_error(e)
            )

    # PARAMETROS

    def _mostrar_parametros(self):

        if self.rol_actual != "ADMINISTRADOR":

            messagebox.showerror(
                "Acceso denegado",
                "Solo los administradores pueden modificar parámetros."
            )

            return

        self._activar_menu("_mostrar_parametros")
        self._limpiar_contenido()

        tk.Label(
            self.contenido,
            text="Parámetros de detección",
            font=FUENTE_TITULO,
            fg=COLOR_TEXTO,
            bg=COLOR_FONDO
        ).pack(
            anchor="w",
            padx=20,
            pady=(20, 5)
        )

        tk.Label(
            self.contenido,
            text=(
                "Configuración de los umbrales utilizados "
                "por el sistema de detección."
            ),
            font=FUENTE_SUB,
            fg=COLOR_TEXTO_SUAVE,
            bg=COLOR_FONDO
        ).pack(
            anchor="w",
            padx=20,
            pady=(0, 20)
        )

        panel = tk.Frame(
            self.contenido,
            bg=COLOR_PANEL
        )

        panel.pack(
            fill="x",
            padx=20,
            pady=10
        )

        try:

            parametros = self.db.leer_parametros()

        except Exception as e:

            messagebox.showerror(
                "Error",
                self._mensaje_error(e)
            )

            return

        self.entradas_parametros = {}

        nombres = NOMBRES_PARAMETROS
        parametros = dict(PARAMETROS_DEFECTO, **parametros)

        for clave, descripcion in nombres.items():

            fila = tk.Frame(
                panel,
                bg=COLOR_PANEL
            )

            fila.pack(
                fill="x",
                padx=25,
                pady=4
            )

            tk.Label(
                fila,
                text=descripcion,
                font=("Segoe UI", 10, "bold"),
                fg=COLOR_TEXTO,
                bg=COLOR_PANEL,
                width=36,
                anchor="w"
            ).pack(
                side="left"
            )

            entrada = tk.Entry(
                fila,
                font=("Segoe UI", 10),
                bg="#0b1220",
                fg=COLOR_TEXTO,
                insertbackground=COLOR_TEXTO,
                relief="flat",
                width=20
            )

            entrada.insert(
                0,
                str(parametros.get(
                    clave,
                    ""
                ))
            )

            entrada.pack(
                side="left",
                ipady=6
            )

            self.entradas_parametros[
                clave
            ] = entrada

        tk.Button(
            panel,
            text="GUARDAR PARÁMETROS",
            font=("Segoe UI", 10, "bold"),
            bg=COLOR_ACENTO,
            fg="#0f172a",
            relief="flat",
            cursor="hand2",
            command=self._guardar_parametros
        ).pack(
            anchor="e",
            padx=25,
            pady=20,
            ipadx=15,
            ipady=7
        )

    # GUARDAR PARAMETROS

    def _guardar_parametros(self):
        try:
            valores = {clave: entrada.get().strip() for clave, entrada in self.entradas_parametros.items()}
            self.db.actualizar_parametros(valores)
            messagebox.showinfo("Guardado", "Los parámetros fueron actualizados correctamente. Los sensores los recibirán en unos 5 segundos.")
        except Exception as exc:
            messagebox.showerror("Error", self._mensaje_error(exc))

    # CERRAR SESION

    def _cerrar_sesion(self):
        if not messagebox.askyesno("Cerrar sesión", "¿Desea cerrar la sesión actual?"):
            return
        try:
            self.db.cerrar_sesion()
        except ErrorBaseDatos as exc:
            messagebox.showerror("Error al cerrar sesión", str(exc))
            return
        if self._ciclo_id:
            self.after_cancel(self._ciclo_id)
            self._ciclo_id = None
        self.usuario_actual = None
        self.rol_actual = None
        self.ultimo_id_visto = None
        self._mostrar_login()

# EJECUCION

    def _activar_menu(self, vista):
        self.vista_actual = vista
        for nombre, boton in self.botones_menu.items():
            boton.configure(bg=COLOR_BOTON if nombre == vista else "#0b1220",
                            fg=COLOR_ACENTO if nombre == vista else COLOR_TEXTO)

    @staticmethod
    def _mensaje_error(error):
        if isinstance(error, (ErrorBaseDatos, ValueError)):
            return str(error)
        if isinstance(error, OSError):
            return "No se pudo acceder al archivo. Revise la ruta, los permisos y si está abierto en otra aplicación."
        return "No se pudo completar la operación. Cierre esta ventana y vuelva a intentarlo."

    def _salir(self):
        if self.usuario_actual:
            try:
                self.db.cerrar_sesion()
            except ErrorBaseDatos:
                messagebox.showwarning("Auditoría no disponible", "No se pudo registrar LOGOUT porque PostgreSQL no responde. La consola se cerrará.")
        if self._ciclo_id:
            self.after_cancel(self._ciclo_id)
        self.destroy()

    def _tabla_historial(self, padre, columnas, titulos, anchos):
        marco = tk.Frame(padre, bg=COLOR_PANEL)
        marco.pack(fill="both", expand=True, padx=16, pady=8)
        tabla = ttk.Treeview(marco, columns=columnas, show="headings")
        vertical = ttk.Scrollbar(marco, orient="vertical", command=tabla.yview)
        horizontal = ttk.Scrollbar(marco, orient="horizontal", command=tabla.xview)
        tabla.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        marco.rowconfigure(0, weight=1)
        marco.columnconfigure(0, weight=1)
        tabla.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        for columna, titulo, ancho in zip(columnas, titulos, anchos):
            tabla.heading(columna, text=titulo)
            tabla.column(columna, width=ancho, minwidth=50, anchor="w")
        return tabla

    def _mostrar_alertas(self):
        self._activar_menu("_mostrar_alertas")
        self._limpiar_contenido()
        tk.Label(self.contenido, text="Historial de alertas", font=FUENTE_TITULO,
                 fg=COLOR_TEXTO, bg=COLOR_FONDO).pack(anchor="w", padx=20, pady=(16, 6))
        filtros = tk.Frame(self.contenido, bg=COLOR_PANEL)
        filtros.pack(fill="x", padx=16)
        self.filtros = {}
        especificaciones = [("severidad", "Severidad", ["Todas", "CRITICA", "ALTA", "MEDIA"]),
                            ("tipo", "Tipo de ataque", ["Todos", *TIPOS_ATAQUE]),
                            ("desde", "Fecha desde (AAAA-MM-DD)", None),
                            ("hasta", "Fecha hasta (AAAA-MM-DD)", None), ("ip", "Búsqueda por IP", None)]
        for i, (clave, titulo, opciones) in enumerate(especificaciones):
            tk.Label(filtros, text=titulo, bg=COLOR_PANEL, fg=COLOR_TEXTO).grid(row=0, column=i, sticky="w", padx=8, pady=(8, 2))
            var = tk.StringVar(value=opciones[0] if opciones else "")
            self.filtros[clave] = var
            if opciones:
                widget = ttk.Combobox(filtros, textvariable=var, values=opciones, state="readonly", width=28 if clave == "tipo" else 11)
            else:
                widget = tk.Entry(filtros, textvariable=var, width=18, bg="#0b1220", fg=COLOR_TEXTO, insertbackground=COLOR_TEXTO)
            widget.grid(row=1, column=i, padx=8, pady=(0, 8), sticky="ew")
            filtros.columnconfigure(i, weight=1)
        barra = tk.Frame(self.contenido, bg=COLOR_FONDO)
        barra.pack(fill="x", padx=16, pady=8)
        for texto, comando in (("Aplicar filtros", self._aplicar_filtros), ("Limpiar filtros", self._limpiar_filtros), ("Verificar integridad", self._verificar_integridad)):
            tk.Button(barra, text=texto, command=comando, bg=COLOR_BOTON, fg=COLOR_TEXTO, relief="flat").pack(side="left", padx=4, ipady=4)
        self.contador_alertas = tk.Label(barra, text="Mostrando 0 alertas", bg=COLOR_FONDO, fg=COLOR_TEXTO_SUAVE)
        self.contador_alertas.pack(side="right", padx=8)
        self.vacio_alertas = tk.Label(self.contenido, text="", bg=COLOR_FONDO, fg=COLOR_TEXTO_SUAVE)
        self.vacio_alertas.pack()
        columnas = ("id", "fecha", "severidad", "tipo", "origen", "destino")
        self.tabla_historial = self._tabla_historial(self.contenido, columnas,
            ("ID", "Fecha y hora", "Severidad", "Tipo de ataque", "Origen", "Destino"), (55, 200, 95, 280, 140, 140))
        self.orden_historial = ("id", True)
        for columna in columnas:
            self.tabla_historial.heading(columna, command=lambda c=columna: self._ordenar_historial(c))
        for sev, color in (("CRITICA", COLOR_CRITICA), ("ALTA", COLOR_ALTA), ("MEDIA", COLOR_MEDIA)):
            self.tabla_historial.tag_configure(sev, foreground=color)
        self.tabla_historial.bind("<Double-1>", self._detalle_historial)
        self.filtros_aplicados = {c: v.get() for c, v in self.filtros.items()}
        self._actualizar()

    def _aplicar_filtros(self):
        valores = {c: v.get().strip() for c, v in self.filtros.items()}
        try:
            for clave in ("desde", "hasta"):
                if valores[clave]:
                    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", valores[clave]):
                        raise ValueError()
                    datetime.strptime(valores[clave], "%Y-%m-%d")
        except ValueError:
            messagebox.showerror("Fecha inválida", "Ingrese fechas válidas con formato AAAA-MM-DD.")
            return
        if valores["desde"] and valores["hasta"] and valores["desde"] > valores["hasta"]:
            messagebox.showerror("Rango inválido", "La fecha desde no puede ser posterior a la fecha hasta.")
            return
        self.filtros_aplicados = valores
        self._actualizar()

    def _limpiar_filtros(self):
        for clave, var in self.filtros.items():
            var.set("Todas" if clave == "severidad" else "Todos" if clave == "tipo" else "")
        self._aplicar_filtros()

    def _cargar_historial(self, alertas):
        f = self.filtros_aplicados
        filtradas = [a for a in alertas
            if (f["severidad"] == "Todas" or a["severidad"] == f["severidad"])
            and (f["tipo"] == "Todos" or a["tipo"] == f["tipo"])
            and (not f["desde"] or a["fecha"][:10] >= f["desde"])
            and (not f["hasta"] or a["fecha"][:10] <= f["hasta"])
            and (not f["ip"] or f["ip"].lower() in a["origen"].lower() or f["ip"].lower() in a["destino"].lower())]
        clave, descendente = self.orden_historial
        filtradas.sort(key=lambda a: a[clave], reverse=descendente)
        seleccion = self.tabla_historial.selection()
        self.tabla_historial.delete(*self.tabla_historial.get_children())
        self.historial_por_id = {str(a["id"]): a for a in filtradas}
        for a in filtradas:
            self.tabla_historial.insert("", "end", iid=str(a["id"]),
                values=tuple(a[c] for c in ("id", "fecha", "severidad", "tipo", "origen", "destino")), tags=(a["severidad"],))
        if seleccion and seleccion[0] in self.historial_por_id:
            self.tabla_historial.selection_set(seleccion[0])
        self.contador_alertas.configure(text=f"Mostrando {len(filtradas)} alertas")
        self.vacio_alertas.configure(text="" if filtradas else "No se encontraron alertas con los filtros aplicados")

    def _ordenar_historial(self, columna):
        anterior, descendente = self.orden_historial
        self.orden_historial = (columna, not descendente if anterior == columna else False)
        self._actualizar()

    def _ventana_texto(self, titulo, texto, rojo=False):
        ventana = tk.Toplevel(self)
        ventana.title(titulo)
        ventana.geometry("760x450")
        ventana.configure(bg=COLOR_PANEL)
        ventana.transient(self)
        tk.Label(ventana, text=titulo, font=FUENTE_TITULO, bg=COLOR_PANEL,
                 fg=COLOR_CRITICA if rojo else COLOR_ACENTO).pack(anchor="w", padx=20, pady=16)
        marco = tk.Frame(ventana, bg=COLOR_PANEL)
        marco.pack(fill="both", expand=True, padx=20)
        texto_widget = tk.Text(marco, wrap="word", bg=COLOR_FONDO, fg=COLOR_TEXTO, font=FUENTE_TABLA, relief="flat")
        scroll = ttk.Scrollbar(marco, command=texto_widget.yview)
        texto_widget.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        texto_widget.pack(fill="both", expand=True)
        texto_widget.insert("1.0", texto)
        if rojo:
            texto_widget.tag_configure("alteradas", foreground=COLOR_CRITICA)
            texto_widget.tag_add("alteradas", "4.0", "end")
        texto_widget.configure(state="disabled")
        tk.Button(ventana, text="Cerrar", command=ventana.destroy, bg=COLOR_BOTON, fg=COLOR_TEXTO).pack(pady=12)
        return ventana

    def _detalle_historial(self, evento=None):
        seleccion = self.tabla_historial.selection()
        if not seleccion:
            return
        a = self.historial_por_id[seleccion[0]]
        campos = [("ID", "id"), ("Fecha y hora", "fecha"), ("Severidad", "severidad"),
                  ("Tipo de ataque", "tipo"), ("Origen", "origen"), ("Destino", "destino"),
                  ("Detalle", "detalle"), ("Hash de integridad (HMAC-SHA256)", "hash_integridad")]
        self._ventana_texto("Detalle de alerta", "\n\n".join(f"{titulo}: {a[clave]}" for titulo, clave in campos))

    def _verificar_integridad(self):
        try:
            r = self.db.verificar_integridad()
            rotas = r.get("cadena_rota", [])
            texto = f"Total revisado: {r['total']}\nÍntegras: {r['integras']}\nAlteradas: {len(r['alteradas'])}\nCadena rota: {len(rotas)}\n"
            if r["alteradas"]:
                texto += "IDs alteradas: " + ", ".join(map(str, r["alteradas"])) + "\n"
            if rotas:
                texto += "Falta o se alteró un registro antes de los IDs: " + ", ".join(map(str, rotas)) + "\n"
            if not r["alteradas"] and not rotas:
                texto += "Todas las alertas conservan su integridad y la cadena está completa."
            self._ventana_texto("Verificación de integridad", texto, bool(r["alteradas"] or rotas))
        except Exception as exc:
            messagebox.showerror("Error de verificación", self._mensaje_error(exc))

    def _aviso_critico(self, alerta):
        self.bell()
        ventana = tk.Toplevel(self)
        ventana.title("Nueva alerta CRÍTICA")
        ventana.geometry("520x270")
        ventana.configure(bg=COLOR_PANEL)
        ventana.transient(self)
        tk.Label(ventana, text="🚨 Nueva alerta CRÍTICA", font=FUENTE_TITULO,
                 fg=COLOR_CRITICA, bg=COLOR_PANEL).pack(pady=16)
        texto = f"{alerta['tipo']}\nOrigen: {alerta['origen']}\nDestino: {alerta['destino']}\nFecha y hora: {alerta['fecha']}"
        tk.Label(ventana, text=texto, wraplength=470, justify="left", bg=COLOR_PANEL,
                 fg=COLOR_TEXTO, font=FUENTE_SUB).pack(padx=20)
        tk.Button(ventana, text="Cerrar", command=ventana.destroy, bg=COLOR_BOTON, fg=COLOR_TEXTO).pack(pady=16)

    def _mostrar_perfil(self):
        self._activar_menu("_mostrar_perfil")
        self._limpiar_contenido()
        tk.Label(self.contenido, text="Mi perfil", font=FUENTE_TITULO,
                 bg=COLOR_FONDO, fg=COLOR_TEXTO).pack(anchor="w", padx=20, pady=16)
        try:
            perfil = self.db.obtener_perfil()
        except Exception as exc:
            messagebox.showerror("Error de perfil", self._mensaje_error(exc))
            return
        panel = tk.Frame(self.contenido, bg=COLOR_PANEL)
        panel.pack(fill="x", padx=20)
        for titulo, clave in (("Usuario", "usuario"), ("Nombre", "nombre"), ("Rol", "rol"), ("Fecha de creación", "fecha_creacion")):
            tk.Label(panel, text=f"{titulo}: {perfil[clave]}", bg=COLOR_PANEL, fg=COLOR_TEXTO,
                     font=FUENTE_SUB).pack(anchor="w", padx=24, pady=6)
        self.passwords_perfil = []
        for titulo in ("Contraseña actual", "Nueva contraseña", "Confirmación de nueva contraseña"):
            tk.Label(panel, text=titulo, bg=COLOR_PANEL, fg=COLOR_TEXTO).pack(anchor="w", padx=24, pady=(8, 2))
            entrada = tk.Entry(panel, show="•", width=45, bg="#0b1220", fg=COLOR_TEXTO, insertbackground=COLOR_TEXTO)
            entrada.pack(anchor="w", padx=24, ipady=5)
            self.passwords_perfil.append(entrada)
        tk.Label(panel, text="Mínimo 8 caracteres, una letra y un número.", bg=COLOR_PANEL, fg=COLOR_TEXTO_SUAVE).pack(anchor="w", padx=24, pady=8)
        tk.Button(panel, text="Cambiar contraseña", command=self._cambiar_password,
                  bg=COLOR_ACENTO, fg=COLOR_FONDO, relief="flat").pack(anchor="w", padx=24, pady=(4, 20), ipady=6)

    def _cambiar_password(self):
        try:
            self.db.cambiar_password(*(entrada.get() for entrada in self.passwords_perfil))
            for entrada in self.passwords_perfil:
                entrada.delete(0, tk.END)
            messagebox.showinfo("Contraseña actualizada", "Su contraseña fue cambiada correctamente.")
        except Exception as exc:
            messagebox.showerror("Error al cambiar contraseña", self._mensaje_error(exc))

    def _mostrar_auditoria(self):
        if self.rol_actual != "ADMINISTRADOR":
            messagebox.showerror("Acceso denegado", "Solo los administradores pueden consultar la auditoría.")
            return
        self._activar_menu("_mostrar_auditoria")
        self._limpiar_contenido()
        tk.Label(self.contenido, text="Auditoría", font=FUENTE_TITULO,
                 bg=COLOR_FONDO, fg=COLOR_TEXTO).pack(anchor="w", padx=20, pady=16)
        barra = tk.Frame(self.contenido, bg=COLOR_PANEL)
        barra.pack(fill="x", padx=16, pady=8)
        tk.Label(barra, text="Acción", bg=COLOR_PANEL, fg=COLOR_TEXTO).pack(side="left", padx=8)
        self.accion_auditoria = ttk.Combobox(barra, values=["Todas", *ACCIONES_AUDITORIA], state="readonly", width=30)
        self.accion_auditoria.set("Todas")
        self.accion_auditoria.pack(side="left", padx=8, pady=8)
        tk.Label(barra, text="Usuario (coincidencia parcial)", bg=COLOR_PANEL, fg=COLOR_TEXTO).pack(side="left", padx=8)
        self.usuario_auditoria = tk.Entry(barra, bg="#0b1220", fg=COLOR_TEXTO, insertbackground=COLOR_TEXTO)
        self.usuario_auditoria.pack(side="left", padx=8)
        tk.Button(barra, text="Actualizar", command=self._cargar_auditoria, bg=COLOR_BOTON, fg=COLOR_TEXTO).pack(side="left", padx=8)
        self.estado_auditoria = tk.Label(self.contenido, text="", bg=COLOR_FONDO, fg=COLOR_TEXTO_SUAVE)
        self.estado_auditoria.pack()
        self.tabla_auditoria = self._tabla_historial(self.contenido,
            ("fecha_hora", "usuario", "accion", "detalle"), ("Fecha y hora", "Usuario", "Acción", "Detalle"), (210, 150, 240, 500))
        self._cargar_auditoria()

    def _cargar_auditoria(self):
        try:
            accion = self.accion_auditoria.get()
            filas = self.db.leer_auditoria("" if accion == "Todas" else accion, self.usuario_auditoria.get().strip())
            self.tabla_auditoria.delete(*self.tabla_auditoria.get_children())
            for fila in filas:
                self.tabla_auditoria.insert("", "end", values=tuple(fila[c] for c in ("fecha_hora", "usuario", "accion", "detalle")))
            self.estado_auditoria.configure(text=f"Mostrando {len(filas)} eventos" if filas else "No se encontraron eventos con los filtros aplicados")
        except Exception as exc:
            messagebox.showerror("Error de auditoría", self._mensaje_error(exc))

if __name__ == "__main__":

    app = ConsolaNIDS()

    app.mainloop()
