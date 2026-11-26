"use strict";

(() => {
  const NS = "http://www.w3.org/2000/svg";
  const cuerpo = document.body;
  const sprite = cuerpo.dataset.sprite || "/static/img/iconos.svg";
  const meta = document.querySelector('meta[name="csrf-token"]');
  const csrf = meta ? meta.content : "";
  const SEVERIDADES = {
    CRITICA: { nombre: "Crítica", icono: "octagon-alert", tono: "critica" },
    ALTA: { nombre: "Alta", icono: "triangle-alert", tono: "alta" },
    MEDIA: { nombre: "Media", icono: "info", tono: "media" },
  };

  const Agente = (window.Agente = { SEVERIDADES, csrf });

  Agente.el = (etiqueta, clase, texto) => {
    const nodo = document.createElement(etiqueta);
    if (clase) nodo.className = clase;
    if (texto !== undefined && texto !== null) nodo.textContent = texto;
    return nodo;
  };

  Agente.icono = (nombre, clase = "icono") => {
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("class", clase);
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    const uso = document.createElementNS(NS, "use");
    uso.setAttribute("href", `${sprite}#i-${nombre}`);
    svg.append(uso);
    return svg;
  };

  Agente.pildora = (texto, tono, icono) => {
    const nodo = Agente.el("span", `pildora tono-${tono}`);
    if (icono) nodo.append(Agente.icono(icono, "icono icono-xs"));
    nodo.append(document.createTextNode(texto));
    return nodo;
  };

  Agente.severidad = (valor) => {
    const datos = SEVERIDADES[valor];
    return datos ? Agente.pildora(datos.nombre, datos.tono, datos.icono) : Agente.pildora(valor || "—", "neutro");
  };

  Agente.api = async (url, { metodo = "GET", datos = null, sondeo = false } = {}) => {
    const opciones = { method: metodo, headers: { Accept: "application/json" }, credentials: "same-origin" };
    if (sondeo) opciones.headers["X-Agente-Sondeo"] = "1";
    if (datos !== null) {
      opciones.headers["Content-Type"] = "application/json";
      opciones.body = JSON.stringify(datos);
    }
    if (metodo !== "GET") opciones.headers["X-CSRF-Token"] = csrf;
    let respuesta;
    try {
      respuesta = await fetch(url, opciones);
    } catch (error) {
      return { ok: false, red: true, error: "No se pudo comunicar con la consola. Verifique que el servidor siga en ejecución." };
    }
    let contenido = {};
    try { contenido = await respuesta.json(); } catch (error) { contenido = {}; }
    if (respuesta.status === 401) {
      window.location.href = contenido.aviso ? `/ingresar?aviso=${encodeURIComponent(contenido.aviso)}` : "/ingresar";
      return { ok: false, error: "Debe iniciar sesión." };
    }
    return { ...contenido, ok: respuesta.ok && contenido.ok !== false, estado: respuesta.status };
  };

  // ---------------------------------------------------------- avisos flotantes

  const contenedorAvisos = document.getElementById("avisos");
  Agente.aviso = ({ titulo, mensaje, tono = "ok", duracion = 4500, accion = null }) => {
    if (!contenedorAvisos) return null;
    const iconos = { ok: "circle-check", critica: "siren", alta: "triangle-alert", media: "info" };
    const toast = Agente.el("div", `toast tono-${tono}`);
    toast.append(Agente.icono(iconos[tono] || "info"));
    const textos = Agente.el("div");
    if (titulo) textos.append(Agente.el("strong", null, titulo));
    if (mensaje) textos.append(Agente.el("p", null, mensaje));
    if (accion) {
      const boton = Agente.el("button", "boton secundario compacto", accion.texto);
      boton.type = "button";
      boton.addEventListener("click", () => { cerrar(); accion.alPulsar(); });
      textos.append(boton);
    }
    const cerrarBoton = Agente.el("button", "boton-icono");
    cerrarBoton.type = "button";
    cerrarBoton.setAttribute("aria-label", "Cerrar aviso");
    cerrarBoton.append(Agente.icono("x", "icono icono-sm"));
    const cerrar = () => toast.remove();
    cerrarBoton.addEventListener("click", cerrar);
    toast.append(textos, cerrarBoton);
    contenedorAvisos.append(toast);
    while (contenedorAvisos.children.length > 4) contenedorAvisos.firstElementChild.remove();
    if (duracion) setTimeout(cerrar, duracion);
    return toast;
  };

  // ---------------------------------------------------------- ventanas modales

  document.addEventListener("click", (evento) => {
    const cerrar = evento.target.closest("[data-cerrar]");
    if (cerrar) cerrar.closest("dialog")?.close();
    const alternar = evento.target.closest("[data-alternar]");
    if (alternar) {
      const campo = document.getElementById(alternar.dataset.alternar);
      if (campo) {
        const visible = campo.type === "password";
        campo.type = visible ? "text" : "password";
        alternar.setAttribute("aria-label", visible ? "Ocultar contraseña" : "Mostrar contraseña");
        alternar.replaceChildren(Agente.icono(visible ? "eye-off" : "eye"));
      }
    }
  });

  Agente.confirmar = ({ titulo, mensaje, textoOk = "Aceptar", peligro = false, icono = null }) => new Promise((resolver) => {
    const modal = document.getElementById("modal-confirmar");
    if (!modal) { resolver(window.confirm(mensaje)); return; }
    document.getElementById("confirmar-titulo").textContent = titulo;
    document.getElementById("confirmar-mensaje").textContent = mensaje;
    const marca = document.getElementById("confirmar-icono");
    marca.className = `marca-icono${peligro ? " tono-critica" : ""}`;
    marca.replaceChildren(Agente.icono(icono || (peligro ? "trash-2" : "circle-alert"), "icono icono-lg"));
    const aceptar = document.getElementById("confirmar-aceptar");
    aceptar.textContent = textoOk;
    aceptar.className = `boton ${peligro ? "peligro" : "primario"}`;
    const alPulsar = (evento) => {
      const boton = evento.target.closest("[data-valor]");
      if (!boton) return;
      modal.close(boton.dataset.valor);
    };
    modal.addEventListener("click", alPulsar);
    modal.addEventListener("close", () => {
      modal.removeEventListener("click", alPulsar);
      resolver(modal.returnValue === "si");
    }, { once: true });
    modal.returnValue = "";
    modal.showModal();
    aceptar.focus();
  });

  Agente.cifras = (filas) => {
    const cifras = Agente.el("div", "cifras");
    filas.forEach(([titulo, valor, clase]) => {
      const caja = Agente.el("div");
      caja.append(Agente.el("span", null, titulo), Agente.el("strong", clase, String(valor)));
      cifras.append(caja);
    });
    return cifras;
  };

  Agente.avisoLista = (texto, tono = "critica") => {
    const aviso = Agente.el("div", `aviso tono-${tono}`);
    aviso.append(Agente.icono(tono === "critica" ? "circle-alert" : "info"), Agente.el("span", null, texto));
    aviso.style.marginTop = "14px";
    return aviso;
  };

  Agente.mensaje = ({ titulo, texto, tono = "media", icono = "info", extra = null }) => {
    const modal = document.getElementById("modal-mensaje");
    document.getElementById("mensaje-titulo").textContent = titulo;
    document.getElementById("mensaje-texto").textContent = texto || "";
    const marca = document.getElementById("mensaje-icono");
    marca.className = `marca-icono tono-${tono}`;
    marca.replaceChildren(Agente.icono(icono, "icono icono-lg"));
    const contenedor = document.getElementById("mensaje-extra");
    contenedor.replaceChildren();
    if (extra) contenedor.append(extra);
    modal.showModal();
  };

  Agente.verAlerta = async (id) => {
    const resultado = await Agente.api(`/api/alertas/${id}`);
    if (!resultado.ok) {
      Agente.aviso({ titulo: "No se pudo abrir la alerta", mensaje: resultado.error, tono: "critica" });
      return;
    }
    const a = resultado.alerta;
    const sev = SEVERIDADES[a.severidad] || { nombre: a.severidad, tono: "neutro", icono: "info" };
    document.getElementById("alerta-titulo").textContent = a.tipo;
    document.getElementById("alerta-subtitulo").textContent = `Alerta #${a.id} registrada el ${a.fecha}`;
    const marca = document.getElementById("alerta-icono");
    marca.className = `marca-icono tono-${sev.tono}`;
    marca.replaceChildren(Agente.icono(sev.icono, "icono icono-lg"));
    document.getElementById("alerta-severidad").replaceChildren(
      Agente.pildora(`Severidad ${sev.nombre.toLowerCase()}`, sev.tono, sev.icono));
    const lista = document.getElementById("alerta-datos");
    lista.replaceChildren();
    [["Fecha y hora", a.fecha, false], ["Origen", a.origen, true], ["Destino", a.destino, true], ["Detalle", a.detalle, false]]
      .forEach(([titulo, valor, mono], i) => {
        const dd = Agente.el("dd", `${mono ? "mono" : ""}${a.error_cifrado && i ? " error" : ""}`, valor);
        lista.append(Agente.el("dt", null, titulo), dd);
      });
    document.getElementById("alerta-hash").textContent = a.hash_integridad;
    const copiar = document.getElementById("alerta-copiar");
    copiar.replaceChildren(Agente.icono("copy"), Agente.el("span", null, "Copiar hash"));
    copiar.onclick = async () => {
      try {
        await navigator.clipboard.writeText(a.hash_integridad);
      } catch (error) {
        const rango = document.createRange();
        rango.selectNodeContents(document.getElementById("alerta-hash"));
        const seleccion = window.getSelection();
        seleccion.removeAllRanges();
        seleccion.addRange(rango);
        document.execCommand("copy");
      }
      copiar.replaceChildren(Agente.icono("check"), Agente.el("span", null, "Hash copiado"));
    };
    document.getElementById("modal-alerta").showModal();
  };

  // ---------------------------------------------------------- sesión y navegación

  document.addEventListener("click", async (evento) => {
    if (evento.target.closest('[data-accion="menu"]')) {
      cuerpo.classList.toggle("menu-abierto");
      return;
    }
    if (cuerpo.classList.contains("menu-abierto") && !evento.target.closest(".lateral")) {
      cuerpo.classList.remove("menu-abierto");
    }
    if (evento.target.closest('[data-accion="cerrar-sesion"]')) {
      cuerpo.classList.remove("menu-abierto");
      const confirmado = await Agente.confirmar({
        titulo: "Cerrar sesión", mensaje: "¿Desea cerrar la sesión actual?", textoOk: "Cerrar sesión", icono: "log-out",
      });
      if (confirmado) document.getElementById("form-salir").submit();
    }
  });
  document.addEventListener("keydown", (evento) => {
    if (evento.key === "Escape") cuerpo.classList.remove("menu-abierto");
  });

  const etiquetarTabla = (tabla) => {
    const titulos = [...tabla.querySelectorAll("thead th")].map((th) => th.textContent.trim());
    tabla.querySelectorAll("tbody tr").forEach((fila) => {
      [...fila.children].forEach((celda, i) => {
        if (celda.colSpan === 1 && titulos[i] && celda.dataset.etiqueta !== titulos[i]) celda.dataset.etiqueta = titulos[i];
      });
    });
  };
  document.querySelectorAll("table.tabla").forEach((tabla) => {
    etiquetarTabla(tabla);
    if (tabla.tBodies[0]) new MutationObserver(() => etiquetarTabla(tabla)).observe(tabla.tBodies[0], { childList: true });
  });

  document.querySelectorAll("[data-autoenviar]").forEach((campo) => {
    campo.addEventListener("change", () => campo.form.submit());
  });

  // ---------------------------------------------------------- reloj, estado y avisos críticos

  const reloj = document.getElementById("reloj");
  const pad = (n) => String(n).padStart(2, "0");
  const actualizarReloj = () => {
    if (!reloj) return;
    const ahora = new Date();
    reloj.textContent = `${pad(ahora.getDate())}/${pad(ahora.getMonth() + 1)}/${ahora.getFullYear()}  ${pad(ahora.getHours())}:${pad(ahora.getMinutes())}:${pad(ahora.getSeconds())}`;
    if (ultimaLectura && enLinea) {
      const segundos = Math.round((Date.now() - ultimaLectura) / 1000);
      actualizado.textContent = segundos < 60 ? `Actualizado hace ${segundos} s` : `Actualizado a las ${horaLectura}`;
    }
  };

  const actualizado = document.getElementById("actualizado");
  const estadoConexion = document.getElementById("estado-conexion");
  let ultimaLectura = null;
  let horaLectura = "";
  let enLinea = true;

  const marcarConexion = (conectado, red = false) => {
    if (!estadoConexion) return;
    estadoConexion.classList.toggle("desconectado", !conectado);
    let texto = "En línea";
    if (!conectado) texto = red ? "Sin conexión con la consola" : "Sin conexión con PostgreSQL";
    estadoConexion.querySelector(".texto").textContent = texto;
    enLinea = conectado;
    if (!conectado && actualizado) {
      actualizado.textContent = horaLectura ? `Última lectura a las ${horaLectura}; reintentando` : "Reintentando cada 3 s";
    }
  };

  const leerUltimo = () => {
    let guardado = null;
    try { guardado = sessionStorage.getItem("agente.ultimoId"); } catch (error) { guardado = null; }
    const inicial = Number(cuerpo.dataset.ultimoId || 0);
    return guardado !== null ? Math.max(Number(guardado), 0) : inicial;
  };
  const guardarUltimo = (valor) => {
    try { sessionStorage.setItem("agente.ultimoId", String(valor)); } catch (error) { /* sin almacenamiento */ }
  };

  if (cuerpo.dataset.pagina === "login") {
    try { sessionStorage.removeItem("agente.ultimoId"); } catch (error) { /* sin almacenamiento */ }
  }

  let ultimoId = leerUltimo();
  Agente.parametrosConsulta = () => new URLSearchParams();

  const avisarCritica = (alerta) => {
    Agente.aviso({
      titulo: "Nueva alerta crítica",
      mensaje: `${alerta.tipo} desde ${alerta.origen} hacia ${alerta.destino}, a las ${alerta.fecha.slice(11)}.`,
      tono: "critica",
      duracion: 0,
      accion: { texto: "Ver detalle", alPulsar: () => Agente.verAlerta(alerta.id) },
    });
    try {
      const contexto = new (window.AudioContext || window.webkitAudioContext)();
      const oscilador = contexto.createOscillator();
      const ganancia = contexto.createGain();
      oscilador.frequency.value = 880;
      ganancia.gain.value = 0.05;
      oscilador.connect(ganancia).connect(contexto.destination);
      oscilador.start();
      oscilador.stop(contexto.currentTime + 0.18);
    } catch (error) { /* sin sonido */ }
  };

  const consultar = async () => {
    const fuente = cuerpo.dataset.fuente;
    if (!fuente) return;
    const parametros = Agente.parametrosConsulta();
    parametros.set(fuente.includes("/api/alertas") ? "ultimo" : "desde", String(ultimoId));
    const resultado = await Agente.api(`${fuente}?${parametros.toString()}`, { sondeo: true });
    if (!resultado.ok) {
      if (resultado.estado === 400 && resultado.campo) {
        marcarConexion(true);
        ultimaLectura = Date.now();
        horaLectura = new Date().toLocaleTimeString("es-PE", { hour12: false });
        document.dispatchEvent(new CustomEvent("agente:datos", { detail: resultado }));
        return;
      }
      marcarConexion(false, Boolean(resultado.red));
      return;
    }
    marcarConexion(true);
    ultimaLectura = Date.now();
    horaLectura = resultado.actualizado;
    (resultado.nuevas_criticas || []).forEach(avisarCritica);
    ultimoId = Math.max(ultimoId, resultado.ultimo_id || 0);
    guardarUltimo(ultimoId);
    document.dispatchEvent(new CustomEvent("agente:datos", { detail: resultado }));
  };

  if (cuerpo.dataset.fuente) {
    actualizarReloj();
    setInterval(actualizarReloj, 1000);
    document.addEventListener("DOMContentLoaded", () => {
      consultar();
      setInterval(consultar, 3000);
    });
  }
  Agente.consultar = consultar;
})();
