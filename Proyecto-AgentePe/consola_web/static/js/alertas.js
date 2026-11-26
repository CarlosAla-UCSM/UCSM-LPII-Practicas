"use strict";

(() => {
  const A = window.Agente;
  const formulario = document.getElementById("form-filtros");
  const aviso = document.getElementById("aviso-filtros");
  const cuerpoTabla = document.getElementById("cuerpo-historial");
  const contador = document.getElementById("contador");
  const consultaActual = new URLSearchParams(window.location.search);
  const PESO = { MEDIA: 0, ALTA: 1, CRITICA: 2 };
  let orden = { campo: "id", descendente: true };
  let alertas = [];
  let total = 0;
  let cargado = false;

  A.parametrosConsulta = () => {
    const parametros = new URLSearchParams();
    ["severidad", "tipo", "desde", "hasta", "ip"].forEach((clave) => {
      const valor = consultaActual.get(clave);
      if (valor) parametros.set(clave, valor);
    });
    return parametros;
  };

  const mostrarAviso = (texto, campo) => {
    formulario.querySelectorAll(".control").forEach((c) => c.classList.remove("invalido"));
    if (!texto) { aviso.hidden = true; return; }
    aviso.querySelector(".aviso-texto").textContent = texto;
    aviso.hidden = false;
    if (campo) formulario.querySelector(`[name="${campo}"]`)?.classList.add("invalido");
  };

  formulario.addEventListener("submit", (evento) => {
    const desde = formulario.desde.value.trim();
    const hasta = formulario.hasta.value.trim();
    const patron = /^\d{4}-\d{2}-\d{2}$/;
    const valida = (v) => !v || (patron.test(v) && !Number.isNaN(Date.parse(`${v}T00:00:00`)));
    const rechazar = (texto, campo) => {
      evento.preventDefault();
      mostrarAviso(texto, campo);
      rechazoLocal = true;
      filtrosInvalidos = true;
      pintar();
    };
    if (formulario.desde.validity.badInput || !valida(desde)) {
      rechazar("Fecha inválida. Ingrese fechas válidas con formato AAAA-MM-DD.", "desde");
      return;
    }
    if (formulario.hasta.validity.badInput || !valida(hasta)) {
      rechazar("Fecha inválida. Ingrese fechas válidas con formato AAAA-MM-DD.", "hasta");
      return;
    }
    if (desde && hasta && desde > hasta) {
      rechazar("Rango inválido. La fecha desde no puede ser posterior a la fecha hasta.", "desde");
    }
  });
  formulario.querySelectorAll('input[name="severidad"], select[name="tipo"]').forEach((campo) => {
    campo.addEventListener("change", () => formulario.requestSubmit());
  });

  const comparar = (a, b) => {
    const { campo, descendente } = orden;
    let x = a[campo];
    let y = b[campo];
    if (campo === "severidad") { x = PESO[x] ?? -1; y = PESO[y] ?? -1; }
    if (typeof x === "string") { x = x.toLowerCase(); y = String(y).toLowerCase(); }
    const resultado = x < y ? -1 : x > y ? 1 : 0;
    return descendente ? -resultado : resultado;
  };

  const marcarOrden = () => {
    document.querySelectorAll("#tabla-historial th").forEach((th) => {
      const boton = th.querySelector("button");
      const activo = boton.dataset.orden === orden.campo;
      th.setAttribute("aria-sort", activo ? (orden.descendente ? "descending" : "ascending") : "none");
      boton.querySelector("svg")?.remove();
      if (activo) boton.append(A.icono(orden.descendente ? "arrow-down" : "arrow-up"));
    });
  };

  let filtrosInvalidos = false;
  let rechazoLocal = false;
  formulario.addEventListener("input", () => {
    if (!rechazoLocal) return;
    rechazoLocal = false;
    filtrosInvalidos = false;
    mostrarAviso("");
    pintar();
  });

  const pintar = () => {
    const filas = filtrosInvalidos ? [] : [...alertas].sort(comparar);
    if (filtrosInvalidos) contador.textContent = "Filtros con errores";
    else contador.textContent = cargado ? `Mostrando ${filas.length} de ${total} alertas` : "Cargando alertas";
    if (!filas.length) {
      const fila = A.el("tr");
      const celda = A.el("td", "celda-vacia");
      celda.colSpan = 6;
      const vacio = A.el("div", "vacio");
      const hayFiltros = A.parametrosConsulta().toString() !== "";
      let texto = hayFiltros ? "No se encontraron alertas con los filtros aplicados." : "Todavía no hay alertas registradas.";
      if (filtrosInvalidos) texto = "Corrija los filtros para ver las alertas.";
      else if (!cargado) texto = "Cargando alertas...";
      vacio.append(A.icono("file-search"), A.el("p", null, texto));
      if (hayFiltros && (cargado || filtrosInvalidos)) {
        const limpiar = A.el("a", "boton secundario compacto");
        limpiar.href = "/alertas";
        limpiar.append(A.icono("x"), A.el("span", null, "Limpiar filtros"));
        vacio.append(limpiar);
      }
      celda.append(vacio);
      fila.append(celda);
      cuerpoTabla.replaceChildren(fila);
      return;
    }
    cuerpoTabla.replaceChildren(...filas.map((a) => {
      const fila = A.el("tr", `interactiva${a.error_cifrado ? " error-cifrado" : ""}`);
      fila.tabIndex = 0;
      fila.dataset.id = a.id;
      const sev = A.el("td");
      sev.append(A.severidad(a.severidad));
      fila.append(sev, A.el("td", null, String(a.id)), A.el("td", null, a.fecha), A.el("td", null, a.tipo),
        A.el("td", "mono", a.origen), A.el("td", "mono", a.destino));
      return fila;
    }));
  };

  document.querySelectorAll("#tabla-historial th button").forEach((boton) => {
    boton.addEventListener("click", () => {
      const campo = boton.dataset.orden;
      orden = { campo, descendente: orden.campo === campo ? !orden.descendente : false };
      marcarOrden();
      pintar();
    });
  });

  cuerpoTabla.addEventListener("click", (e) => {
    const fila = e.target.closest("tr[data-id]");
    if (fila) A.verAlerta(fila.dataset.id);
  });
  cuerpoTabla.addEventListener("keydown", (e) => {
    const fila = e.target.closest("tr[data-id]");
    if (fila && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); A.verAlerta(fila.dataset.id); }
  });

  document.addEventListener("agente:datos", (evento) => {
    const datos = evento.detail;
    if (!datos.ok) {
      if (datos.campo) {
        mostrarAviso(datos.error, datos.campo);
        filtrosInvalidos = true;
        pintar();
      }
      return;
    }
    if (!datos.alertas) return;
    filtrosInvalidos = rechazoLocal;
    alertas = datos.alertas;
    total = datos.total;
    cargado = true;
    pintar();
  });

  document.getElementById("boton-exportar").addEventListener("click", async (evento) => {
    const boton = evento.currentTarget;
    boton.disabled = true;
    try {
      const respuesta = await fetch("/alertas/exportar", {
        method: "POST", headers: { "X-CSRF-Token": A.csrf }, credentials: "same-origin",
      });
      if (!respuesta.ok) {
        let error = "No se pudo completar la exportación.";
        try { error = (await respuesta.json()).error || error; } catch (e) { /* respuesta sin JSON */ }
        A.mensaje({ titulo: "Error al exportar", texto: error, tono: "critica", icono: "circle-alert" });
        return;
      }
      const cantidad = respuesta.headers.get("X-Cantidad") || "0";
      const disposicion = respuesta.headers.get("Content-Disposition") || "";
      const nombre = (disposicion.match(/filename="?([^";]+)"?/) || [])[1] || "alertas_agente_pe.csv";
      const enlace = document.createElement("a");
      enlace.href = URL.createObjectURL(await respuesta.blob());
      enlace.download = nombre;
      document.body.append(enlace);
      enlace.click();
      enlace.remove();
      setTimeout(() => URL.revokeObjectURL(enlace.href), 5000);
      A.aviso({ titulo: "Exportación completada", mensaje: `Se exportaron ${cantidad} alertas al archivo ${nombre}.`, duracion: 7000 });
    } catch (error) {
      A.mensaje({ titulo: "Error al exportar", texto: "No se pudo comunicar con la consola.", tono: "critica", icono: "circle-alert" });
    } finally {
      boton.disabled = false;
    }
  });

  document.getElementById("boton-integridad").addEventListener("click", async (evento) => {
    const boton = evento.currentTarget;
    boton.disabled = true;
    const r = await A.api("/api/integridad", { metodo: "POST", datos: {} });
    boton.disabled = false;
    if (!r.ok) {
      A.mensaje({ titulo: "Error de verificación", texto: r.error, tono: "critica", icono: "circle-alert" });
      return;
    }
    const rotas = r.cadena_rota || [];
    const extra = A.el("div");
    extra.append(A.cifras([["Revisadas", r.total, ""], ["Íntegras", r.integras, "verde"],
      ["Alteradas", r.alteradas.length, r.alteradas.length ? "rojo" : ""], ["Cadena rota", rotas.length, rotas.length ? "rojo" : ""]]));
    if (r.alteradas.length) extra.append(A.avisoLista(`IDs alteradas: ${r.alteradas.join(", ")}`));
    if (rotas.length) extra.append(A.avisoLista(`Falta o se alteró un registro antes de los IDs: ${rotas.join(", ")}`));
    if (r.sin_cadena) extra.append(A.avisoLista(`${r.sin_cadena} alertas anteriores a la versión 2.3 no tienen cadena; solo se verifica su firma.`, "media"));
    if (!r.total) {
      A.mensaje({ titulo: "No hay alertas para verificar", texto: "La base de datos todavía no tiene alertas registradas.", tono: "media", icono: "info", extra });
    } else if (r.alteradas.length || rotas.length) {
      A.mensaje({ titulo: "Se detectaron alertas alteradas o eliminadas", texto: "La firma HMAC-SHA256 o la cadena de registros no coincide. Alguien pudo modificar o borrar alertas directamente en la base de datos.", tono: "critica", icono: "shield-alert", extra });
    } else {
      A.mensaje({ titulo: "Todas las alertas conservan su integridad", texto: "Las firmas HMAC-SHA256 coinciden y la cadena de registros está completa.", tono: "ok", icono: "shield-check", extra });
    }
  });

  marcarOrden();
  pintar();
})();
