"use strict";

(() => {
  const A = window.Agente;
  const estilo = getComputedStyle(document.documentElement);
  const color = (nombre) => estilo.getPropertyValue(nombre).trim();
  const COLORES = { CRITICA: color("--critica"), ALTA: color("--alta"), MEDIA: color("--media") };
  const PANEL = color("--panel");
  const ORDEN = ["MEDIA", "ALTA", "CRITICA"];
  const NOMBRES = { CRITICA: "Crítica", ALTA: "Alta", MEDIA: "Media" };
  const reducido = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  let datos = JSON.parse(document.getElementById("datos-panel").textContent);
  let seleccionada = null;

  Chart.defaults.font.family = '"Fira Sans", "Segoe UI", sans-serif';
  Chart.defaults.font.size = 12;
  Chart.defaults.color = color("--texto-suave");
  if (reducido) Chart.defaults.animation = false;
  else Chart.defaults.animation.duration = 300;

  const tooltipBase = {
    backgroundColor: color("--panel-2"),
    borderColor: color("--borde-fuerte"),
    borderWidth: 1,
    titleColor: color("--texto"),
    bodyColor: color("--texto-2"),
    padding: 10,
    cornerRadius: 8,
    boxPadding: 6,
    usePointStyle: true,
    titleFont: { weight: "500" },
  };

  // ---------------------------------------------------------- actividad (columnas apiladas)

  const superior = (ctx) => {
    const i = ctx.dataIndex;
    for (let d = ORDEN.length - 1; d >= 0; d -= 1) {
      if (datos.actividad.series[ORDEN[d]][i] > 0) return d;
    }
    return -1;
  };

  const actividad = new Chart(document.getElementById("grafico-actividad"), {
    type: "bar",
    data: {
      labels: datos.actividad.etiquetas,
      datasets: ORDEN.map((sev) => ({
        label: NOMBRES[sev],
        data: datos.actividad.series[sev],
        backgroundColor: COLORES[sev],
        hoverBackgroundColor: COLORES[sev],
        borderColor: PANEL,
        borderWidth: (ctx) => (superior(ctx) === ctx.datasetIndex ? 0 : { top: 2 }),
        borderSkipped: "bottom",
        borderRadius: (ctx) => (superior(ctx) === ctx.datasetIndex ? { topLeft: 4, topRight: 4 } : 0),
        maxBarThickness: 24,
        categoryPercentage: 0.7,
        barPercentage: 0.9,
        stack: "severidad",
      })),
    },
    options: {
      maintainAspectRatio: false,
      animations: { numbers: { type: "number", properties: ["x", "y", "base", "width", "height"] } },
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: { display: false },
        tooltip: {
          ...tooltipBase,
          itemSort: (a, b) => b.datasetIndex - a.datasetIndex,
          callbacks: {
            title: (items) => datos.actividad.rangos[items[0].dataIndex],
            label: (item) => `${item.parsed.y}  ${item.dataset.label}`,
            footer: (items) => `${items.reduce((s, it) => s + it.parsed.y, 0)}  Total`,
          },
          footerColor: color("--texto"),
          footerFont: { weight: "500" },
        },
      },
      scales: {
        x: { stacked: true, grid: { display: false }, border: { color: color("--borde-fuerte") },
             ticks: { autoSkip: false, maxRotation: 0, callback: (v, i) => (i % 3 === 0 ? datos.actividad.etiquetas[i] : "") } },
        y: { stacked: true, beginAtZero: true, suggestedMax: 4, border: { display: false },
             grid: { color: color("--borde") }, ticks: { precision: 0, maxTicksLimit: 5 } },
      },
    },
  });

  // ---------------------------------------------------------- tipos (barras horizontales ordenadas)

  const etiquetaValor = {
    id: "etiquetaValor",
    afterDatasetsDraw(grafico) {
      const { ctx } = grafico;
      const meta = grafico.getDatasetMeta(0);
      ctx.save();
      ctx.fillStyle = color("--texto");
      ctx.font = '500 12px "Fira Sans", "Segoe UI", sans-serif';
      ctx.textBaseline = "middle";
      meta.data.forEach((barra, i) => {
        const valor = grafico.data.datasets[0].data[i];
        ctx.fillText(String(valor), barra.x + 8, barra.y);
      });
      ctx.restore();
    },
  };

  const partir = (texto) => {
    if (texto.length <= 20) return texto;
    const palabras = texto.split(" ");
    const lineas = [""];
    palabras.forEach((p) => {
      const actual = lineas[lineas.length - 1];
      if ((actual + " " + p).trim().length > 20) lineas.push(p);
      else lineas[lineas.length - 1] = (actual + " " + p).trim();
    });
    return lineas;
  };

  const lienzoTipos = document.getElementById("grafico-tipos");
  const ajustarAltoTipos = () => {
    lienzoTipos.parentElement.style.height = `${Math.max(210, datos.tipos.length * 28 + 16)}px`;
  };
  ajustarAltoTipos();

  const tipos = new Chart(lienzoTipos, {
    type: "bar",
    data: {
      labels: datos.tipos.map((t) => partir(t.tipo)),
      datasets: [{
        data: datos.tipos.map((t) => t.total),
        backgroundColor: datos.tipos.map((t) => COLORES[t.severidad]),
        hoverBackgroundColor: datos.tipos.map((t) => COLORES[t.severidad]),
        borderRadius: 4,
        borderSkipped: "start",
        maxBarThickness: 22,
        categoryPercentage: 0.8,
        barPercentage: 0.75,
      }],
    },
    options: {
      indexAxis: "y",
      maintainAspectRatio: false,
      layout: { padding: { right: 34 } },
      plugins: {
        legend: { display: false },
        tooltip: {
          ...tooltipBase,
          callbacks: {
            title: (items) => datos.tipos[items[0].dataIndex].tipo,
            label: (item) => {
              const total = datos.tipos.reduce((s, t) => s + t.total, 0) || 1;
              const tipo = datos.tipos[item.dataIndex];
              return `${tipo.total} alertas (${Math.round((tipo.total / total) * 100)} %), severidad ${NOMBRES[tipo.severidad].toLowerCase()}`;
            },
          },
        },
      },
      scales: {
        x: { display: false, beginAtZero: true },
        y: { grid: { display: false }, border: { color: color("--borde-fuerte") },
             ticks: { color: color("--texto-2"), font: { size: 12 }, autoSkip: false } },
      },
    },
    plugins: [etiquetaValor],
  });

  const tablaTipos = () => {
    const cuerpoTabla = document.querySelector("#tabla-tipos tbody");
    cuerpoTabla.replaceChildren(...datos.tipos.map((t) => {
      const fila = A.el("tr");
      fila.append(A.el("th", null, t.tipo), A.el("td", null, String(t.total)), A.el("td", null, NOMBRES[t.severidad]));
      return fila;
    }));
  };

  // ---------------------------------------------------------- tabla y detalle

  const detalle = document.getElementById("detalle");
  const botonAbrir = document.getElementById("detalle-abrir");

  const pintarDetalle = (alerta) => {
    if (!alerta) {
      botonAbrir.hidden = true;
      const vacio = A.el("div", "vacio");
      vacio.append(A.icono("file-search"), A.el("p", null, "Seleccione una alerta de la tabla para ver su detalle."));
      detalle.replaceChildren(vacio);
      return;
    }
    botonAbrir.hidden = false;
    botonAbrir.onclick = () => A.verAlerta(alerta.id);
    const fila = A.el("div");
    fila.append(A.severidad(alerta.severidad), A.el("span", "nota mono", `  #${alerta.id}`));
    const lista = A.el("dl", "lista-datos");
    [["Fecha y hora", alerta.fecha, false], ["Origen", alerta.origen, true], ["Destino", alerta.destino, true], ["Detalle", alerta.detalle, false]]
      .forEach(([titulo, valor, mono], i) => {
        lista.append(A.el("dt", null, titulo), A.el("dd", `${mono ? "mono" : ""}${alerta.error_cifrado && i ? " error" : ""}`, valor));
      });
    detalle.replaceChildren(fila, A.el("h3", null, alerta.tipo), lista);
  };

  const cuerpoTabla = document.getElementById("tabla-recientes");
  const pintarTabla = () => {
    if (!datos.recientes.length) {
      const fila = A.el("tr");
      const celda = A.el("td", "celda-vacia");
      celda.colSpan = 5;
      const vacio = A.el("div", "vacio");
      vacio.append(A.icono("file-search"), A.el("p", null, "Todavía no hay alertas registradas."));
      celda.append(vacio);
      fila.append(celda);
      cuerpoTabla.replaceChildren(fila);
      return;
    }
    cuerpoTabla.replaceChildren(...datos.recientes.map((a) => {
      const fila = A.el("tr", `interactiva${a.id === seleccionada ? " seleccionada" : ""}${a.error_cifrado ? " error-cifrado" : ""}`);
      fila.tabIndex = 0;
      fila.dataset.id = a.id;
      const sev = A.el("td");
      sev.append(A.severidad(a.severidad));
      fila.append(sev, A.el("td", null, a.fecha.slice(11)), A.el("td", null, a.tipo), A.el("td", "mono", a.origen), A.el("td", "mono", a.destino));
      return fila;
    }));
  };

  const elegir = (fila) => {
    if (!fila) return;
    seleccionada = Number(fila.dataset.id);
    cuerpoTabla.querySelectorAll("tr").forEach((tr) => tr.classList.toggle("seleccionada", tr === fila));
    pintarDetalle(datos.recientes.find((a) => a.id === seleccionada));
  };
  cuerpoTabla.addEventListener("click", (e) => elegir(e.target.closest("tr[data-id]")));
  cuerpoTabla.addEventListener("dblclick", (e) => {
    const fila = e.target.closest("tr[data-id]");
    if (fila) A.verAlerta(fila.dataset.id);
  });
  cuerpoTabla.addEventListener("keydown", (e) => {
    const fila = e.target.closest("tr[data-id]");
    if (fila && e.key === "Enter") A.verAlerta(fila.dataset.id);
    if (fila && e.key === " ") { e.preventDefault(); elegir(fila); }
  });

  // ---------------------------------------------------------- actualización periódica

  const pintarResumen = () => {
    Object.entries(datos.kpis).forEach(([clave, kpi]) => {
      document.querySelector(`[data-kpi="${clave}"]`).textContent = kpi.valor;
      document.querySelector(`[data-kpi-pie="${clave}"]`).textContent = kpi.pie;
    });
    const f = datos.franja;
    const franja = document.getElementById("franja");
    franja.className = `franja tono-${f.tono}`;
    franja.querySelector(".marca-icono").replaceChildren(A.icono(f.icono, "icono icono-lg"));
    document.getElementById("franja-titulo").textContent = f.titulo;
    document.getElementById("franja-texto").textContent = f.texto;
    const enlace = document.getElementById("franja-enlace");
    enlace.href = f.enlace;
    enlace.replaceChildren(A.icono("list-filter"), A.el("span", null, f.accion));
  };

  let firma = "";
  document.addEventListener("agente:datos", (evento) => {
    const nuevo = evento.detail;
    if (!nuevo.kpis) return;
    datos = nuevo;
    pintarResumen();
    const actual = JSON.stringify([nuevo.actividad, nuevo.tipos, nuevo.recientes.map((a) => a.id)]);
    if (actual === firma) return;
    firma = actual;
    ORDEN.forEach((sev, i) => { actividad.data.datasets[i].data = datos.actividad.series[sev]; });
    actividad.data.labels = datos.actividad.etiquetas;
    actividad.update("none");
    ajustarAltoTipos();
    tipos.data.labels = datos.tipos.map((t) => partir(t.tipo));
    tipos.data.datasets[0].data = datos.tipos.map((t) => t.total);
    tipos.data.datasets[0].backgroundColor = datos.tipos.map((t) => COLORES[t.severidad]);
    tipos.data.datasets[0].hoverBackgroundColor = datos.tipos.map((t) => COLORES[t.severidad]);
    tipos.update("none");
    tablaTipos();
    pintarTabla();
    if (seleccionada) pintarDetalle(datos.recientes.find((a) => a.id === seleccionada));
  });

  firma = JSON.stringify([datos.actividad, datos.tipos, datos.recientes.map((a) => a.id)]);
  tablaTipos();
  pintarTabla();
})();
