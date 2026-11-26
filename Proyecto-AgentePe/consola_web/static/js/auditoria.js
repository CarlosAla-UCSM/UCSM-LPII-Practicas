"use strict";

(() => {
  const A = window.Agente;
  const boton = document.getElementById("boton-verificar-auditoria");
  if (!boton) return;
  boton.addEventListener("click", async () => {
    boton.disabled = true;
    const r = await A.api("/api/auditoria/verificar", { metodo: "POST", datos: {} });
    boton.disabled = false;
    if (!r.ok) {
      A.mensaje({ titulo: "Error de verificación", texto: r.error, tono: "critica", icono: "circle-alert" });
      return;
    }
    const rotas = r.cadena_rota;
    const extra = A.el("div");
    extra.append(A.cifras([["Revisados", r.total, ""], ["Sin cadena", r.sin_cadena, ""], ["Cadena rota", rotas.length, rotas.length ? "rojo" : ""]]));
    if (rotas.length) extra.append(A.avisoLista(`Falta o se alteró un registro antes de los IDs: ${rotas.join(", ")}`));
    if (r.sin_cadena) extra.append(A.avisoLista(`${r.sin_cadena} registros anteriores a la versión 2.3 no tienen cadena.`, "media"));
    if (rotas.length) {
      A.mensaje({ titulo: "La auditoría fue alterada", texto: "La cadena HMAC no coincide: alguien modificó o borró registros de auditoría directamente en la base de datos.", tono: "critica", icono: "shield-alert", extra });
    } else {
      A.mensaje({ titulo: "La auditoría está completa", texto: "Cada registro coincide con su firma y con el registro anterior.", tono: "ok", icono: "shield-check", extra });
    }
  });
})();
