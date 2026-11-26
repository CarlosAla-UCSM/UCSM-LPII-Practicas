"use strict";

(() => {
  const A = window.Agente;
  const form = document.getElementById("form-parametros");
  if (!form) return;
  const aviso = document.getElementById("aviso-parametros");
  const controles = [...form.querySelectorAll("input.control")];

  const limpiar = () => {
    aviso.hidden = true;
    controles.forEach((c) => {
      c.classList.remove("invalido");
      const ayuda = document.getElementById(`ayuda-${c.name}`);
      ayuda.textContent = ayuda.dataset.base;
      ayuda.classList.remove("error");
    });
  };

  form.addEventListener("submit", async (evento) => {
    evento.preventDefault();
    limpiar();
    const datos = Object.fromEntries(controles.map((c) => [c.name, c.value.trim()]));
    const r = await A.api("/api/parametros", { metodo: "POST", datos });
    if (!r.ok) {
      const control = r.campo && form.elements[r.campo];
      if (control) {
        control.classList.add("invalido");
        const ayuda = document.getElementById(`ayuda-${r.campo}`);
        ayuda.textContent = r.error;
        ayuda.classList.add("error");
        control.focus();
      } else {
        aviso.querySelector(".aviso-texto").textContent = r.error;
        aviso.hidden = false;
      }
      return;
    }
    A.aviso({ titulo: "Parámetros guardados", mensaje: r.mensaje });
  });

  document.getElementById("boton-defecto").addEventListener("click", () => {
    limpiar();
    controles.forEach((c) => { c.value = c.dataset.defecto; });
    A.aviso({ titulo: "Valores restablecidos", mensaje: "Se cargaron los valores por defecto. Pulse «Guardar parámetros» para aplicarlos.", tono: "media" });
  });
})();
