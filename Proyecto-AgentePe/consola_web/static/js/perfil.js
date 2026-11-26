"use strict";

(() => {
  const A = window.Agente;
  const form = document.getElementById("form-password");
  if (!form) return;
  const aviso = document.getElementById("aviso-password");

  const revisar = () => {
    const nueva = form.nueva.value;
    const reglas = {
      largo: nueva.length >= 8,
      letra: /[A-Za-zÁÉÍÓÚÜÑáéíóúüñ]/.test(nueva),
      numero: /\d/.test(nueva),
      coincide: Boolean(nueva) && nueva === form.confirmacion.value,
    };
    Object.entries(reglas).forEach(([clave, cumple]) => {
      const item = form.querySelector(`[data-regla="${clave}"]`);
      item.classList.toggle("cumple", cumple);
      item.querySelector("svg").replaceWith(A.icono(cumple ? "circle-check" : "circle-x"));
    });
  };
  form.addEventListener("input", revisar);

  const errorCampo = (campo, texto) => {
    const ayuda = form.querySelector(`[data-ayuda="${campo}"]`);
    form.elements[campo].classList.toggle("invalido", Boolean(texto));
    ayuda.textContent = texto || "";
    ayuda.hidden = !texto;
  };

  form.addEventListener("submit", async (evento) => {
    evento.preventDefault();
    ["actual", "nueva", "confirmacion"].forEach((c) => errorCampo(c, ""));
    aviso.hidden = true;
    const r = await A.api("/api/perfil/password", {
      metodo: "POST",
      datos: { actual: form.actual.value, nueva: form.nueva.value, confirmacion: form.confirmacion.value },
    });
    if (!r.ok) {
      if (r.campo) errorCampo(r.campo, r.error);
      else { aviso.querySelector(".aviso-texto").textContent = r.error; aviso.hidden = false; }
      return;
    }
    form.reset();
    revisar();
    A.aviso({ titulo: "Contraseña actualizada", mensaje: r.mensaje });
  });
})();
