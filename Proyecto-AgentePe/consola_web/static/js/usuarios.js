"use strict";

(() => {
  const A = window.Agente;
  const inicial = JSON.parse(document.getElementById("datos-usuarios").textContent);
  let usuarios = inicial.usuarios;
  const actual = inicial.actual;
  let seleccionado = null;

  const cuerpoTabla = document.getElementById("cuerpo-usuarios");
  const buscar = document.getElementById("buscar-usuario");
  const botonEditar = document.getElementById("boton-editar");
  const botonEliminar = document.getElementById("boton-eliminar");
  const resumen = document.getElementById("resumen-usuarios");

  const estadoPildora = (u) => {
    if (u.bloqueado) return A.pildora("Bloqueado", "alta", "lock");
    return u.activo ? A.pildora("Activo", "ok", "circle-check") : A.pildora("Inactivo", "neutro", "circle-x");
  };

  const pintar = () => {
    const texto = buscar.value.trim().toLowerCase();
    const visibles = usuarios.filter((u) => !texto || u.usuario.toLowerCase().includes(texto) || (u.nombre || "").toLowerCase().includes(texto));
    if (!visibles.length) {
      const fila = A.el("tr");
      const celda = A.el("td", "celda-vacia");
      celda.colSpan = 7;
      const vacio = A.el("div", "vacio");
      vacio.append(A.icono("file-search"), A.el("p", null, "No hay usuarios para mostrar."));
      celda.append(vacio);
      fila.append(celda);
      cuerpoTabla.replaceChildren(fila);
    } else {
      cuerpoTabla.replaceChildren(...visibles.map((u) => {
        const fila = A.el("tr", `interactiva${u.id === seleccionado ? " seleccionada" : ""}${u.activo ? "" : " inactivo"}`);
        fila.dataset.id = u.id;
        fila.tabIndex = 0;
        const estado = A.el("td");
        estado.append(estadoPildora(u));
        fila.append(estado, A.el("td", null, String(u.id)), A.el("td", null, u.usuario), A.el("td", null, u.nombre),
          A.el("td", null, u.rol_nombre), A.el("td", null, u.fecha_creacion), A.el("td", null, u.bloqueado_hasta || "—"));
        return fila;
      }));
    }
    const bloqueados = usuarios.filter((u) => u.bloqueado).length;
    resumen.textContent = `${usuarios.length} usuarios registrados${bloqueados ? `, ${bloqueados} bloqueado${bloqueados !== 1 ? "s" : ""} temporalmente` : ""}`;
    const hay = usuarios.some((u) => u.id === seleccionado);
    botonEditar.disabled = !hay;
    botonEliminar.disabled = !hay;
  };

  const recargar = async () => {
    const r = await A.api("/api/usuarios");
    if (r.ok) { usuarios = r.usuarios; pintar(); } else A.aviso({ titulo: "No se pudo actualizar la lista", mensaje: r.error, tono: "critica" });
  };

  buscar.addEventListener("input", pintar);
  cuerpoTabla.addEventListener("click", (e) => {
    const fila = e.target.closest("tr[data-id]");
    if (!fila) return;
    seleccionado = Number(fila.dataset.id);
    pintar();
  });
  cuerpoTabla.addEventListener("dblclick", (e) => {
    const fila = e.target.closest("tr[data-id]");
    if (fila) { seleccionado = Number(fila.dataset.id); abrir(usuarios.find((u) => u.id === seleccionado)); }
  });
  cuerpoTabla.addEventListener("keydown", (e) => {
    const fila = e.target.closest("tr[data-id]");
    if (!fila) return;
    if (e.key === " ") { e.preventDefault(); seleccionado = Number(fila.dataset.id); pintar(); }
    if (e.key === "Enter") { seleccionado = Number(fila.dataset.id); abrir(usuarios.find((u) => u.id === seleccionado)); }
  });

  // ---------------------------------------------------------- formulario

  const modal = document.getElementById("modal-usuario");
  const form = document.getElementById("form-usuario");
  const avisoForm = document.getElementById("aviso-usuario");
  let editando = null;

  const errorCampo = (campo, texto) => {
    const ayuda = form.querySelector(`[data-ayuda="${campo}"]`);
    const control = form.elements[campo];
    if (control) control.classList.toggle("invalido", Boolean(texto));
    if (!ayuda) return;
    const base = ayuda.dataset.base || "";
    ayuda.textContent = texto || base;
    ayuda.classList.toggle("error", Boolean(texto));
    ayuda.hidden = !(texto || base);
  };

  const limpiarErrores = () => {
    ["usuario", "nombre", "password"].forEach((c) => errorCampo(c, ""));
    avisoForm.hidden = true;
  };

  const abrir = (u) => {
    editando = u || null;
    form.reset();
    limpiarErrores();
    const passwordAyuda = form.querySelector('[data-ayuda="password"]');
    passwordAyuda.dataset.base = u ? "Déjela vacía para conservar la contraseña actual." : "Mínimo 8 caracteres, una letra y un número.";
    errorCampo("password", "");
    document.getElementById("usuario-titulo").textContent = u ? "Editar usuario" : "Nuevo usuario";
    document.getElementById("usuario-subtitulo").textContent = u ? `Cuenta #${u.id} creada el ${u.fecha_creacion.slice(0, 10)}` : "Complete los datos de la nueva cuenta.";
    document.getElementById("usuario-icono").replaceChildren(A.icono(u ? "user-cog" : "user-plus", "icono icono-lg"));
    document.getElementById("usuario-guardar").textContent = u ? "Guardar cambios" : "Crear usuario";
    document.getElementById("grupo-desbloqueo").hidden = !u;
    if (u) {
      form.usuario.value = u.usuario;
      form.nombre.value = u.nombre;
      form.querySelector(`input[name="rol"][value="${u.rol}"]`).checked = true;
      form.activo.checked = u.activo;
      const textoBloqueo = document.getElementById("texto-bloqueo");
      textoBloqueo.textContent = u.bloqueado ? `La cuenta está bloqueada hasta las ${u.bloqueado_hasta.slice(11)}.` : "La cuenta no tiene un bloqueo activo.";
      textoBloqueo.classList.toggle("advertencia", Boolean(u.bloqueado));
    }
    modal.showModal();
    form.usuario.focus();
  };

  form.addEventListener("submit", async (evento) => {
    evento.preventDefault();
    limpiarErrores();
    const datos = {
      usuario: form.usuario.value.trim(),
      nombre: form.nombre.value.trim(),
      password: form.password.value,
      rol: form.querySelector('input[name="rol"]:checked').value,
      activo: form.activo.checked,
      desbloquear: form.desbloquear.checked,
    };
    if (!datos.usuario || !datos.nombre) {
      if (!datos.usuario) errorCampo("usuario", "Complete usuario y nombre.");
      if (!datos.nombre) errorCampo("nombre", "Complete usuario y nombre.");
      return;
    }
    if (!editando && !datos.password) { errorCampo("password", "Debe establecer una contraseña."); return; }
    const url = editando ? `/api/usuarios/${editando.id}` : "/api/usuarios";
    const r = await A.api(url, { metodo: "POST", datos });
    if (!r.ok) {
      if (r.campo && form.elements[r.campo]) errorCampo(r.campo, r.error);
      else {
        avisoForm.querySelector(".aviso-texto").textContent = r.error;
        avisoForm.hidden = false;
      }
      return;
    }
    modal.close();
    if (r.redirigir) { window.location.href = r.redirigir; return; }
    A.aviso({ titulo: editando ? "Usuario actualizado" : "Usuario creado", mensaje: r.mensaje });
    recargar();
  });

  document.getElementById("boton-nuevo").addEventListener("click", () => abrir(null));
  botonEditar.addEventListener("click", () => abrir(usuarios.find((u) => u.id === seleccionado)));
  botonEliminar.addEventListener("click", async () => {
    const u = usuarios.find((x) => x.id === seleccionado);
    if (!u) return;
    if (u.id === actual) {
      A.mensaje({ titulo: "Operación no permitida", texto: "No puede eliminar la cuenta con la que está conectado.", tono: "alta", icono: "triangle-alert" });
      return;
    }
    const confirmado = await A.confirmar({
      titulo: "Eliminar usuario",
      mensaje: `¿Desea eliminar al usuario «${u.usuario}»? Esta acción no se puede deshacer y quedará registrada en la auditoría.`,
      textoOk: "Eliminar usuario", peligro: true,
    });
    if (!confirmado) return;
    const r = await A.api(`/api/usuarios/${u.id}/eliminar`, { metodo: "POST", datos: {} });
    if (!r.ok) {
      A.mensaje({ titulo: "No se pudo eliminar", texto: r.error, tono: "critica", icono: "circle-alert" });
      return;
    }
    seleccionado = null;
    A.aviso({ titulo: "Usuario eliminado", mensaje: `La cuenta «${u.usuario}» fue eliminada.` });
    recargar();
  });

  pintar();
})();
