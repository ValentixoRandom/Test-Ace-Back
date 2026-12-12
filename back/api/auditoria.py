"""
Registro de eventos de seguridad y auditoría.

Cada evento se escribe en una sola línea con el formato:

    accion=... resultado=... actor_id=... actor_rol=... recurso=... recurso_id=... [extras] ip=...

La fecha y hora, el nivel y el nombre del logger los agrega el formatter
configurado en settings.LOGGING ("security").

Reglas de este módulo:
  - Nunca se registran contraseñas, tokens ni cuerpos de requests. Los
    valores con nombres sensibles se descartan aunque alguien los pase.
  - Los valores se limpian (sin saltos de línea, con largo máximo) para que
    un usuario no pueda falsificar líneas del log.
  - Registrar nunca debe romper la API: cualquier error al loguear se ignora.
"""
import hashlib
import logging
import re

logger = logging.getLogger("api")

# Si alguien pasa un extra con alguno de estos nombres, se descarta.
_CLAVES_PROHIBIDAS = {
    "password", "password_hash", "confirmar_password", "token",
    "access", "refresh", "authorization", "secret", "secret_key",
}

_CARACTERES_DE_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_NECESITA_COMILLAS = re.compile(r'[\s="]')


def _limpiar(valor, largo_maximo=120):
    texto = _CARACTERES_DE_CONTROL.sub(" ", str(valor))
    if len(texto) > largo_maximo:
        texto = texto[:largo_maximo] + "..."
    if not texto or _NECESITA_COMILLAS.search(texto):
        texto = '"' + texto.replace('"', "'") + '"'
    return texto


def ip_origen(request):
    """
    IP del cliente. En PythonAnywhere REMOTE_ADDR es la IP interna del
    balanceador de carga; la IP real llega en X-Real-IP.
    """
    meta = request.META
    return meta.get("HTTP_X_REAL_IP") or meta.get("REMOTE_ADDR") or "desconocida"


def email_hash(email):
    """Identificador no reversible de un email, para correlacionar intentos
    fallidos sin guardar el email (que puede ser un dato privado, o una
    contraseña escrita por error en ese campo)."""
    normalizado = str(email or "").strip().lower().encode("utf-8")
    return hashlib.sha256(normalizado).hexdigest()[:12]


def registrar(request, accion, resultado, recurso="-", recurso_id="-",
              nivel=logging.INFO, actor=None, **extra):
    """
    Escribe un evento de auditoría.

    accion:     qué se intentó hacer (ej. "login", "cambio_rol").
    resultado:  "exito", "fallido" o "denegado".
    recurso:    tipo de objeto afectado (ej. "usuario", "examen").
    recurso_id: id del objeto afectado.
    actor:      usuario que realiza la acción. Si no se pasa, se toma de
                request.user (o "anonimo" si no hay sesión).
    extra:      datos adicionales como clave=valor (motivo, rol_anterior...).
    """
    try:
        if actor is None:
            actor = getattr(request, "user", None)
        if actor is not None and getattr(actor, "is_authenticated", False):
            actor_id, actor_rol = actor.pk, getattr(actor, "rol", "-")
        else:
            actor_id, actor_rol = "anonimo", "-"

        campos = [
            ("accion", accion),
            ("resultado", resultado),
            ("actor_id", actor_id),
            ("actor_rol", actor_rol),
            ("recurso", recurso),
            ("recurso_id", recurso_id),
        ]
        campos += [(k, v) for k, v in extra.items()
                   if k.lower() not in _CLAVES_PROHIBIDAS]
        campos.append(("ip", ip_origen(request)))

        logger.log(nivel, " ".join(f"{k}={_limpiar(v)}" for k, v in campos))
    except Exception:  # registrar nunca debe romper la API
        pass


class AuditarAccionesAdministrativasMixin:
    """
    Registra modificaciones y eliminaciones hechas desde un ViewSet.

    - Si el modelo tiene propietario (campo `usuario`), solo registra cuando
      quien actúa NO es el propietario (p. ej. un administrador modificando
      un examen ajeno). Así el log no se llena con la actividad normal.
    - Si el modelo no tiene propietario (categorías, niveles), registra siempre.
    """

    def _es_accion_sobre_contenido_ajeno(self, instancia):
        propietario_id = getattr(instancia, "usuario_id", None)
        if propietario_id is None:
            return True
        return propietario_id != self.request.user.pk

    def _nombre_recurso(self, instancia):
        return instancia.__class__.__name__.lower()

    def perform_update(self, serializer):
        super().perform_update(serializer)
        instancia = serializer.instance
        if self._es_accion_sobre_contenido_ajeno(instancia):
            registrar(
                self.request, "modificar", "exito",
                recurso=self._nombre_recurso(instancia), recurso_id=instancia.pk,
                nivel=logging.WARNING,
                propietario_id=getattr(instancia, "usuario_id", "-"),
                campos=",".join(sorted(serializer.validated_data.keys())),
            )

    def perform_destroy(self, instance):
        recurso_id = instance.pk
        ajeno = self._es_accion_sobre_contenido_ajeno(instance)
        propietario_id = getattr(instance, "usuario_id", "-")
        nombre = self._nombre_recurso(instance)
        super().perform_destroy(instance)
        if ajeno:
            registrar(
                self.request, "eliminar", "exito",
                recurso=nombre, recurso_id=recurso_id,
                nivel=logging.WARNING, propietario_id=propietario_id,
            )
