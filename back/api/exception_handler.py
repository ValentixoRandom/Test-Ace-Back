"""
Manejador de excepciones de DRF que deja constancia de los accesos denegados.

Se activa en settings.REST_FRAMEWORK["EXCEPTION_HANDLER"]. Cubre de una sola
vez todos los endpoints: no hace falta tocar cada clase de permisos.
"""
import logging

from rest_framework import exceptions
from rest_framework.views import exception_handler as manejador_por_defecto

from .auditoria import registrar


def manejador_excepciones(exc, context):
    respuesta = manejador_por_defecto(exc, context)
    request = context.get("request")

    if respuesta is not None and request is not None \
            and respuesta.status_code in (401, 403):
        if isinstance(exc, exceptions.PermissionDenied):
            accion = "acceso_denegado"
        elif isinstance(exc, exceptions.NotAuthenticated):
            accion = "acceso_sin_autenticar"
        else:
            # Token inválido, vencido o mal formado (AuthenticationFailed).
            accion = "token_invalido"

        registrar(
            request, accion, "denegado",
            recurso=request.path, nivel=logging.WARNING,
            metodo=request.method, status=respuesta.status_code,
        )
    return respuesta
