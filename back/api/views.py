from rest_framework import viewsets, generics, status,exceptions
from rest_framework import status, serializers
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated, AllowAny, IsAuthenticatedOrReadOnly, BasePermission
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework.decorators import action
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework.decorators import action
from rest_framework.response import Response
from .permissions import  CualquieraPuedeLeer, SoloCreadorModificaExamen, SiNoEsAdminSoloLectura, PermisoPreguntaYOpcion, SoloUsuarioOAdmin

from .models import (
    Categoria,
    Examen,
    Nivel,
    Usuario,
    SolicitudProfesor,
    Pregunta,
    Opcion,
    IntentoExamen,
    RespuestaUsuario
)

from .serializers import (
    CategoriaSerializer,
    ExamenSerializer,
    NivelSerializer,
    UsuarioSerializer,
    SolicitudProfesorSerializer,
    PreguntaSerializer,
    OpcionSerializer,
    IntentoExamenSerializer,
    RespuestaUsuarioSerializer,
    RegistroSerializer,
    PerfilSerializer
)

import logging

from .auditoria import registrar, email_hash, AuditarAccionesAdministrativasMixin

class ExamenViewSet(AuditarAccionesAdministrativasMixin, viewsets.ModelViewSet):
    queryset = Examen.objects.all()
    serializer_class = ExamenSerializer
    lookup_field = 'slug'
    permission_classes = [SoloCreadorModificaExamen]

    def perform_create(self, serializer):
        serializer.save(usuario=self.request.user)

    def get_queryset(self):
        queryset = Examen.objects.all()

        nivel = self.request.query_params.get('nivel')
        categoria = self.request.query_params.get('categoria')
        creador = self.request.query_params.get('creador')
        search = self.request.query_params.get('search')
        mine = self.request.query_params.get('mine')

        if mine and mine.lower() == 'true' and self.request.user.is_authenticated:
            queryset = queryset.filter(usuario=self.request.user)

        if nivel:
            queryset = queryset.filter(nivel__nombre__iexact=nivel)

        if categoria:
            queryset = queryset.filter(categoria__nombre__iexact=categoria)

        if creador == 'profesor':
            queryset = queryset.filter(usuario__rol='profesor')

        elif creador == 'estudiante':
            queryset = queryset.filter(usuario__rol='estudiante')

        if search:
            queryset = queryset.filter(titulo__icontains=search)

        return queryset
    
    

class CategoriaViewSet(AuditarAccionesAdministrativasMixin, viewsets.ModelViewSet):
    queryset = Categoria.objects.all()
    serializer_class = CategoriaSerializer
    permission_classes = [SiNoEsAdminSoloLectura]
    
class NivelViewSet(AuditarAccionesAdministrativasMixin, viewsets.ModelViewSet):
    queryset = Nivel.objects.all()
    serializer_class = NivelSerializer
    permission_classes = [SiNoEsAdminSoloLectura]

class UsuarioViewSet(viewsets.ModelViewSet):
    queryset = Usuario.objects.all()
    serializer_class = UsuarioSerializer
    permission_classes = [SoloUsuarioOAdmin]

    def get_queryset(self):
        usuario = self.request.user
        es_administrador = getattr(usuario, "rol", None) == "administrador" or usuario.is_superuser

        if es_administrador:
            return Usuario.objects.all()
        return Usuario.objects.filter(pk=usuario.pk)

    def perform_create(self, serializer):
        usuario = serializer.save()
        registrar(self.request, "crear_usuario", "exito",
                  recurso="usuario", recurso_id=usuario.pk,
                  nivel=logging.WARNING, rol_asignado=usuario.rol)

    def perform_update(self, serializer):
        rol_anterior = serializer.instance.rol
        activo_anterior = serializer.instance.is_active
        campos = sorted(serializer.validated_data.keys())

        usuario = serializer.save()

        if usuario.pk != self.request.user.pk:
            registrar(self.request, "modificar_usuario", "exito",
                      recurso="usuario", recurso_id=usuario.pk,
                      nivel=logging.WARNING, campos=",".join(campos))
        if usuario.rol != rol_anterior:
            registrar(self.request, "cambio_rol", "exito",
                      recurso="usuario", recurso_id=usuario.pk,
                      nivel=logging.WARNING,
                      rol_anterior=rol_anterior, rol_nuevo=usuario.rol)
        if usuario.is_active != activo_anterior:
            registrar(self.request, "cambio_estado_cuenta", "exito",
                      recurso="usuario", recurso_id=usuario.pk,
                      nivel=logging.WARNING,
                      activo_anterior=activo_anterior, activo_nuevo=usuario.is_active)
        if "password" in campos:
            # Solo se deja constancia del cambio, nunca del valor.
            registrar(self.request, "cambio_password", "exito",
                      recurso="usuario", recurso_id=usuario.pk,
                      nivel=logging.WARNING)

    def perform_destroy(self, instance):
        usuario_id = instance.pk
        instance.delete()
        registrar(self.request, "eliminar_usuario", "exito",
                  recurso="usuario", recurso_id=usuario_id,
                  nivel=logging.WARNING)




class SolicitudProfesorPermission(BasePermission):
    """
    - Usuario autenticado: solo puede CREAR solicitudes (POST).
    - Administrador: acceso completo (listar, ver, editar, eliminar, aprobar, rechazar).
    """
    def has_permission(self, request, view):
        user = request.user
        if not (user and user.is_authenticated):
            return False
        if getattr(user, 'rol', None) == 'administrador':
            return True
        return view.action == 'create'


class SolicitudProfesorViewSet(viewsets.ModelViewSet):
    queryset = SolicitudProfesor.objects.all()
    serializer_class = SolicitudProfesorSerializer
    permission_classes = [SolicitudProfesorPermission]

    def get_queryset(self):
        estado = self.request.query_params.get('estado')
        if estado:
            return SolicitudProfesor.objects.filter(estado=estado)
        return SolicitudProfesor.objects.all()
    
    def perform_create(self, serializer):
        # El estado inicial lo fija el servidor: el usuario no puede autoaprobarse
        solicitud = serializer.save(usuario=self.request.user, estado='pendiente')
        registrar(self.request, "crear_solicitud_profesor", "exito",
                  recurso="solicitud_profesor", recurso_id=solicitud.pk)
    
    # Si el admin aprueba la solicitud, el rol del usuario se modifica para ser profesor
    def update(self, request, *args, **kwargs):
        solicitud = self.get_object()
        estado_anterior = solicitud.estado

        serializer = self.get_serializer(solicitud, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        solicitud_actualizada = serializer.save()
        
        if solicitud_actualizada.estado != estado_anterior:
            registrar(request, "revisar_solicitud_profesor", "exito",
                      recurso="solicitud_profesor", recurso_id=solicitud.pk,
                      nivel=logging.WARNING,
                      estado_anterior=estado_anterior,
                      estado_nuevo=solicitud_actualizada.estado)

        if solicitud_actualizada.estado == 'aprobada':
            usuario = solicitud_actualizada.usuario
            rol_anterior = usuario.rol
            usuario.rol = 'profesor'
            usuario.save()
            if rol_anterior != 'profesor':
                registrar(request, "cambio_rol", "exito",
                          recurso="usuario", recurso_id=usuario.pk,
                          nivel=logging.WARNING, origen="solicitud_aprobada",
                          rol_anterior=rol_anterior, rol_nuevo='profesor')
        return Response(serializer.data, status=status.HTTP_200_OK)
        
    

    @action(detail=True, methods=['post'])
    def aprobar(self, request, pk=None):
        solicitud = self.get_object()
        estado_anterior = solicitud.estado
        solicitud.estado = 'aprobada'
        solicitud.fecha_revision = timezone.now()
        solicitud.save()
        usuario = solicitud.usuario
        rol_anterior = usuario.rol
        usuario.rol = 'profesor'
        usuario.save()
        registrar(request, "revisar_solicitud_profesor", "exito",
                  recurso="solicitud_profesor", recurso_id=solicitud.pk,
                  nivel=logging.WARNING,
                  estado_anterior=estado_anterior, estado_nuevo='aprobada')
        registrar(request, "cambio_rol", "exito",
                  recurso="usuario", recurso_id=usuario.pk,
                  nivel=logging.WARNING, origen="solicitud_aprobada",
                  rol_anterior=rol_anterior, rol_nuevo='profesor')

        return Response({
            "mensaje": "Solicitud aprobada"
        })
    @action(detail=True, methods=['post'])
    def rechazar(self, request, pk=None):
        solicitud = self.get_object()
        estado_anterior = solicitud.estado
        solicitud.estado = 'rechazada'
        solicitud.fecha_revision = timezone.now()
        solicitud.save()
        registrar(request, "revisar_solicitud_profesor", "exito",
                  recurso="solicitud_profesor", recurso_id=solicitud.pk,
                  nivel=logging.WARNING,
                  estado_anterior=estado_anterior, estado_nuevo='rechazada')
        return Response({
            "mensaje": "Solicitud rechazada"
        })


class PreguntaViewSet(viewsets.ModelViewSet):
    queryset = Pregunta.objects.all()
    serializer_class = PreguntaSerializer
    permission_classes = [PermisoPreguntaYOpcion]

    def get_queryset(self):
        queryset = Pregunta.objects.all()
        examen_id = self.request.query_params.get("examen_id")

        if examen_id:
            queryset = queryset.filter(examen_id=examen_id)

        return queryset

    def perform_create(self, serializer):
        examen_id = self.request.data.get("examen")

        if not examen_id:
            raise serializers.ValidationError({
                "examen": "El examen es necesario."
            })

        examen = get_object_or_404(Examen, pk=examen_id)
        usuario = self.request.user

        if not usuario.is_authenticated:
            raise exceptions.NotAuthenticated()

        es_administrador = getattr(usuario, "rol", None) == "administrador"
        es_propietario = examen.usuario_id == usuario.pk

        if not (es_propietario or es_administrador):
            raise exceptions.PermissionDenied("Solo el propietario del examen o un administrador pueden crear preguntas.")

        serializer.save(examen=examen)
        
 
        


class OpcionViewSet(viewsets.ModelViewSet):
    queryset = Opcion.objects.all()
    serializer_class = OpcionSerializer
    permission_classes = [PermisoPreguntaYOpcion]

    def get_queryset(self):
        queryset = Opcion.objects.all()
        pregunta_id = self.request.query_params.get("pregunta_id")

        if pregunta_id:
            queryset = queryset.filter(pregunta_id=pregunta_id)

        return queryset

    def perform_create(self, serializer):
        pregunta_id = self.request.data.get("pregunta")

        if not pregunta_id:
            raise serializers.ValidationError({
                "pregunta": "La pregunta es necesaria."
            })

        pregunta = get_object_or_404(
            Pregunta.objects.select_related("examen"),
            pk=pregunta_id
        )

        examen = pregunta.examen
        usuario = self.request.user

        if not usuario.is_authenticated:
            raise exceptions.NotAuthenticated()

        es_administrador = getattr(usuario, "rol", None) == "administrador"
        es_propietario = examen.usuario_id == usuario.pk

        if not (es_propietario or es_administrador):
            raise exceptions.PermissionDenied("Solo el propietario del examen o un administrador pueden crear opciones.")

        serializer.save(pregunta=pregunta)

            

    
class IntentoExamenViewSet(viewsets.ModelViewSet):
    queryset = IntentoExamen.objects.all()
    serializer_class = IntentoExamenSerializer
    permission_classes = [AllowAny]
    
    def get_queryset(self):
        usuario = self.request.user

        if usuario.is_authenticated and getattr(usuario, "rol", None) == "administrador":
            return self.queryset.all()

        if usuario.is_authenticated:
            return self.queryset.filter(usuario=usuario)

        return self.queryset.filter(usuario__isnull=True)
    
    def perform_create(self, serializer):
        examen_id = self.request.data.get("examen")
        usuario_solicitante = self.request.user

        if not examen_id:
            raise serializers.ValidationError({
                "examen": "El examen es obligatorio."
            })

        examen = get_object_or_404(Examen, pk=examen_id)

    
        if usuario_solicitante.is_authenticated:
            serializer.save(examen=examen,usuario=usuario_solicitante)
        else:
            
            serializer.save(examen=examen,usuario=None)


    def update(self, request, *args, **kwargs):
        intento = self.get_object()

        serializer = self.get_serializer(intento, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        self.perform_update(serializer)

        return Response(serializer.data, status=status.HTTP_200_OK)
    
    


class RespuestaUsuarioViewSet(viewsets.ModelViewSet):
    queryset = RespuestaUsuario.objects.all()
    serializer_class = RespuestaUsuarioSerializer
    
    def get_permissions(self):
        if self.action in ("update", "partial_update", "destroy"):
            return [SiNoEsAdminSoloLectura()]
        return [AllowAny()]

    def _es_admin(self):
        usuario = self.request.user
        return usuario.is_authenticated and (
            getattr(usuario, "rol", None) == "administrador" or usuario.is_superuser
        )
    
    def get_queryset(self):
        usuario = self.request.user
        queryset = self.queryset

        if self._es_admin():
            pass
        elif usuario.is_authenticated:
            queryset = queryset.filter(intento__usuario=usuario)
        else:
            queryset = queryset.filter(intento__usuario__isnull=True)
        intento_id = self.request.query_params.get('intento_id', None)
        pregunta_id = self.request.query_params.get('pregunta_id', None)

        if intento_id:
            queryset = queryset.filter(intento_id=intento_id)
        if pregunta_id:
            queryset = queryset.filter(pregunta_id=pregunta_id)

        return queryset

    def perform_create(self, serializer):
        intento = serializer.validated_data["intento"]
        pregunta = serializer.validated_data["pregunta"]
        opcion = serializer.validated_data.get("opcion_seleccionada")
        usuario = self.request.user

        if not self._es_admin():
            if usuario.is_authenticated:
                es_su_intento = intento.usuario_id == usuario.pk
            else:
                es_su_intento = intento.usuario_id is None
            if not es_su_intento:
                raise exceptions.PermissionDenied("No tenés permiso para responder en este intento.")
        
        if intento.fecha_fin is not None:
            raise serializers.ValidationError({"intento": "Este intento ya fue finalizado."})
        if pregunta.examen_id != intento.examen_id:
            raise serializers.ValidationError({"pregunta": "La pregunta no pertenece al examen de este intento."})
        if opcion is not None and opcion.pregunta_id != pregunta.id:
            raise serializers.ValidationError({"opcion_seleccionada": "La opción no pertenece a esta pregunta."})

        existente = RespuestaUsuario.objects.filter(intento=intento, pregunta=pregunta).first()
        if existente:
            existente.opcion_seleccionada = opcion
            existente.respuesta_texto = serializer.validated_data.get("respuesta_texto", existente.respuesta_texto)
            existente.save()
            RespuestaUsuario.objects.filter(intento=intento, pregunta=pregunta).exclude(pk=existente.pk).delete()
            serializer.instance = existente
        else:
            serializer.save()

class RegistroView(generics.CreateAPIView):
    serializer_class = RegistroSerializer
    permission_classes = [AllowAny]

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        registrar(request, "registro_usuario", "exito",
                  recurso="usuario", recurso_id=user.pk, actor=user)
        refresh = RefreshToken.for_user(user)
        return Response({
            "mensaje": "Usuario creado correctamente.",
            "access":  str(refresh.access_token),
            "refresh": str(refresh),
            "usuario": {
                "id":       user.id,
                "nombre":   user.first_name,
                "apellido": user.last_name,
                "email":    user.email,
                "rol":      user.rol,
                "is_superuser": user.is_superuser,
            }
        }, status=status.HTTP_201_CREATED)


class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        email    = request.data.get('email', '').strip()
        password = request.data.get('password_hash', '').strip()

        if not email or not password:
            registrar(request, "login", "fallido", recurso="sesion",
                      nivel=logging.WARNING, motivo="campos_vacios")
            return Response(
                {"error": "Email y contraseña son obligatorios."},
                status=status.HTTP_400_BAD_REQUEST
            )

        try:
            user = Usuario.objects.get(email=email)
        except Usuario.DoesNotExist:
            # Se guarda un hash del email, no el email (puede ser un dato
            # privado o una contraseña escrita en el campo equivocado).
            registrar(request, "login", "fallido", recurso="sesion",
                      nivel=logging.WARNING, motivo="email_inexistente",
                      email_hash=email_hash(email))
            return Response(
                {"error": "Email o contraseña incorrectos."},
                status=status.HTTP_401_UNAUTHORIZED
            )

        if not user.check_password(password):
            registrar(request, "login", "fallido", recurso="usuario",
                      recurso_id=user.pk, nivel=logging.WARNING,
                      actor=user, motivo="password_incorrecta")
            return Response(
                {"error": "Email o contraseña incorrectos."},
                status=status.HTTP_401_UNAUTHORIZED
            )

        if not user.is_active:
            registrar(request, "login", "fallido", recurso="usuario",
                      recurso_id=user.pk, nivel=logging.WARNING,
                      actor=user, motivo="cuenta_desactivada")
            return Response(
                {"error": "Esta cuenta está desactivada."},
                status=status.HTTP_401_UNAUTHORIZED
            )

        registrar(request, "login", "exito", recurso="usuario",
                  recurso_id=user.pk, actor=user)

        refresh = RefreshToken.for_user(user)
        return Response({
            "access":  str(refresh.access_token),
            "refresh": str(refresh),
            "usuario": {
                "id":       user.id,
                "nombre":   user.first_name,
                "apellido": user.last_name,
                "email":    user.email,
                "rol":      user.rol,
                "is_superuser": user.is_superuser,
            }
        })


class PerfilView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        serializer = PerfilSerializer(request.user)
        return Response(serializer.data)

    def patch(self, request):
        # Solo se permiten estos campos: evita que el usuario cambie su rol, etc.
        user = request.user
        for campo in ('first_name', 'last_name'):
            if campo in request.data:
                valor = str(request.data[campo]).strip()
                if not valor:
                    return Response({campo: 'No puede estar vacío.'}, status=status.HTTP_400_BAD_REQUEST)
                setattr(user, campo, valor)
        user.save(update_fields=['first_name', 'last_name', 'fecha_modificacion'])
        return Response(PerfilSerializer(user).data)

    def delete(self, request):
        registrar(request, "eliminar_cuenta_propia", "exito",
                  recurso="usuario", recurso_id=request.user.pk,
                  nivel=logging.WARNING)
        request.user.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)