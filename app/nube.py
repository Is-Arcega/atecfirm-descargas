#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATECFirm · nube.py — Cliente de la nube (Supabase) para la app local de firma.
==============================================================================
Qué SÍ hace este módulo:
  · Login del usuario (email/contraseña) y sesión persistente (~/.atecfirm/).
  · Consultar la licencia de la empresa (licencia-check) ANTES de firmar.
  · Registrar informes y firmas (hash SHA-256, firmante, rol) para el panel
    web y la verificación pública por QR.

Qué NUNCA hace:
  · Subir la e.firma. El .cer/.key y la contraseña del SAT jamás se envían;
    la firma criptográfica ocurre 100% local (ver atecfirm_app.py).

Sin dependencias extra: usa urllib de la librería estándar.
"""

import json
import os
import ssl
import urllib.request
import urllib.error

# Carpeta de sesión del usuario (fuera del repo/carpeta de la app)
DIR_SESION = os.path.join(os.path.expanduser("~"), ".atecfirm")
RUTA_SESION = os.path.join(DIR_SESION, "sesion.json")


class ErrorNube(Exception):
    """Error de comunicación o de negocio con la nube de ATECFirm."""


def _ctx_ssl():
    """Contexto SSL con certifi si está disponible (python.org en Mac no trae CAs)."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        try:
            return ssl.create_default_context()
        except Exception:
            return None


class ClienteNube:
    def __init__(self, api_url: str, anon_key: str):
        self.api = api_url.rstrip("/")
        self.anon = anon_key
        self.access_token = None
        self.refresh_token = None
        self.email = None
        self._ssl = _ctx_ssl()

    # ── HTTP básico ──────────────────────────────────────────
    def _req(self, metodo, url, cuerpo=None, con_jwt=True, headers_extra=None):
        headers = {"apikey": self.anon, "Content-Type": "application/json"}
        if con_jwt and self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        else:
            headers["Authorization"] = f"Bearer {self.anon}"
        if headers_extra:
            headers.update(headers_extra)
        data = json.dumps(cuerpo).encode("utf-8") if cuerpo is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=metodo)
        try:
            with urllib.request.urlopen(req, timeout=20, context=self._ssl) as r:
                raw = r.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as e:
            try:
                det = json.loads(e.read().decode("utf-8"))
                msg = det.get("msg") or det.get("message") or det.get("error_description") or str(det)
            except Exception:
                msg = f"HTTP {e.code}"
            raise ErrorNube(msg)
        except urllib.error.URLError as e:
            raise ErrorNube(f"Sin conexión con ATECFirm ({e.reason}). "
                            "Se requiere internet para validar tu suscripción.")

    # ── Sesión ───────────────────────────────────────────────
    def login(self, email: str, password: str):
        d = self._req("POST", f"{self.api}/auth/v1/token?grant_type=password",
                      {"email": email, "password": password}, con_jwt=False)
        self.access_token = d["access_token"]
        self.refresh_token = d.get("refresh_token")
        self.email = (d.get("user") or {}).get("email") or email
        self._guardar_sesion()

    def _guardar_sesion(self):
        os.makedirs(DIR_SESION, exist_ok=True)
        with open(RUTA_SESION, "w", encoding="utf-8") as f:
            json.dump({"refresh_token": self.refresh_token, "email": self.email}, f)
        try:
            os.chmod(RUTA_SESION, 0o600)
        except Exception:
            pass

    def reanudar_sesion(self) -> bool:
        """Intenta reanudar con el refresh token guardado. True si hay sesión."""
        try:
            with open(RUTA_SESION, "r", encoding="utf-8") as f:
                s = json.load(f)
            rt = s.get("refresh_token")
            if not rt:
                return False
            d = self._req("POST", f"{self.api}/auth/v1/token?grant_type=refresh_token",
                          {"refresh_token": rt}, con_jwt=False)
            self.access_token = d["access_token"]
            self.refresh_token = d.get("refresh_token") or rt
            self.email = (d.get("user") or {}).get("email") or s.get("email")
            self._guardar_sesion()
            return True
        except Exception:
            return False

    def cerrar_sesion(self):
        self.access_token = None
        self.refresh_token = None
        self.email = None
        try:
            os.remove(RUTA_SESION)
        except OSError:
            pass

    # ── Licencia ─────────────────────────────────────────────
    def licencia(self) -> dict:
        """Consulta el estado de la suscripción de la empresa.
        Respuesta: {empresa_id, estado, puede_firmar, dias_gracia_restantes, mensaje}"""
        if not self.access_token:
            raise ErrorNube("Inicia sesión en ATECFirm.")
        return self._req("POST", f"{self.api}/functions/v1/licencia-check", {})

    def config_empresa(self, empresa_id: str) -> dict:
        """Config de la empresa (plantilla de recuadros ajustada en el panel web).
        Devuelve {} si no hay nada configurado."""
        filas = self._req("GET",
                          f"{self.api}/rest/v1/empresas?id=eq.{empresa_id}&select=config")
        if filas and isinstance(filas, list):
            return filas[0].get("config") or {}
        return {}

    def mi_firma(self):
        """Imagen de la firma rápida guardada en el panel por el usuario actual
        (data URL 'data:image/png;base64,...'), o None si no ha guardado una.
        RLS garantiza que solo se recibe la propia."""
        filas = self._req("GET", f"{self.api}/rest/v1/firmas_almacenadas?select=imagen")
        if filas and isinstance(filas, list):
            return filas[0].get("imagen")
        return None

    # ── Registro de informes/firmas ──────────────────────────
    def crear_informe(self, empresa_id: str, nombre_archivo: str,
                      tipo_firma: str = "avanzada") -> str:
        filas = self._req(
            "POST", f"{self.api}/rest/v1/informes",
            {"empresa_id": empresa_id, "nombre_archivo": nombre_archivo,
             "estado": "pendiente", "tipo_firma": tipo_firma},
            headers_extra={"Prefer": "return=representation"},
        )
        return filas[0]["id"]

    def registrar_firma(self, informe_id: str, empresa_id: str, firmante_nombre: str,
                        firmante_rfc: str, rol: str, hash_final: str, es_segunda: bool):
        self._req("POST", f"{self.api}/rest/v1/firmas_informe", {
            "informe_id": informe_id, "empresa_id": empresa_id,
            "firmante_nombre": firmante_nombre, "firmante_rfc": firmante_rfc,
            "rol_firma": rol, "hash_sha256": hash_final,
        })
        estado = "firmado" if es_segunda else "firmado_parcial"
        self._req("PATCH",
                  f"{self.api}/rest/v1/informes?id=eq.{informe_id}",
                  {"estado": estado, "hash_sha256": hash_final,
                   "actualizado_en": "now()"})
