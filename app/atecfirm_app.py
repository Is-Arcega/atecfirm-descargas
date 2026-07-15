#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ATECFirm — App local de firma de informes
=========================================
Firma informes de calibración con la e.firma del SAT (PAdES) mostrando un
recuadro de firma VISIBLE. Firman 2 personas, cada una
con su propia e.firma:
  · CALIBRÓ (quien realizó)  → recuadro izquierdo
  · REVISÓ  (signatario)     → recuadro derecho
Se firma en 2 pasos: primero CALIBRÓ; luego REVISÓ abre ese PDF y agrega su
firma sin invalidar la anterior (firma incremental).

SEGURIDAD: el .cer/.key y la contraseña NUNCA salen de esta computadora.
La nube de ATECFirm solo recibe: tu sesión (email), el estado de la licencia
y el REGISTRO del informe firmado (nombre, hash SHA-256, firmante, rol).

Requiere cuenta de empresa en https://atecfirm.pages.dev y suscripción activa.

Uso: `python3 atecfirm_app.py` · Requiere: pip install -r requirements.txt
"""

import base64
import datetime
import hashlib
import io, json, os, sys, traceback

# ── Dependencias ──
try:
    import fitz                      # pymupdf
    from cryptography.hazmat.primitives import serialization
    from asn1crypto import x509 as a_x509, keys as a_keys
    from pyhanko.sign import signers, fields
    from pyhanko.stamp import TextStampStyle
    from pyhanko_certvalidator.registry import SimpleCertificateStore
    from pyhanko_certvalidator import ValidationContext
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature

    # PARCHE e.firma SAT: el campo unique_identifier (OID 2.5.4.45 = RFC) viene
    # codificado como texto en vez de BitString; asn1crypto es estricto y falla.
    # Lo mapeamos a DirectoryString para poder leer el certificado del SAT.
    from asn1crypto import x509 as _ax509
    _ax509.NameTypeAndValue._oid_specs['unique_identifier'] = _ax509.DirectoryString
except Exception as e:
    print("Faltan dependencias. Ejecuta:  pip install -r requirements.txt")
    print("Detalle:", e)
    sys.exit(1)

import logging
for _n in ("pyhanko", "pyhanko_certvalidator", "pyhanko.sign.validation"):
    logging.getLogger(_n).setLevel(logging.CRITICAL)

import tkinter as tk
from tkinter import filedialog, messagebox

from nube import ClienteNube, ErrorNube

AQUI = os.path.dirname(os.path.abspath(__file__))


def _ruta_config():
    """Ruta del config.json. En la app empaquetada (PyInstaller) el bundle no es
    escribible, así que el config vive en ~/.atecfirm/ y se copia del bundle la
    primera vez. En desarrollo se usa el de esta carpeta."""
    if getattr(sys, "frozen", False):
        d = os.path.join(os.path.expanduser("~"), ".atecfirm")
        os.makedirs(d, exist_ok=True)
        destino = os.path.join(d, "config.json")
        if not os.path.exists(destino):
            import shutil
            base = getattr(sys, "_MEIPASS", AQUI)
            shutil.copy(os.path.join(base, "config.json"), destino)
        return destino
    return os.path.join(AQUI, "config.json")


CONFIG_PATH = _ruta_config()

# Marca que se guarda en los metadatos del PDF (antes de la 1ª firma) para que
# la 2ª firma y la verificación puedan identificar el informe en la nube.
CLAVE_ID = "ATECFirmId:"

# Claves de la plantilla que la empresa puede ajustar desde su panel web.
# Todo lo demás del config local se respeta tal cual.
CLAVES_PLANTILLA = ("pagina", "calibro_rect", "reviso_rect",
                    "firma_calibro_rect", "firma_visible_rect",
                    "font_size", "border_width")


def aplicar_plantilla_nube(cfg: dict, config_nube: dict) -> bool:
    """Sobrepone la plantilla ajustada en el panel web (empresas.config.qr)
    sobre los defaults locales. Devuelve True si se aplicó algo."""
    qr_nube = (config_nube or {}).get("qr") or {}
    aplicado = False
    for k in CLAVES_PLANTILLA:
        if k in qr_nube:
            cfg["qr"][k] = qr_nube[k]
            aplicado = True
    return aplicado


def cargar_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def guardar_config(cfg):
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


# ── e.firma POR ROL ──────────────────────────────────────────
# Cada firmante (CALIBRÓ / REVISÓ) recuerda SU PROPIA e.firma, para que
# REVISÓ nunca cargue por error la llave de CALIBRÓ.
def rol_paths(cfg, rol):
    d = (cfg.get("firmas") or {}).get(rol) or {}
    return d.get("cer"), d.get("key")


def set_rol_paths(cfg, rol, cer=None, key=None):
    d = cfg.setdefault("firmas", {}).setdefault(rol, {})
    if cer is not None:
        d["cer"] = cer
    if key is not None:
        d["key"] = key


def leer_titular(cer_path):
    """Devuelve 'NOMBRE · RFC' del .cer, o None si no se puede leer."""
    try:
        with open(cer_path, "rb") as f:
            c = a_x509.Certificate.load(f.read())
        subj = c.subject.native
        cn = subj.get("common_name") or "?"
        rfc = subj.get("serial_number") or ""
        return cn + (f" · {rfc}" if rfc else "")
    except Exception:
        return None


def datos_firmante(cer_path):
    """(nombre, rfc) del titular del .cer — para el sello y el registro en nube."""
    try:
        with open(cer_path, "rb") as f:
            c = a_x509.Certificate.load(f.read())
        subj = c.subject.native
        return subj.get("common_name") or "Firmante", subj.get("serial_number") or ""
    except Exception:
        return "Firmante", ""


# ────────────────────────────────────────────────────────────
#  LÓGICA DE FIRMA (local, igual que la herramienta probada)
# ────────────────────────────────────────────────────────────
def _pagina_idx(doc, cfg):
    return doc.page_count - 1 if cfg["qr"]["pagina"] == "ultima" else int(cfg["qr"]["pagina"])


def tiene_firma(pdf_bytes: bytes) -> bool:
    """True si el PDF ya tiene al menos una firma digital embebida."""
    try:
        r = PdfFileReader(io.BytesIO(pdf_bytes))
        return len(list(r.embedded_signatures)) > 0
    except Exception:
        return False


def leer_informe_id(pdf_bytes: bytes):
    """Extrae el id de informe (nube) guardado en los metadatos del PDF, si existe."""
    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        kw = (doc.metadata or {}).get("keywords") or ""
        doc.close()
        if CLAVE_ID in kw:
            return kw.split(CLAVE_ID, 1)[1].split()[0].strip()
    except Exception:
        pass
    return None


def validar_pdf(pdf_bytes: bytes):
    """Lanza ValueError si el archivo no es un PDF legible. Se llama ANTES de
    crear el informe en la nube, para no dejar registros huérfanos."""
    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        n = doc.page_count
        doc.close()
        if n < 1:
            raise ValueError("El PDF no tiene páginas.")
    except ValueError:
        raise
    except Exception:
        raise ValueError("El archivo no es un PDF válido o está dañado.")


def preparar_pdf(pdf_bytes: bytes, cfg: dict, informe_id: str) -> bytes:
    """SOLO en PDF SIN firmar: tapa en blanco las zonas de firma (cubre QR/sellos
    viejos de la plantilla) y guarda el id del informe en los metadatos para que
    la 2ª firma y la verificación lo identifiquen. Modificar la página después
    de firmar invalidaría la firma anterior, por eso solo se hace aquí."""
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    page = doc[_pagina_idx(doc, cfg)]

    for clave in ("firma_calibro_rect", "firma_visible_rect"):
        x0, y0, x1, y1 = cfg["qr"][clave]
        page.draw_rect(fitz.Rect(x0, y0, x1, y1) + (-2, -2, 2, 2),
                       color=(1, 1, 1), fill=(1, 1, 1))

    meta = dict(doc.metadata or {})
    meta["keywords"] = (CLAVE_ID + informe_id)
    doc.set_metadata(meta)

    out = io.BytesIO()
    doc.save(out)
    doc.close()
    return out.getvalue()


def _cargar_signer(cer_path, key_path, password):
    with open(cer_path, "rb") as f:
        cer_der = f.read()
    with open(key_path, "rb") as f:
        key_der = f.read()
    a_cert = a_x509.Certificate.load(cer_der)
    priv = serialization.load_der_private_key(key_der, password.encode("utf-8"))
    unenc = priv.private_bytes(serialization.Encoding.DER,
                               serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())
    a_key = a_keys.PrivateKeyInfo.load(unenc)
    store = SimpleCertificateStore()
    store.register(a_cert)
    return signers.SimpleSigner(signing_cert=a_cert, signing_key=a_key, cert_registry=store)


# Rol -> (clave del recuadro en config, etiqueta para el sello visible)
ROLES = {
    "CALIBRO": ("firma_calibro_rect", "CALIBRO"),
    "REVISO":  ("firma_visible_rect", "REVISO"),
}


def firmar_visible(pdf_bytes: bytes, cer_path: str, key_path: str,
                   password: str, cfg: dict, rol: str, signer=None) -> bytes:
    """Agrega una firma e.firma (PAdES) con recuadro VISIBLE en la zona del rol
    (CALIBRO = izquierda, REVISO = derecha). Es incremental:
    si el PDF ya tenía otra firma, esa firma anterior se conserva válida.
    `signer` pre-cargado permite firmar un LOTE descifrando la llave una vez."""
    rect_key, etiqueta = ROLES[rol]
    if signer is None:
        signer = _cargar_signer(cer_path, key_path, password)

    # Geometría de la página (pymupdf top-left -> PDF bottom-left)
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    idx = _pagina_idx(doc, cfg)
    H = doc[idx].rect.height
    doc.close()
    x0, y0, x1, y1 = cfg["qr"][rect_key]
    box = (x0, H - y1, x1, H - y0)

    import time
    field_name = f"Firma_{rol}_{int(time.time())}"

    w = IncrementalPdfFileWriter(io.BytesIO(pdf_bytes))
    fields.append_signature_field(
        w, fields.SigFieldSpec(sig_field_name=field_name, on_page=idx, box=box)
    )
    meta = signers.PdfSignatureMetadata(
        field_name=field_name,
        reason=f"{etiqueta} - Informe de calibracion - firmado con ATECFirm",
        location="Mexico",
    )
    nombre, _rfc = datos_firmante(cer_path)
    nombre = nombre.replace("%", "%%")
    font_size = cfg["qr"].get("font_size", 6)
    border_width = cfg["qr"].get("border_width", 1)
    from pyhanko.pdf_utils.text import TextBoxStyle
    estilo = TextStampStyle(
        stamp_text=f"{etiqueta} - e.firma SAT\n{nombre}\n%(ts)s\nDocumento verificable",
        background=None,
        border_width=border_width,
        text_box_style=TextBoxStyle(font_size=font_size),
    )
    ps = signers.PdfSigner(meta, signer=signer, stamp_style=estilo)
    out = io.BytesIO()
    ps.sign_pdf(w, output=out)
    return out.getvalue()


def _ruta_salida(pdf_path):
    carpeta = os.path.dirname(pdf_path)
    nombre = os.path.splitext(os.path.basename(pdf_path))[0]
    nombre = nombre.replace(" (firmado)", "").strip()
    return os.path.join(carpeta, f"{nombre} (firmado).pdf")


def procesar(pdf_path, cfg, rol, cer, key, password, nube: ClienteNube,
             empresa_id: str, signer=None):
    """Orquesta una firma completa, conectada a la nube:
      1. PDF sin firmar → crea el informe en la nube (obtiene id), tapa zonas y
         guarda el id en metadatos. PDF ya firmado → lee el id de los metadatos.
      2. Firma local con recuadro visible.
      3. Registra la firma (hash SHA-256 del PDF final, firmante, rol) en la nube.
    Devuelve (ruta_salida, ya_firmado, aviso_nube)."""
    with open(pdf_path, "rb") as f:
        pdf_bytes = f.read()

    validar_pdf(pdf_bytes)
    ya_firmado = tiene_firma(pdf_bytes)

    if not ya_firmado and leer_informe_id(pdf_bytes):
        raise ValueError(
            "Este PDF ya tiene una firma rápida (simple). No se puede mezclar "
            "e.firma con firma rápida en el mismo documento: la otra persona "
            "debe firmar también en modo firma rápida.")

    if not ya_firmado:
        informe_id = nube.crear_informe(empresa_id, os.path.basename(_ruta_salida(pdf_path)))
        pdf_bytes = preparar_pdf(pdf_bytes, cfg, informe_id)
    else:
        informe_id = leer_informe_id(pdf_bytes)
        if not informe_id:
            # PDF firmado con una versión anterior (sin id): se registra como nuevo
            informe_id = nube.crear_informe(empresa_id, os.path.basename(_ruta_salida(pdf_path)))

    firmado = firmar_visible(pdf_bytes, cer, key, password, cfg, rol, signer=signer)
    salida = _ruta_salida(pdf_path)
    with open(salida, "wb") as f:
        f.write(firmado)

    # Registro en nube (si falla, el PDF YA quedó firmado; solo avisamos)
    aviso = ""
    try:
        nombre, rfc = datos_firmante(cer)
        hash_final = hashlib.sha256(firmado).hexdigest()
        nube.registrar_firma(informe_id, empresa_id, nombre, rfc, rol,
                             hash_final, es_segunda=ya_firmado)
    except Exception as e:
        aviso = (f"\n\n⚠ El PDF quedó firmado, pero no se pudo registrar en la nube: {e}\n"
                 "El panel web no mostrará este informe hasta reintentar.")
    return salida, ya_firmado, aviso


# ────────────────────────────────────────────────────────────
#  FIRMA RÁPIDA (firma electrónica SIMPLE: trazo/imagen, sin e.firma)
#  No es PAdES: no tiene la validez de la e.firma ni detecta alteración
#  por sí sola. Se registra el hash SHA-256 en la nube como trazabilidad.
# ────────────────────────────────────────────────────────────

def png_de_dataurl(data_url: str) -> bytes:
    """'data:image/png;base64,....' -> bytes de la imagen."""
    if "," in data_url:
        data_url = data_url.split(",", 1)[1]
    return base64.b64decode(data_url)


def firmar_rapida_visible(pdf_bytes: bytes, cfg: dict, rol: str,
                          imagen: bytes, nombre: str) -> bytes:
    """Pega la imagen de la firma + nombre/fecha en el recuadro del rol.
    Es una firma SIMPLE (visual): no lleva criptografía."""
    rect_key, etiqueta = ROLES[rol]
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    page = doc[_pagina_idx(doc, cfg)]
    x0, y0, x1, y1 = cfg["qr"][rect_key]
    rect = fitz.Rect(x0, y0, x1, y1)

    borde = cfg["qr"].get("border_width", 1)
    page.draw_rect(rect, color=(0.45, 0.45, 0.45), width=max(0.5, borde * 0.5))

    # Imagen a la izquierda (~55% del recuadro), texto a la derecha
    ancho = x1 - x0
    img_rect = fitz.Rect(x0 + 2, y0 + 2, x0 + ancho * 0.55, y1 - 2)
    txt_rect = fitz.Rect(x0 + ancho * 0.57, y0 + 2, x1 - 2, y1 - 2)
    page.insert_image(img_rect, stream=imagen, keep_proportion=True)

    fecha = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    texto = f"{etiqueta}\n{nombre}\n{fecha}\nFirma electrónica simple"
    for fs in (cfg["qr"].get("font_size", 6), 5, 4):
        sobra = page.insert_textbox(txt_rect, texto, fontsize=fs,
                                    fontname="helv", color=(0, 0, 0))
        if sobra >= 0:
            break

    out = io.BytesIO()
    doc.save(out)
    doc.close()
    return out.getvalue()


def procesar_rapida(pdf_path, cfg, rol, imagen: bytes, nombre: str, rfc: str,
                    nube: ClienteNube, empresa_id: str):
    """Como procesar(), pero en modo firma rápida (simple, sin e.firma).
    Devuelve (ruta_salida, ya_firmado, aviso_nube)."""
    with open(pdf_path, "rb") as f:
        pdf_bytes = f.read()

    validar_pdf(pdf_bytes)
    if tiene_firma(pdf_bytes):
        raise ValueError(
            "Este PDF ya tiene una firma e.firma (PAdES). No se puede mezclar "
            "firma rápida con e.firma en el mismo documento: modificarlo "
            "invalidaría la firma criptográfica existente.")

    informe_id = leer_informe_id(pdf_bytes)
    ya_firmado = informe_id is not None   # ya pasó la 1ª firma rápida

    if not ya_firmado:
        informe_id = nube.crear_informe(
            empresa_id, os.path.basename(_ruta_salida(pdf_path)), tipo_firma="simple")
        pdf_bytes = preparar_pdf(pdf_bytes, cfg, informe_id)

    firmado = firmar_rapida_visible(pdf_bytes, cfg, rol, imagen, nombre)
    salida = _ruta_salida(pdf_path)
    with open(salida, "wb") as f:
        f.write(firmado)

    aviso = ""
    try:
        hash_final = hashlib.sha256(firmado).hexdigest()
        nube.registrar_firma(informe_id, empresa_id, nombre, rfc or "", rol,
                             hash_final, es_segunda=ya_firmado)
    except Exception as e:
        aviso = (f"\n\n⚠ El PDF quedó firmado, pero no se pudo registrar en la nube: {e}\n"
                 "El panel web no mostrará este informe hasta reintentar.")
    return salida, ya_firmado, aviso


def verificar_pdf(path):
    """(firmado:bool, mensaje:str) revisando las firmas digitales del PDF."""
    with open(path, "rb") as f:
        r = PdfFileReader(f)
        sigs = list(r.embedded_signatures)
        if not sigs:
            return False, "Este PDF NO tiene firma digital."
        lineas = []
        for i, sig in enumerate(sigs, 1):
            try:
                st = validate_pdf_signature(sig, ValidationContext(allow_fetching=False))
                intact = st.intact
            except Exception:
                intact = None
            cert = sig.signer_cert
            subj = cert.subject.native if cert else {}
            nombre = subj.get("common_name") or "—"
            rfc = subj.get("serial_number") or ""
            if intact is True:
                estado = "íntegro — sin alteraciones desde que se firmó"
            elif intact is False:
                estado = "⚠ ALTERADO después de firmar"
            else:
                estado = "no se pudo determinar la integridad"
            lineas.append(f"Firma {i}: {nombre}" + (f"  ({rfc})" if rfc else "") + f"\n   → {estado}")
        return True, "✓ PDF FIRMADO DIGITALMENTE\n\n" + "\n\n".join(lineas)


# ────────────────────────────────────────────────────────────
#  INTERFAZ
# ────────────────────────────────────────────────────────────
BG = "#0A0E1A"

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ATECFirm · Firmar informe")
        self.geometry("560x640")
        self.configure(bg=BG)
        self.cfg = cargar_config()
        self.pdf_paths = []   # uno o varios PDFs (firma masiva)
        self.nube = ClienteNube(self.cfg["api"]["url"], self.cfg["api"]["anon_key"])
        self.licencia = None  # respuesta de licencia-check
        self.firma_rapida_bytes = None   # imagen PNG para el modo firma rápida
        self.firma_rapida_origen = ""    # "nube" | "archivo"
        if self.nube.reanudar_sesion():
            self._build_modo()
        else:
            self._build_login()

    # ── Pantalla de login ────────────────────────────────────
    def _clear(self):
        for wdg in self.winfo_children():
            wdg.destroy()

    def _build_login(self):
        self._clear()
        tk.Label(self, text="ATECFirm", bg=BG, fg="#ffffff",
                 font=("Helvetica", 20, "bold")).pack(pady=(60, 4))
        tk.Label(self, text="Inicia sesión con tu cuenta de empresa\n(la misma del panel web)",
                 bg=BG, fg="#8a97ad", font=("Helvetica", 10), justify="center").pack(pady=(0, 24))

        cont = tk.Frame(self, bg=BG)
        cont.pack(padx=60, fill="x")
        tk.Label(cont, text="Correo electrónico", bg=BG, fg="#cfd8e6",
                 font=("Helvetica", 11), anchor="w").pack(fill="x", pady=(6, 2))
        self.email_var = tk.StringVar()
        tk.Entry(cont, textvariable=self.email_var).pack(fill="x")
        tk.Label(cont, text="Contraseña", bg=BG, fg="#cfd8e6",
                 font=("Helvetica", 11), anchor="w").pack(fill="x", pady=(12, 2))
        self.lpass_var = tk.StringVar()
        e = tk.Entry(cont, textvariable=self.lpass_var, show="•")
        e.pack(fill="x")
        e.bind("<Return>", lambda *_: self._login())

        tk.Button(self, text="Entrar", command=self._login,
                  bg="#1E3A7B", fg=BG, activebackground="#2a4fa8",
                  font=("Helvetica", 12, "bold"), relief="flat", height=2
                  ).pack(fill="x", padx=60, pady=(24, 8))
        self.login_estado = tk.Label(self, text="", bg=BG, fg="#fca5a5",
                                     font=("Helvetica", 10), wraplength=440, justify="center")
        self.login_estado.pack(fill="x", padx=40)
        tk.Label(self, text="¿Sin cuenta? Registra tu empresa en atecfirm.pages.dev",
                 bg=BG, fg="#6b7890", font=("Helvetica", 9)).pack(side="bottom", pady=14)

    def _login(self):
        email, pw = self.email_var.get().strip(), self.lpass_var.get()
        if not email or not pw:
            self.login_estado.config(text="Escribe tu correo y contraseña.")
            return
        try:
            self.login_estado.config(text="Conectando…", fg="#cfd8e6"); self.update()
            self.nube.login(email, pw)
            self._build_modo()
        except ErrorNube as e:
            msg = str(e)
            if "Invalid login credentials" in msg:
                msg = "Correo o contraseña incorrectos."
            self.login_estado.config(text=f"✗ {msg}", fg="#fca5a5")

    # ── Pantalla principal ───────────────────────────────────
    def _lbl(self, parent, txt, **kw):
        return tk.Label(parent, text=txt, bg=BG, fg="#cfd8e6",
                        font=("Helvetica", 11), anchor="w", **kw)

    def _barra_superior(self, con_modo=True):
        """Barra de cuenta + licencia (+ botón para cambiar de modo)."""
        barra = tk.Frame(self, bg="#111729")
        barra.pack(fill="x")
        self.lic_var = tk.StringVar(value=f"Conectado: {self.nube.email} · verificando licencia…")
        tk.Label(barra, textvariable=self.lic_var, bg="#111729", fg="#8a97ad",
                 font=("Helvetica", 9), anchor="w").pack(side="left", padx=10, pady=6)
        tk.Button(barra, text="Salir", command=self._logout, bg="#111729", fg="#8a97ad",
                  relief="flat", font=("Helvetica", 9)).pack(side="right", padx=6)
        if con_modo:
            tk.Button(barra, text="← Cambiar modo", command=self._build_modo,
                      bg="#111729", fg="#8a97ad", relief="flat",
                      font=("Helvetica", 9)).pack(side="right", padx=2)

    # ── Pantalla: elegir modo de firma ───────────────────────
    def _build_modo(self):
        self._clear()
        barra = tk.Frame(self, bg="#111729")
        barra.pack(fill="x")
        tk.Label(barra, text=f"Conectado: {self.nube.email}", bg="#111729", fg="#8a97ad",
                 font=("Helvetica", 9), anchor="w").pack(side="left", padx=10, pady=6)
        tk.Button(barra, text="Salir", command=self._logout, bg="#111729", fg="#8a97ad",
                  relief="flat", font=("Helvetica", 9)).pack(side="right", padx=6)

        tk.Label(self, text="¿Cómo quieres firmar?", bg=BG, fg="#ffffff",
                 font=("Helvetica", 18, "bold")).pack(pady=(46, 6))
        tk.Label(self, text="Elige el modo de firma para este informe.",
                 bg=BG, fg="#8a97ad", font=("Helvetica", 10)).pack(pady=(0, 26))

        cont = tk.Frame(self, bg=BG)
        cont.pack(fill="x", padx=48)

        b1 = tk.Button(cont, command=self._build_main, cursor="hand2",
                       text="🔐  Firmar con e.firma SAT\n\nFirma electrónica avanzada (PAdES).\n"
                            "Validez legal completa; detecta cualquier\nalteración del documento.",
                       bg="#1E3A7B", fg=BG, activebackground="#2a4fa8",
                       font=("Helvetica", 12, "bold"), relief="flat", justify="center", pady=16)
        b1.pack(fill="x", pady=(0, 14))

        b2 = tk.Button(cont, command=self._build_rapida, cursor="hand2",
                       text="✍️  Firma rápida (trazo o imagen)\n\nFirma electrónica simple, sin e.firma.\n"
                            "Más rápida, pero SIN validez PAdES:\núsala solo si tu cliente la acepta.",
                       bg="#1b2335", fg="#cfd8e6", activebackground="#26324a",
                       font=("Helvetica", 12, "bold"), relief="flat", justify="center", pady=16)
        b2.pack(fill="x")

        tk.Button(self, text="Verificar firma de un PDF", command=self.verificar,
                  bg=BG, fg="#6b7890", activebackground=BG, relief="flat",
                  font=("Helvetica", 10, "underline")).pack(pady=(26, 0))
        self.estado = tk.Label(self, text="", bg=BG, fg="#8a97ad",
                               font=("Helvetica", 10), wraplength=510, justify="left")
        self.estado.pack(fill="x", padx=24, pady=(8, 0))

    def _build_main(self):
        self._clear()
        self._barra_superior()

        tk.Label(self, text="Firmar informe de calibración", bg=BG, fg="#ffffff",
                 font=("Helvetica", 16, "bold")).pack(pady=(14, 4))
        tk.Label(self, text="Firma con tu e.firma del SAT · firman 2 personas (CALIBRÓ y REVISÓ)",
                 bg=BG, fg="#8a97ad", font=("Helvetica", 10)).pack(pady=(0, 12))

        cont = tk.Frame(self, bg=BG)
        cont.pack(fill="both", expand=True, padx=24)

        # PDF
        self._lbl(cont, "1. Informe(s) PDF — puedes seleccionar varios a la vez").pack(fill="x", pady=(6, 2))
        fr = tk.Frame(cont, bg=BG); fr.pack(fill="x")
        self.pdf_var = tk.StringVar(value="(ningún archivo)")
        tk.Entry(fr, textvariable=self.pdf_var, state="readonly").pack(side="left", fill="x", expand=True)
        tk.Button(fr, text="Examinar…", command=self.elegir_pdf).pack(side="left", padx=(8, 0))

        # ROL
        self._lbl(cont, "2. ¿Con qué firma firmas tú?").pack(fill="x", pady=(14, 2))
        self.rol_var = tk.StringVar(value="CALIBRO")
        frrol = tk.Frame(cont, bg=BG); frrol.pack(fill="x")
        for val, txt in (("CALIBRO", "CALIBRÓ — quien realizó (recuadro izquierdo)"),
                         ("REVISO",  "REVISÓ — signatario (recuadro derecho)")):
            tk.Radiobutton(frrol, text=txt, value=val, variable=self.rol_var,
                           bg=BG, fg="#cfd8e6", selectcolor="#1b2335",
                           activebackground=BG, activeforeground="#ffffff",
                           font=("Helvetica", 10), anchor="w").pack(fill="x")
        tk.Label(cont, text="Primero firma CALIBRÓ; luego REVISÓ abre ese PDF y agrega su firma "
                            "(la primera se conserva). Cada firmante usa SU PROPIA e.firma.",
                 bg=BG, fg="#6b7890", font=("Helvetica", 9), anchor="w",
                 wraplength=480, justify="left").pack(fill="x", pady=(4, 0))
        self.rol_var.trace_add("write", lambda *a: self._cargar_paths_rol())

        # e.firma
        self._lbl(cont, "3. e.firma — Certificado (.cer)").pack(fill="x", pady=(14, 2))
        fr2 = tk.Frame(cont, bg=BG); fr2.pack(fill="x")
        self.cer_var = tk.StringVar(value="(elegir .cer)")
        tk.Entry(fr2, textvariable=self.cer_var, state="readonly").pack(side="left", fill="x", expand=True)
        tk.Button(fr2, text="…", command=self.elegir_cer).pack(side="left", padx=(8, 0))

        self._lbl(cont, "   e.firma — Llave privada (.key)").pack(fill="x", pady=(8, 2))
        fr3 = tk.Frame(cont, bg=BG); fr3.pack(fill="x")
        self.key_var = tk.StringVar(value="(elegir .key)")
        tk.Entry(fr3, textvariable=self.key_var, state="readonly").pack(side="left", fill="x", expand=True)
        tk.Button(fr3, text="…", command=self.elegir_key).pack(side="left", padx=(8, 0))

        self.titular_var = tk.StringVar(value="")
        tk.Label(cont, textvariable=self.titular_var, bg=BG, fg="#86efac",
                 font=("Helvetica", 9, "bold"), anchor="w", wraplength=480,
                 justify="left").pack(fill="x", pady=(6, 0))

        self._cargar_paths_rol()

        self._lbl(cont, "4. Contraseña de la e.firma").pack(fill="x", pady=(14, 2))
        self.pass_var = tk.StringVar()
        tk.Entry(cont, textvariable=self.pass_var, show="•").pack(fill="x")

        self.btn_firmar = tk.Button(self, text="Firmar informe", command=self.firmar,
                                    bg="#1E3A7B", fg=BG, activebackground="#2a4fa8",
                                    font=("Helvetica", 12, "bold"), relief="flat", height=2)
        self.btn_firmar.pack(fill="x", padx=24, pady=(16, 6))

        tk.Button(self, text="Verificar firma de un PDF", command=self.verificar,
                  bg="#1b2335", fg="#cfd8e6", activebackground="#26324a",
                  font=("Helvetica", 11), relief="flat", height=1).pack(fill="x", padx=24, pady=(0, 12))

        self.estado = tk.Label(self, text="", bg=BG, fg="#8a97ad",
                               font=("Helvetica", 10), wraplength=510, justify="left")
        self.estado.pack(fill="x", padx=24)

        # Consultar licencia al entrar (asíncrono simple con after)
        self.after(100, self._refrescar_licencia)

    # ── Pantalla: firma rápida ───────────────────────────────
    def _build_rapida(self):
        self._clear()
        self._barra_superior()

        tk.Label(self, text="Firma rápida", bg=BG, fg="#ffffff",
                 font=("Helvetica", 16, "bold")).pack(pady=(12, 2))
        tk.Label(self, text="Firma simple con tu trazo o imagen · firman 2 personas (CALIBRÓ y REVISÓ)",
                 bg=BG, fg="#8a97ad", font=("Helvetica", 10)).pack(pady=(0, 10))

        cont = tk.Frame(self, bg=BG)
        cont.pack(fill="both", expand=True, padx=24)

        # PDF
        self._lbl(cont, "1. Informe(s) PDF — puedes seleccionar varios a la vez").pack(fill="x", pady=(4, 2))
        fr = tk.Frame(cont, bg=BG); fr.pack(fill="x")
        self.pdf_var = tk.StringVar(value="(ningún archivo)")
        tk.Entry(fr, textvariable=self.pdf_var, state="readonly").pack(side="left", fill="x", expand=True)
        tk.Button(fr, text="Examinar…", command=self.elegir_pdf).pack(side="left", padx=(8, 0))

        # ROL
        self._lbl(cont, "2. ¿Como quién firmas?").pack(fill="x", pady=(12, 2))
        self.rol_var = tk.StringVar(value="CALIBRO")
        frrol = tk.Frame(cont, bg=BG); frrol.pack(fill="x")
        for val, txt in (("CALIBRO", "CALIBRÓ — quien realizó (recuadro izquierdo)"),
                         ("REVISO",  "REVISÓ — signatario (recuadro derecho)")):
            tk.Radiobutton(frrol, text=txt, value=val, variable=self.rol_var,
                           bg=BG, fg="#cfd8e6", selectcolor="#1b2335",
                           activebackground=BG, activeforeground="#ffffff",
                           font=("Helvetica", 10), anchor="w").pack(fill="x")

        # Imagen de la firma
        self._lbl(cont, "3. Tu firma (imagen)").pack(fill="x", pady=(12, 2))
        frimg = tk.Frame(cont, bg=BG); frimg.pack(fill="x")
        self.firma_estado_var = tk.StringVar(value="Buscando tu firma guardada…")
        tk.Label(frimg, textvariable=self.firma_estado_var, bg=BG, fg="#8a97ad",
                 font=("Helvetica", 10), anchor="w").pack(side="left", fill="x", expand=True)
        tk.Button(frimg, text="Cargar imagen…", command=self.elegir_imagen_firma
                  ).pack(side="left", padx=(8, 0))
        tk.Label(cont, text="Puedes dibujar y guardar tu firma en el panel web (tarjeta 'Mi firma rápida'); "
                            "la app la usa automáticamente. O carga aquí un PNG/JPG.",
                 bg=BG, fg="#6b7890", font=("Helvetica", 9), anchor="w",
                 wraplength=480, justify="left").pack(fill="x", pady=(4, 0))

        # Nombre / RFC
        self._lbl(cont, "4. Nombre del firmante *").pack(fill="x", pady=(12, 2))
        self.nombre_var = tk.StringVar()
        tk.Entry(cont, textvariable=self.nombre_var).pack(fill="x")
        self._lbl(cont, "   RFC (opcional)").pack(fill="x", pady=(8, 2))
        self.rfc_var = tk.StringVar()
        tk.Entry(cont, textvariable=self.rfc_var).pack(fill="x")

        tk.Label(cont, text="⚠ La firma rápida es firma electrónica SIMPLE: no tiene la validez de la "
                            "e.firma (PAdES) ni detecta alteraciones del PDF.",
                 bg=BG, fg="#fbbf24", font=("Helvetica", 9), anchor="w",
                 wraplength=480, justify="left").pack(fill="x", pady=(10, 0))

        self.btn_firmar = tk.Button(self, text="Firmar informe (firma rápida)",
                                    command=self.firmar_rapida,
                                    bg="#1E3A7B", fg=BG, activebackground="#2a4fa8",
                                    font=("Helvetica", 12, "bold"), relief="flat", height=2)
        self.btn_firmar.pack(fill="x", padx=24, pady=(14, 6))

        self.estado = tk.Label(self, text="", bg=BG, fg="#8a97ad",
                               font=("Helvetica", 10), wraplength=510, justify="left")
        self.estado.pack(fill="x", padx=24)

        self.after(100, self._refrescar_licencia)
        self.after(200, self._cargar_firma_nube)

    def _cargar_firma_nube(self):
        """Descarga la firma guardada del usuario (panel web), si existe."""
        try:
            data_url = self.nube.mi_firma()
            if data_url:
                self.firma_rapida_bytes = png_de_dataurl(data_url)
                self.firma_rapida_origen = "nube"
                self.firma_estado_var.set("✓ Usando tu firma guardada del panel web")
            elif self.firma_rapida_origen != "archivo":
                self.firma_rapida_bytes = None
                self.firma_estado_var.set("No tienes firma guardada — carga una imagen →")
        except Exception:
            if self.firma_rapida_origen != "archivo":
                self.firma_estado_var.set("No se pudo consultar tu firma guardada — carga una imagen →")

    def elegir_imagen_firma(self):
        p = filedialog.askopenfilename(
            title="Elige la imagen de tu firma",
            filetypes=[("Imagen", "*.png *.jpg *.jpeg"), ("Todos", "*.*")])
        if not p:
            return
        try:
            with open(p, "rb") as f:
                self.firma_rapida_bytes = f.read()
            self.firma_rapida_origen = "archivo"
            self.firma_estado_var.set(f"✓ Imagen: {os.path.basename(p)}")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo leer la imagen: {e}")

    def firmar_rapida(self):
        try:
            if not self.pdf_paths:
                return messagebox.showwarning("Falta", "Elige el o los informes PDF.")
            if not self.firma_rapida_bytes:
                return messagebox.showwarning(
                    "Falta", "No hay imagen de firma. Guárdala en el panel web "
                             "(tarjeta 'Mi firma rápida') o carga una imagen aquí.")
            nombre = self.nombre_var.get().strip()
            if not nombre:
                return messagebox.showwarning("Falta", "Escribe el nombre del firmante.")
            rol = self.rol_var.get()
            etiqueta = "CALIBRÓ" if rol == "CALIBRO" else "REVISÓ"

            self.estado.config(text="Validando suscripción…", fg="#cfd8e6"); self.update()
            lic = self.nube.licencia()
            self.licencia = lic
            if not lic.get("puede_firmar"):
                self.btn_firmar.config(state="disabled")
                self.estado.config(text=f"✗ {lic.get('mensaje', 'La firma está deshabilitada.')}", fg="#fca5a5")
                return messagebox.showwarning("Suscripción", lic.get("mensaje", "La firma está deshabilitada."))

            try:
                aplicar_plantilla_nube(self.cfg, self.nube.config_empresa(lic["empresa_id"]))
            except Exception:
                pass

            empresa_id = lic["empresa_id"]
            rfc = self.rfc_var.get().strip()
            self._firmar_lote(
                lambda p: procesar_rapida(p, self.cfg, rol, self.firma_rapida_bytes,
                                          nombre, rfc, self.nube, empresa_id),
                etiqueta, "firma rápida")
        except (ErrorNube, ValueError) as e:
            self.estado.config(text=f"✗ {e}", fg="#fca5a5")
            messagebox.showerror("ATECFirm", str(e))
        except Exception as e:
            self.estado.config(text=f"✗ Error: {e}", fg="#fca5a5")
            messagebox.showerror("Error", str(e))
            traceback.print_exc()

    def _logout(self):
        self.nube.cerrar_sesion()
        self._build_login()

    def _refrescar_licencia(self):
        try:
            lic = self.nube.licencia()
            self.licencia = lic
            estado = lic.get("estado")
            txt = {"activa": "Suscripción activa ✓",
                   "en_gracia": f"Pago pendiente — quedan {lic.get('dias_gracia_restantes', '?')} día(s) de gracia",
                   "pendiente_pago": "Pendiente de pago — la firma se activa con el primer pago",
                   "pausada": "Servicio PAUSADO por falta de pago",
                   "cancelada": "Suscripción cancelada"}.get(estado, estado)
            color = "#86efac" if lic.get("puede_firmar") else "#fca5a5"
            self.lic_var.set(f"Conectado: {self.nube.email} · {txt}")
            if not lic.get("puede_firmar"):
                self.btn_firmar.config(state="disabled")
                self.estado.config(text=f"✗ {lic.get('mensaje', 'La firma está deshabilitada.')}", fg=color)
            else:
                self.btn_firmar.config(state="normal")
                if estado == "en_gracia":
                    self.estado.config(text=f"⚠ {lic.get('mensaje', '')}", fg="#fbbf24")
        except ErrorNube as e:
            self.licencia = None
            self.btn_firmar.config(state="disabled")
            self.lic_var.set(f"Conectado: {self.nube.email} · sin conexión")
            self.estado.config(text=f"✗ {e}", fg="#fca5a5")

    def elegir_pdf(self):
        ps = filedialog.askopenfilenames(
            title="Elige uno o varios informes PDF",
            filetypes=[("PDF", "*.pdf")])
        if ps:
            self.pdf_paths = list(ps)
            if len(ps) == 1:
                self.pdf_var.set(os.path.basename(ps[0]))
            else:
                self.pdf_var.set(f"{len(ps)} archivos seleccionados")

    def _firmar_lote(self, procesa_uno, etiqueta, modo_txt):
        """Firma todos los PDFs seleccionados con la función dada.
        Sigue con el resto si un archivo falla; resume al final.
        Devuelve True si al menos uno se firmó."""
        total = len(self.pdf_paths)
        exitos, fallos = [], []
        for i, p in enumerate(self.pdf_paths, 1):
            self.estado.config(
                text=f"Firmando {i}/{total}: {os.path.basename(p)}…", fg="#cfd8e6")
            self.update()
            try:
                salida, ya, _aviso = procesa_uno(p)
                exitos.append((salida, ya))
            except Exception as e:
                fallos.append((os.path.basename(p), str(e)))

        # Resumen
        lineas = [f"✓ {len(exitos)} de {total} informe(s) firmados como {etiqueta} ({modo_txt})."]
        if exitos:
            completos = sum(1 for _, ya in exitos if ya)
            if completos == len(exitos):
                lineas.append("Todos quedaron con sus 2 firmas (completos).")
            elif completos == 0:
                lineas.append("Falta la 2ª firma: la otra persona debe abrir "
                              "los PDF '(firmado)' y firmar con su rol.")
            else:
                lineas.append(f"{completos} completos y {len(exitos)-completos} esperando la 2ª firma.")
            lineas.append(f"Carpeta: {os.path.dirname(exitos[0][0])}")
        if fallos:
            lineas.append(f"\n✗ {len(fallos)} con error:")
            for nombre_f, err in fallos[:8]:
                lineas.append(f"  • {nombre_f}: {err[:110]}")
            if len(fallos) > 8:
                lineas.append(f"  … y {len(fallos) - 8} más.")
        resumen = "\n".join(lineas)
        self.estado.config(text=resumen, fg="#86efac" if exitos and not fallos
                           else ("#fbbf24" if exitos else "#fca5a5"))
        (messagebox.showinfo if not fallos else messagebox.showwarning)(
            "Resultado de la firma", resumen)
        return bool(exitos)

    def verificar(self):
        p = filedialog.askopenfilename(title="Elige el PDF a verificar", filetypes=[("PDF", "*.pdf")])
        if not p:
            return
        try:
            self.estado.config(text="Verificando…", fg="#cfd8e6"); self.update()
            firmado, msg = verificar_pdf(p)
            self.estado.config(text=msg, fg="#86efac" if firmado else "#fca5a5")
            (messagebox.showinfo if firmado else messagebox.showwarning)("Verificación de firma", msg)
        except Exception as e:
            self.estado.config(text=f"✗ Error: {e}", fg="#fca5a5")
            messagebox.showerror("Error", str(e))

    def _cargar_paths_rol(self):
        rol = self.rol_var.get()
        cer, key = rol_paths(self.cfg, rol)
        self.cer_var.set(cer or "(elegir .cer)")
        self.key_var.set(key or "(elegir .key)")
        self._refresh_titular()

    def _refresh_titular(self):
        rol = self.rol_var.get()
        cer, _ = rol_paths(self.cfg, rol)
        etiqueta = "CALIBRÓ" if rol == "CALIBRO" else "REVISÓ"
        if cer and os.path.exists(cer):
            t = leer_titular(cer)
            self.titular_var.set(f"Firmarás como {etiqueta}: {t}" if t else "")
        else:
            self.titular_var.set("")

    def elegir_cer(self):
        p = filedialog.askopenfilename(filetypes=[("Certificado", "*.cer"), ("Todos", "*.*")])
        if p:
            rol = self.rol_var.get()
            self.cer_var.set(p)
            set_rol_paths(self.cfg, rol, cer=p)
            guardar_config(self.cfg)
            self._refresh_titular()

    def elegir_key(self):
        p = filedialog.askopenfilename(filetypes=[("Llave", "*.key"), ("Todos", "*.*")])
        if p:
            rol = self.rol_var.get()
            self.key_var.set(p)
            set_rol_paths(self.cfg, rol, key=p)
            guardar_config(self.cfg)

    def firmar(self):
        cer = key = None
        etiqueta = ""
        try:
            if not self.pdf_paths:
                return messagebox.showwarning("Falta", "Elige el o los informes PDF.")
            rol = self.rol_var.get()
            etiqueta = "CALIBRÓ" if rol == "CALIBRO" else "REVISÓ"
            cer, key = rol_paths(self.cfg, rol)
            if not cer or not os.path.exists(cer) or not key or not os.path.exists(key):
                return messagebox.showwarning(
                    "Falta",
                    f"Elige el .cer y .key de la e.firma de {etiqueta}.\n"
                    "Cada firmante usa su propia e.firma.")
            if not self.pass_var.get():
                return messagebox.showwarning("Falta", "Escribe la contraseña de la e.firma.")

            # Verificar licencia JUSTO antes de firmar (una vez por lote)
            self.estado.config(text="Validando suscripción…", fg="#cfd8e6"); self.update()
            lic = self.nube.licencia()
            self.licencia = lic
            if not lic.get("puede_firmar"):
                self.btn_firmar.config(state="disabled")
                self.estado.config(text=f"✗ {lic.get('mensaje', 'La firma está deshabilitada.')}", fg="#fca5a5")
                return messagebox.showwarning("Suscripción", lic.get("mensaje", "La firma está deshabilitada."))

            # Plantilla de la empresa (una vez por lote)
            try:
                aplicar_plantilla_nube(self.cfg, self.nube.config_empresa(lic["empresa_id"]))
            except Exception:
                pass

            # Descifrar la llave UNA sola vez para todo el lote: si la
            # contraseña es incorrecta falla aquí, antes de tocar archivos.
            self.estado.config(text="Abriendo la e.firma…", fg="#cfd8e6"); self.update()
            signer = _cargar_signer(cer, key, self.pass_var.get())
            self.pass_var.set("")

            empresa_id = lic["empresa_id"]
            self._firmar_lote(
                lambda p: procesar(p, self.cfg, rol, cer, key, "",
                                   nube=self.nube, empresa_id=empresa_id,
                                   signer=signer),
                etiqueta, "e.firma SAT")
        except ErrorNube as e:
            self.pass_var.set("")
            self.estado.config(text=f"✗ {e}", fg="#fca5a5")
            messagebox.showerror("ATECFirm", str(e))
        except Exception as e:
            self.pass_var.set("")
            m = str(e).lower()
            es_pwd = any(w in m for w in ["decrypt", "mac", "bad", "incorrect",
                                          "deserialize", "password", "contraseñ"])
            if es_pwd:
                titular = leer_titular(cer) if cer else None
                pista = (f"\n\nNo se pudo abrir la llave de {etiqueta}. Verifica:\n"
                         f"• Que la contraseña sea la de ESTA e.firma.\n"
                         f"• Que el .cer/.key cargados sean los de {etiqueta}"
                         + (f" (ahora están cargados los de: {titular})." if titular else "."))
            else:
                pista = f"\n\n(Detalle técnico: {type(e).__name__})"
            self.estado.config(text=f"✗ Error: {e}", fg="#fca5a5")
            messagebox.showerror("Error", f"{e}{pista}")
            traceback.print_exc()


if __name__ == "__main__":
    if "--smoke" in sys.argv:
        # Verificación sin GUI (para builds/CI): dependencias + config cargan bien.
        cfg = cargar_config()
        assert cfg["api"]["url"].startswith("https://"), "config sin api.url"
        assert "firma_calibro_rect" in cfg["qr"], "config sin recuadros"
        print("SMOKE OK")
        sys.exit(0)
    App().mainloop()
