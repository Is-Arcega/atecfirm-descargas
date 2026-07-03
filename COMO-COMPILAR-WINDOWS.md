# Cómo compilar ATECFirm.exe en Windows

Solo se hace una vez (o cuando cambie la app). Necesitas una PC con Windows.

## 1. Instalar Python 3.12
Descárgalo de https://www.python.org/downloads/windows/
**IMPORTANTE:** en el instalador, marca la casilla **"Add Python to PATH"** antes de instalar.

## 2. Descargar el código
- Ve a https://github.com/Is-Arcega/atecfirm-descargas
- Botón verde **Code** → **Download ZIP**
- Descomprime el ZIP. Dentro hay una carpeta **`app`**.

## 3. Compilar
Abre **PowerShell** (menú inicio → escribe "PowerShell"), y pega esto
(ajusta la ruta si descomprimiste en otro lado):

```powershell
cd $HOME\Downloads\atecfirm-descargas-main\app
python -m pip install --upgrade pip
python -m pip install --prefer-binary -r requirements.txt pyinstaller
python -m PyInstaller --noconfirm --clean --onefile --windowed --name ATECFirm --add-data "config.json;." atecfirm_app.py
```

Tarda unos minutos. Al terminar, el ejecutable queda en:

```
app\dist\ATECFirm.exe
```

## 4. Probar (opcional)
```powershell
.\dist\ATECFirm.exe --smoke
```
Debe imprimir `SMOKE OK`.

## 5. Enviar
Comprime `ATECFirm.exe` en un `.zip` y súbelo a la sección **Releases** del repo,
o pásamelo y yo lo publico.
