import getpass
import os
import secrets
import socket

DIRECTORIO_BASE = os.path.dirname(os.path.abspath(__file__))
RUTA_ENV_EXAMPLE = os.path.join(DIRECTORIO_BASE, ".env.example")
RUTA_ENV = os.path.join(DIRECTORIO_BASE, ".env")


def obtener_ip_lan() -> str:
    for destino in (("8.8.8.8", 80), ("1.1.1.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(destino)
                ip = s.getsockname()[0]
                if ip and not ip.startswith(("127.", "169.254.")):
                    return ip
        except Exception:
            pass
    return ""


def pedir_clave_segura(etiqueta: str, prohibida: str = "") -> str:
    while True:
        clave = getpass.getpass(f"  > {etiqueta} (min. 8 caracteres): ").strip()
        if len(clave) < 8:
            print("    [!] Debe tener al menos 8 caracteres.")
            continue
        if prohibida and clave == prohibida:
            print("    [!] Por seguridad, debe ser distinta a la contraseña del Administrador.")
            continue
        confirmacion = getpass.getpass(f"  > Confirme {etiqueta}: ").strip()
        if clave != confirmacion:
            print("    [!] Las contraseñas no coinciden. Intente nuevamente.")
            continue
        return clave


def preguntar_si_no(pregunta: str, defecto: bool = False) -> bool:
    sufijo = "[S/n]" if defecto else "[s/N]"
    resp = input(f"  > {pregunta} {sufijo}: ").strip().lower()
    if not resp:
        return defecto
    return resp in ("s", "si", "sí", "y", "yes")


def generar_env_empresa() -> None:
    print("==========================================================")
    print("  CONFIGURADOR DE ENTORNO (.env) - CYBERSHIELD PYME")
    print("==========================================================\n")

    if os.path.exists(RUTA_ENV):
        print("[*] Ya existe un archivo .env en esta carpeta.")
        if not preguntar_si_no("¿Desea sobrescribirlo con una nueva configuración?", defecto=False):
            print("[OK] Se conservó el archivo .env actual.\n")
            return

    if not os.path.exists(RUTA_ENV_EXAMPLE):
        raise SystemExit("[!] ERROR: No se encontró .env.example en la carpeta del proyecto.")

    usuario_admin = input("  > Usuario Administrador [admin]: ").strip() or "admin"
    clave_admin = pedir_clave_segura("Contraseña Administrador")
    clave_soar = pedir_clave_segura("Contraseña Maestra SOAR", prohibida=clave_admin)

    usar_https = preguntar_si_no("¿Desea activar HTTPS local (generar certificado TLS)?", defecto=False)
    esquema = "https" if usar_https else "http"

    ip_lan = obtener_ip_lan()
    origenes = [f"{esquema}://localhost:8000", f"{esquema}://127.0.0.1:8000"]
    if ip_lan:
        if preguntar_si_no(f"¿Permitir acceso desde otras PCs de la red ({esquema}://{ip_lan}:8000)?", defecto=True):
            origenes.append(f"{esquema}://{ip_lan}:8000")

    token_sensor = secrets.token_urlsafe(32)
    secreto_sesion = secrets.token_hex(32)

    with open(RUTA_ENV_EXAMPLE, "r", encoding="utf-8") as f:
        lineas = f.readlines()

    reemplazos = {
        "SENSOR_API_KEY=": f"SENSOR_API_KEY={token_sensor}\n",
        "ADMIN_USER=": f"ADMIN_USER={usuario_admin}\n",
        "ADMIN_PASSWORD=": f"ADMIN_PASSWORD={clave_admin}\n",
        "SESSION_SECRET_KEY=": f"SESSION_SECRET_KEY={secreto_sesion}\n",
        "SOAR_MASTER_PASSWORD=": f"SOAR_MASTER_PASSWORD={clave_soar}\n",
        "CORS_ORIGINS=": f"CORS_ORIGINS={','.join(origenes)}\n",
        "ENABLE_SIMULATION=": "ENABLE_SIMULATION=false\n",
    }

    nuevas_lineas = []
    for linea in lineas:
        stripped = linea.strip()
        if usar_https and stripped.startswith("# SSL_CERTFILE="):
            nuevas_lineas.append("SSL_CERTFILE=backend/certs/cert.pem\n")
            continue
        if usar_https and stripped.startswith("# SSL_KEYFILE="):
            nuevas_lineas.append("SSL_KEYFILE=backend/certs/key.pem\n")
            continue

        reemplazada = False
        for prefijo, nuevo_valor in reemplazos.items():
            if stripped.startswith(prefijo):
                nuevas_lineas.append(nuevo_valor)
                reemplazada = True
                break
        if not reemplazada:
            nuevas_lineas.append(linea)

    with open(RUTA_ENV, "w", encoding="utf-8") as f:
        f.writelines(nuevas_lineas)

    print("\n[OK] Archivo .env generado correctamente con tokens criptográficos seguros.")

    if usar_https:
        try:
            from generar_certificado_https import generar_certificados
            generar_certificados()
        except Exception as exc:
            print(f"[!] Aviso: No se pudo generar el certificado HTTPS automáticamente: {exc}")
            print("    Puede ejecutarlo luego con: venv\\Scripts\\python.exe generar_certificado_https.py")

    print(f"[*] Acceso web configurado en: {', '.join(origenes)}\n")


if __name__ == "__main__":
    generar_env_empresa()
