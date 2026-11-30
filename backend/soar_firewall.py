"""
Módulo multiplataforma de red y firewall para CyberShield Pyme SOAR / IPS.

Encapsula toda la lógica dependiente del sistema operativo:
- Detección de motor de firewall (Windows netsh, Linux nftables, Linux iptables/ip6tables, unsupported).
- Detección de privilegios reales de firewall (IsUserAnAdmin en Windows; root o CAP_NET_ADMIN en Linux).
- Bloqueo, desbloqueo con verificación real (S-01) y purga aislada / Candado 4 (S-02).
- Detección de puertas de enlace reales (Candado 1) y resolución ARP/MAC LAN (Paso 2).

Todas las llamadas externas usan subprocess.run(..., shell=False), listas de argumentos,
timeouts estrictos y validación previa con ipaddress.ip_address.
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import unicodedata
from typing import List, Optional

from backend.configuracion import configuracion

# --- Constantes de Reglas, Tablas y Cadenas Aisladas ---
PREFIJO_REGLA_FIREWALL = "CyberShield_Block_"

NFT_TABLA_FAMILIA = "inet"
NFT_TABLA_NOMBRE = "cybershield_soar"
NFT_SET_V4 = "blocked_v4"
NFT_SET_V6 = "blocked_v6"

IPTABLES_CADENA_IN = "CYBERSHIELD_IN"
IPTABLES_CADENA_OUT = "CYBERSHIELD_OUT"

CAP_NET_ADMIN_BIT = 12
MAX_ITERACIONES_LIMPIEZA_IPTABLES = 16

BACKEND_WINDOWS_NETSH = "windows_netsh"
BACKEND_LINUX_NFTABLES = "linux_nftables"
BACKEND_LINUX_IPTABLES = "linux_iptables"
BACKEND_UNSUPPORTED = "unsupported"

ETIQUETAS_FIREWALL = {
    BACKEND_WINDOWS_NETSH: "Windows Firewall (netsh)",
    BACKEND_LINUX_NFTABLES: "Linux Firewall (nftables)",
    BACKEND_LINUX_IPTABLES: "Linux Firewall (iptables)",
    BACKEND_UNSUPPORTED: "Solo Investigación (SO no soportado)",
}

TITULOS_PASO5_FIREWALL = {
    BACKEND_WINDOWS_NETSH: "Acción en Firewall (netsh)",
    BACKEND_LINUX_NFTABLES: "Acción en Firewall (nftables)",
    BACKEND_LINUX_IPTABLES: "Acción en Firewall (iptables)",
    BACKEND_UNSUPPORTED: "Acción en Firewall (Solo Investigación)",
}

_PATRON_MAC = re.compile(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
_PATRON_REGLA_SEGURA = re.compile(r"^[A-Za-z0-9_.:-]+$")

_PREFIJOS_TESTBED = ("203.0.113.", "198.51.100.", "192.0.2.")


# --- Utilidades de Validación y Normalización ---
def _normalizar_texto_diagnostico(texto: str) -> str:
    crudo = str(texto or "")
    sin_acentos = "".join(
        c for c in unicodedata.normalize("NFKD", crudo) if not unicodedata.combining(c)
    )
    return sin_acentos.lower().strip()


def _flags_creacion_so() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def normalizar_y_validar_ip(ip_str: str) -> tuple[str, int]:
    """Valida estrictamente una IP con ipaddress.ip_address y devuelve (ip_canonica, version)."""
    limpia = str(ip_str or "").strip()
    if not limpia:
        raise ValueError("Dirección IP vacía")
    ip_obj = ipaddress.ip_address(limpia)
    if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return str(ip_obj), ip_obj.version


def nombre_regla_firewall_ip(ip_str: str) -> str:
    ip_segura = re.sub(r"[^0-9a-fA-F_]", "_", str(ip_str or "").strip())
    return f"{PREFIJO_REGLA_FIREWALL}{ip_segura}"


def _extraer_mac_normalizada(texto: str) -> Optional[str]:
    if not texto:
        return None
    coincidencia = _PATRON_MAC.search(texto)
    if not coincidencia:
        return None
    mac_norm = coincidencia.group(0).upper().replace(":", "-")
    if mac_norm in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF"):
        return None
    return mac_norm


def _es_error_permisos(salida_norm: str) -> bool:
    indicadores_permiso = (
        "operation not permitted",
        "permission denied",
        "must be root",
        "you must be root",
        "requires elevation",
        "requiere eleva",
        "run as administrator",
        "ejecutar como administrador",
        "access is denied",
        "acceso denegado",
        "cannot initialize",
        "insuficientes",
    )
    return any(ind in salida_norm for ind in indicadores_permiso)


# --- Detección de Motor de Firewall y Privilegios Reales ---
def _tiene_cap_net_admin_linux(ruta_proc_status: str = "/proc/self/status") -> bool:
    """Inspecciona CapEff en /proc/self/status buscando CAP_NET_ADMIN (bit 12)."""
    try:
        with open(ruta_proc_status, "r", encoding="utf-8", errors="ignore") as f_proc:
            for linea in f_proc:
                if linea.startswith("CapEff:"):
                    hex_cap = linea.split(":", 1)[1].strip()
                    mascara = int(hex_cap, 16)
                    return bool(mascara & (1 << CAP_NET_ADMIN_BIT))
    except Exception:
        pass
    return False


def tiene_privilegios_firewall() -> bool:
    """Verifica privilegios reales para operar el firewall del SO (Admin en Windows; root o CAP_NET_ADMIN en Linux)."""
    if os.name == "nt":
        try:
            windll = getattr(ctypes, "windll", None)
            if windll is None:
                return False
            return bool(windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    if str(sys.platform).startswith("linux"):
        geteuid = getattr(os, "geteuid", None)
        if callable(geteuid):
            try:
                if int(geteuid()) == 0:
                    return True
            except Exception:
                pass
        return _tiene_cap_net_admin_linux()

    return False


def detectar_backend_firewall(preferencia_linux: Optional[str] = None) -> str:
    """Auto-detecta el motor de firewall del SO respetando SOAR_LINUX_FIREWALL=auto|nftables|iptables."""
    if os.name == "nt":
        return BACKEND_WINDOWS_NETSH

    if str(sys.platform).startswith("linux"):
        pref_raw = (
            preferencia_linux
            if preferencia_linux is not None
            else getattr(configuracion, "soar_linux_firewall", "auto")
        )
        pref = (pref_raw or "auto").strip().lower()
        if pref not in ("auto", "nftables", "iptables"):
            pref = "auto"

        if pref == "nftables":
            return BACKEND_LINUX_NFTABLES if shutil.which("nft") else BACKEND_UNSUPPORTED

        if pref == "iptables":
            if shutil.which("iptables") or shutil.which("ip6tables"):
                return BACKEND_LINUX_IPTABLES
            return BACKEND_UNSUPPORTED

        # Modo auto: priorizar nftables y respaldar con iptables/ip6tables
        if shutil.which("nft"):
            return BACKEND_LINUX_NFTABLES
        if shutil.which("iptables") or shutil.which("ip6tables"):
            return BACKEND_LINUX_IPTABLES
        return BACKEND_UNSUPPORTED

    return BACKEND_UNSUPPORTED


def etiqueta_backend_firewall(backend: str) -> str:
    return ETIQUETAS_FIREWALL.get(backend, ETIQUETAS_FIREWALL[BACKEND_UNSUPPORTED])


def titulo_paso5_firewall(backend: str) -> str:
    return TITULOS_PASO5_FIREWALL.get(backend, TITULOS_PASO5_FIREWALL[BACKEND_UNSUPPORTED])


def obtener_info_motor_firewall(preferencia_linux: Optional[str] = None) -> dict[str, str]:
    backend = detectar_backend_firewall(preferencia_linux=preferencia_linux)
    return {
        "firewall_backend": backend,
        "firewall_label": etiqueta_backend_firewall(backend),
        "step5_title": titulo_paso5_firewall(backend),
    }


# --- Motor Windows: netsh advfirewall ---
def _ejecutar_netsh_detallado(argumentos: List[str], timeout: float = 3.0) -> tuple[Optional[int], str]:
    if os.name != "nt":
        return None, "Entorno no Windows (netsh no disponible)"
    try:
        proc = subprocess.run(
            ["netsh", "advfirewall", "firewall"] + list(argumentos),
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            creationflags=_flags_creacion_so(),
        )
        salida = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        return int(proc.returncode), salida[:200]
    except subprocess.TimeoutExpired:
        return None, "Tiempo de espera agotado (timeout) ejecutando netsh advfirewall"
    except Exception as exc:
        return None, str(exc)[:160]


def ejecutar_netsh_sincrono(argumentos: List[str]) -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Entorno no Windows (Regla gestionada en memoria)"
    codigo, salida = _ejecutar_netsh_detallado(argumentos, timeout=3.0)
    return codigo == 0, salida


def bloquear_ip_windows_netsh_sincrono(ip_str: str, es_permanente: bool = False) -> tuple[bool, str, str]:
    try:
        ip_canonica, _ = normalizar_y_validar_ip(ip_str)
    except ValueError:
        return False, nombre_regla_firewall_ip(ip_str), "Dirección IP inválida"

    nombre_regla = nombre_regla_firewall_ip(ip_canonica)
    ejecutar_netsh_sincrono(["delete", "rule", f"name={nombre_regla}"])
    desc = (
        "CyberShield SOAR IPS Bloqueo Manual Permanente"
        if es_permanente
        else "CyberShield SOAR IPS Cuarentena Temporal 15m"
    )

    # 1. Bloquear tráfico ENTRANTE de inmediato (requisito obligatorio para declarar mitigación real)
    exito_in, detalle_in = ejecutar_netsh_sincrono([
        "add", "rule",
        f"name={nombre_regla}",
        "dir=in",
        "action=block",
        f"remoteip={ip_canonica}",
        "enable=yes",
        "profile=any",
        f"description={desc}",
    ])
    if not exito_in:
        return (
            False,
            nombre_regla,
            detalle_in or "No se pudo aplicar regla entrante (dir=in) en Windows Firewall (requiere Administrador)",
        )

    # 2. Si es una IP LAN privada y la tabla ARP de Windows expiró, refrescar ARP L2 antes de cerrar salida L3
    if os.name == "nt":
        try:
            ip_obj = ipaddress.ip_address(ip_canonica)
            if ip_obj.is_private and not ip_canonica.startswith(_PREFIJOS_TESTBED):
                flags_arp = _flags_creacion_so()
                proc_arp = subprocess.run(
                    ["arp", "-a", ip_canonica],
                    shell=False,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=0.8,
                    creationflags=flags_arp,
                )
                if not _PATRON_MAC.search(proc_arp.stdout or ""):
                    subprocess.run(
                        ["ping", "-n", "1", "-w", "200", ip_canonica],
                        shell=False,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=0.5,
                        creationflags=flags_arp,
                    )
        except Exception:
            pass

    # 3. Bloquear también tráfico SALIENTE hacia el atacante
    ejecutar_netsh_sincrono([
        "add", "rule",
        f"name={nombre_regla}",
        "dir=out",
        "action=block",
        f"remoteip={ip_canonica}",
        "enable=yes",
        "profile=any",
        f"description={desc}",
    ])
    return True, nombre_regla, detalle_in


def desbloquear_ip_windows_netsh_sincrono(
    ip_str: str, nombre_regla: Optional[str] = None
) -> tuple[bool, str, str]:
    """
    Elimina la regla en Windows Firewall y distingue:
    - (True, "removed", detalle): regla eliminada con éxito (returncode 0)
    - (True, "not_found", detalle): la regla ya no existía en Windows Firewall
    - (False, "error", detalle): error real, falta de elevación o timeout
    """
    try:
        ip_canonica, _ = normalizar_y_validar_ip(ip_str)
    except ValueError:
        return False, "error", "Dirección IP inválida"

    regla = (nombre_regla or nombre_regla_firewall_ip(ip_canonica)).strip()
    if not regla or not _PATRON_REGLA_SEGURA.match(regla):
        return False, "error", "Nombre de regla inválido"

    codigo, salida = _ejecutar_netsh_detallado(["delete", "rule", f"name={regla}"], timeout=3.0)
    if codigo == 0:
        return True, "removed", salida or f"Regla {regla} eliminada de Windows Firewall"

    if codigo is None:
        return False, "error", salida or "Error o timeout ejecutando netsh advfirewall"

    salida_norm = _normalizar_texto_diagnostico(salida)
    if _es_error_permisos(salida_norm):
        return False, "error", salida or "Privilegios de Administrador requeridos en Windows Firewall"

    indicadores_ausente = (
        "no rules match",
        "ninguna regla coincide",
        "no hay reglas que coincidan",
        "no se encontr",
        "rule not found",
        "does not exist",
        "no existe",
    )
    if any(ind in salida_norm for ind in indicadores_ausente):
        return True, "not_found", salida or f"Regla {regla} ya inexistente en Windows Firewall"

    return False, "error", salida or f"Error al eliminar regla en Windows Firewall (código {codigo})"


def purgar_reglas_windows_netsh_sincrono(reglas_conocidas: Optional[List[str]] = None) -> int:
    """Candado 4 / Purga huérfanas Windows: elimina todas las reglas CyberShield_Block_*."""
    eliminadas = 0
    reglas_a_borrar = set(reglas_conocidas or [])

    if os.name == "nt":
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"Remove-NetFirewallRule -DisplayName '{PREFIJO_REGLA_FIREWALL}*' -ErrorAction SilentlyContinue",
                ],
                shell=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=4.0,
                creationflags=_flags_creacion_so(),
            )
            if proc.returncode == 0:
                eliminadas += 1
        except Exception:
            pass

    for regla in reglas_a_borrar:
        if regla.startswith(PREFIJO_REGLA_FIREWALL) and _PATRON_REGLA_SEGURA.match(regla):
            ok, _ = ejecutar_netsh_sincrono(["delete", "rule", f"name={regla}"])
            if ok:
                eliminadas += 1

    return eliminadas


# --- Motor Linux 1: nftables (tabla aislada inet cybershield_soar) ---
def _script_inicializacion_nftables() -> str:
    return (
        f"add table {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE}\n"
        f"add set {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} {NFT_SET_V4} {{ type ipv4_addr; }}\n"
        f"add set {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} {NFT_SET_V6} {{ type ipv6_addr; }}\n"
        f"add chain {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} input "
        f"{{ type filter hook input priority filter - 10; policy accept; }}\n"
        f"add chain {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} output "
        f"{{ type filter hook output priority filter - 10; policy accept; }}\n"
        f"flush chain {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} input\n"
        f"flush chain {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} output\n"
        f"add rule {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} input ip saddr @{NFT_SET_V4} drop\n"
        f"add rule {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} input ip6 saddr @{NFT_SET_V6} drop\n"
        f"add rule {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} output ip daddr @{NFT_SET_V4} drop\n"
        f"add rule {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE} output ip6 daddr @{NFT_SET_V6} drop\n"
    )


def _asegurar_tabla_nftables_sincrono() -> tuple[bool, str]:
    """Crea de forma idempotente la tabla aislada inet cybershield_soar sin alterar UFW/Firewalld/Docker."""
    try:
        proc_list = subprocess.run(
            ["nft", "list", "table", NFT_TABLA_FAMILIA, NFT_TABLA_NOMBRE],
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=2.0,
        )
        salida_list = proc_list.stdout or ""
        err_list = proc_list.stderr or ""
        if proc_list.returncode == 0 and all(
            token in salida_list
            for token in (
                NFT_SET_V4,
                NFT_SET_V6,
                f"ip saddr @{NFT_SET_V4}",
                f"ip6 saddr @{NFT_SET_V6}",
                f"ip daddr @{NFT_SET_V4}",
                f"ip6 daddr @{NFT_SET_V6}",
            )
        ):
            return True, "Tabla nftables inet cybershield_soar lista"
        if proc_list.returncode != 0 and _es_error_permisos(_normalizar_texto_diagnostico(err_list)):
            return False, err_list.strip()[:200] or "Sin privilegios para operar nftables"
    except subprocess.TimeoutExpired:
        return False, "Tiempo de espera agotado (timeout) verificando tabla nftables"
    except Exception as exc:
        return False, str(exc)[:160]

    try:
        proc_init = subprocess.run(
            ["nft", "-f", "-"],
            input=_script_inicializacion_nftables(),
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=3.0,
        )
        salida_init = ((proc_init.stdout or "") + " " + (proc_init.stderr or "")).strip()
        if proc_init.returncode != 0:
            return False, salida_init[:200] or f"Error inicializando tabla nftables (código {proc_init.returncode})"
        return True, "Tabla nftables inet cybershield_soar inicializada"
    except subprocess.TimeoutExpired:
        return False, "Tiempo de espera agotado (timeout) inicializando tabla nftables"
    except Exception as exc:
        return False, str(exc)[:160]


def bloquear_ip_nftables_sincrono(ip_str: str, es_permanente: bool = False) -> tuple[bool, str, str]:
    try:
        ip_canonica, version = normalizar_y_validar_ip(ip_str)
    except ValueError:
        return False, nombre_regla_firewall_ip(ip_str), "Dirección IP inválida"

    nombre_regla = nombre_regla_firewall_ip(ip_canonica)
    if not tiene_privilegios_firewall():
        return (
            False,
            nombre_regla,
            "Sin privilegios reales de firewall en Linux (requiere root o CAP_NET_ADMIN para nftables)",
        )
    if not shutil.which("nft"):
        return False, nombre_regla, "Binario 'nft' no encontrado en el sistema"

    ok_tabla, det_tabla = _asegurar_tabla_nftables_sincrono()
    if not ok_tabla:
        return False, nombre_regla, det_tabla

    nombre_set = NFT_SET_V6 if version == 6 else NFT_SET_V4
    try:
        proc = subprocess.run(
            [
                "nft",
                "add",
                "element",
                NFT_TABLA_FAMILIA,
                NFT_TABLA_NOMBRE,
                nombre_set,
                f"{{ {ip_canonica} }}",
            ],
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=3.0,
        )
        salida = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        if proc.returncode != 0:
            return False, nombre_regla, salida[:200] or f"Error en nft add element (código {proc.returncode})"
        modalidad = "Permanente" if es_permanente else "TTL 15m"
        return (
            True,
            nombre_regla,
            f"IP {ip_canonica} bloqueada en nftables {NFT_TABLA_FAMILIA} {NFT_TABLA_NOMBRE}/{nombre_set} ({modalidad})",
        )
    except subprocess.TimeoutExpired:
        return False, nombre_regla, "Tiempo de espera agotado (timeout) ejecutando nft add element"
    except Exception as exc:
        return False, nombre_regla, str(exc)[:160]


def desbloquear_ip_nftables_sincrono(
    ip_str: str, nombre_regla: Optional[str] = None
) -> tuple[bool, str, str]:
    try:
        ip_canonica, version = normalizar_y_validar_ip(ip_str)
    except ValueError:
        return False, "error", "Dirección IP inválida"

    if not tiene_privilegios_firewall():
        return (
            False,
            "error",
            "Sin privilegios reales de firewall en Linux (requiere root o CAP_NET_ADMIN para nftables)",
        )
    if not shutil.which("nft"):
        return False, "error", "Binario 'nft' no encontrado en el sistema"

    nombre_set = NFT_SET_V6 if version == 6 else NFT_SET_V4
    try:
        proc = subprocess.run(
            [
                "nft",
                "delete",
                "element",
                NFT_TABLA_FAMILIA,
                NFT_TABLA_NOMBRE,
                nombre_set,
                f"{{ {ip_canonica} }}",
            ],
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=3.0,
        )
        salida = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        if proc.returncode == 0:
            return True, "removed", salida[:200] or f"Elemento {ip_canonica} eliminado de nftables/{nombre_set}"

        salida_norm = _normalizar_texto_diagnostico(salida)
        if _es_error_permisos(salida_norm):
            return False, "error", salida[:200] or "Sin privilegios para eliminar elemento en nftables"

        indicadores_ausente = (
            "no such file or directory",
            "does not exist",
            "not found",
            "no existe",
        )
        if any(ind in salida_norm for ind in indicadores_ausente):
            return True, "not_found", salida[:200] or f"Elemento {ip_canonica} ya inexistente en nftables/{nombre_set}"

        return False, "error", salida[:200] or f"Error en nft delete element (código {proc.returncode})"
    except subprocess.TimeoutExpired:
        return False, "error", "Tiempo de espera agotado (timeout) ejecutando nft delete element"
    except Exception as exc:
        return False, "error", str(exc)[:160]


def purgar_reglas_nftables_sincrono() -> int:
    """Candado 4 / Purga huérfanas nftables: elimina únicamente la tabla aislada inet cybershield_soar."""
    if not tiene_privilegios_firewall() or not shutil.which("nft"):
        return 0
    try:
        proc = subprocess.run(
            ["nft", "delete", "table", NFT_TABLA_FAMILIA, NFT_TABLA_NOMBRE],
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=3.0,
        )
        return 1 if proc.returncode == 0 else 0
    except Exception:
        return 0


# --- Motor Linux 2: iptables / ip6tables (cadenas dedicadas CYBERSHIELD_IN / CYBERSHIELD_OUT) ---
def _ejecutar_iptables(binario: str, args: List[str], timeout: float = 3.0) -> tuple[Optional[int], str]:
    try:
        proc = subprocess.run(
            [binario, "-w", "3"] + list(args),
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        salida = ((proc.stdout or "") + " " + (proc.stderr or "")).strip()
        return int(proc.returncode), salida[:200]
    except subprocess.TimeoutExpired:
        return None, f"Tiempo de espera agotado (timeout) ejecutando {binario}"
    except Exception as exc:
        return None, str(exc)[:160]


def _asegurar_cadenas_iptables_sincrono(binario: str) -> tuple[bool, str]:
    """Crea cadenas dedicadas CYBERSHIELD_IN y CYBERSHIELD_OUT y las enlaza al inicio de INPUT/OUTPUT."""
    for cadena_propia, cadena_base in ((IPTABLES_CADENA_IN, "INPUT"), (IPTABLES_CADENA_OUT, "OUTPUT")):
        cod_c, sal_c = _ejecutar_iptables(binario, ["-C", cadena_base, "-j", cadena_propia])
        if cod_c == 0:
            continue
        if cod_c is None:
            return False, sal_c
        if _es_error_permisos(_normalizar_texto_diagnostico(sal_c)):
            return False, sal_c or f"Sin privilegios para operar {binario}"

        cod_n, sal_n = _ejecutar_iptables(binario, ["-N", cadena_propia])
        if cod_n is None:
            return False, sal_n
        sal_n_norm = _normalizar_texto_diagnostico(sal_n)
        if cod_n != 0 and "chain already exists" not in sal_n_norm and "already exists" not in sal_n_norm:
            return False, sal_n or f"No se pudo crear cadena {cadena_propia} en {binario}"

        cod_i, sal_i = _ejecutar_iptables(binario, ["-I", cadena_base, "1", "-j", cadena_propia])
        if cod_i != 0:
            return False, sal_i or f"No se pudo enlazar {cadena_propia} en {cadena_base} ({binario})"

    return True, f"Cadenas {IPTABLES_CADENA_IN}/{IPTABLES_CADENA_OUT} activas en {binario}"


def bloquear_ip_iptables_sincrono(ip_str: str, es_permanente: bool = False) -> tuple[bool, str, str]:
    try:
        ip_canonica, version = normalizar_y_validar_ip(ip_str)
    except ValueError:
        return False, nombre_regla_firewall_ip(ip_str), "Dirección IP inválida"

    nombre_regla = nombre_regla_firewall_ip(ip_canonica)
    binario = "ip6tables" if version == 6 else "iptables"

    if not tiene_privilegios_firewall():
        return (
            False,
            nombre_regla,
            f"Sin privilegios reales de firewall en Linux (requiere root o CAP_NET_ADMIN para {binario})",
        )
    if not shutil.which(binario):
        return False, nombre_regla, f"Binario '{binario}' no encontrado en el sistema"

    ok_cad, det_cad = _asegurar_cadenas_iptables_sincrono(binario)
    if not ok_cad:
        return False, nombre_regla, det_cad

    # 1. Bloquear tráfico ENTRANTE con chequeo -C para evitar duplicados (requisito obligatorio)
    cod_check_in, sal_check_in = _ejecutar_iptables(binario, ["-C", IPTABLES_CADENA_IN, "-s", ip_canonica, "-j", "DROP"])
    if cod_check_in is None:
        return False, nombre_regla, sal_check_in
    if cod_check_in != 0:
        if _es_error_permisos(_normalizar_texto_diagnostico(sal_check_in)):
            return False, nombre_regla, sal_check_in
        cod_in, sal_in = _ejecutar_iptables(binario, ["-I", IPTABLES_CADENA_IN, "1", "-s", ip_canonica, "-j", "DROP"])
        if cod_in != 0:
            return False, nombre_regla, sal_in or f"Error aplicando regla entrante en {binario}/{IPTABLES_CADENA_IN}"

    # 2. Bloquear tráfico SALIENTE con chequeo -C para evitar duplicados
    cod_check_out, sal_check_out = _ejecutar_iptables(binario, ["-C", IPTABLES_CADENA_OUT, "-d", ip_canonica, "-j", "DROP"])
    if cod_check_out is not None and cod_check_out != 0:
        if not _es_error_permisos(_normalizar_texto_diagnostico(sal_check_out)):
            _ejecutar_iptables(binario, ["-I", IPTABLES_CADENA_OUT, "1", "-d", ip_canonica, "-j", "DROP"])

    modalidad = "Permanente" if es_permanente else "TTL 15m"
    return (
        True,
        nombre_regla,
        f"IP {ip_canonica} bloqueada en {binario} ({IPTABLES_CADENA_IN}/{IPTABLES_CADENA_OUT}, {modalidad})",
    )


def desbloquear_ip_iptables_sincrono(
    ip_str: str, nombre_regla: Optional[str] = None
) -> tuple[bool, str, str]:
    try:
        ip_canonica, version = normalizar_y_validar_ip(ip_str)
    except ValueError:
        return False, "error", "Dirección IP inválida"

    binario = "ip6tables" if version == 6 else "iptables"
    if not tiene_privilegios_firewall():
        return (
            False,
            "error",
            f"Sin privilegios reales de firewall en Linux (requiere root o CAP_NET_ADMIN para {binario})",
        )
    if not shutil.which(binario):
        return False, "error", f"Binario '{binario}' no encontrado en el sistema"

    indicadores_ausente = (
        "bad rule",
        "does a matching rule exist",
        "no chain/target/match",
        "does not exist",
        "cannot find",
        "no existe",
    )

    eliminadas = 0
    for cadena, flag_ip in ((IPTABLES_CADENA_IN, "-s"), (IPTABLES_CADENA_OUT, "-d")):
        for _ in range(MAX_ITERACIONES_LIMPIEZA_IPTABLES):
            codigo, salida = _ejecutar_iptables(binario, ["-D", cadena, flag_ip, ip_canonica, "-j", "DROP"])
            if codigo == 0:
                eliminadas += 1
                continue
            if codigo is None:
                return False, "error", salida or f"Timeout ejecutando {binario} -D"
            salida_norm = _normalizar_texto_diagnostico(salida)
            if _es_error_permisos(salida_norm):
                return False, "error", salida or f"Sin privilegios para desbloquear en {binario}"
            if any(ind in salida_norm for ind in indicadores_ausente):
                break
            return False, "error", salida or f"Error al eliminar regla en {binario}/{cadena} (código {codigo})"

    if eliminadas > 0:
        return True, "removed", f"{eliminadas} regla(s) eliminadas en {binario} para {ip_canonica}"
    return True, "not_found", f"No existían reglas activas en {binario} para {ip_canonica}"


def purgar_reglas_iptables_sincrono() -> int:
    """Candado 4 / Purga huérfanas iptables: desenlaza, vacía (-F) y borra (-X) SOLO CYBERSHIELD_IN/OUT (nunca -F global)."""
    if not tiene_privilegios_firewall():
        return 0

    operaciones = 0
    for binario in ("iptables", "ip6tables"):
        if not shutil.which(binario):
            continue
        for cadena_propia, cadena_base in ((IPTABLES_CADENA_IN, "INPUT"), (IPTABLES_CADENA_OUT, "OUTPUT")):
            # 1. Desenlazar todas las referencias desde INPUT / OUTPUT
            for _ in range(MAX_ITERACIONES_LIMPIEZA_IPTABLES):
                cod_d, _ = _ejecutar_iptables(binario, ["-D", cadena_base, "-j", cadena_propia])
                if cod_d == 0:
                    operaciones += 1
                else:
                    break
            # 2. Vaciar únicamente la cadena dedicada de CyberShield (NUNCA flush global)
            cod_f, _ = _ejecutar_iptables(binario, ["-F", cadena_propia])
            if cod_f == 0:
                operaciones += 1
            # 3. Eliminar únicamente la cadena dedicada de CyberShield
            cod_x, _ = _ejecutar_iptables(binario, ["-X", cadena_propia])
            if cod_x == 0:
                operaciones += 1

    return operaciones


# --- Despachador Multiplataforma Unificado ---
def bloquear_ip_firewall_sincrono(
    ip_str: str,
    es_permanente: bool = False,
    preferencia_linux: Optional[str] = None,
) -> tuple[bool, str, str]:
    backend = detectar_backend_firewall(preferencia_linux=preferencia_linux)
    if backend == BACKEND_WINDOWS_NETSH:
        return bloquear_ip_windows_netsh_sincrono(ip_str, es_permanente=es_permanente)
    if backend == BACKEND_LINUX_NFTABLES:
        return bloquear_ip_nftables_sincrono(ip_str, es_permanente=es_permanente)
    if backend == BACKEND_LINUX_IPTABLES:
        return bloquear_ip_iptables_sincrono(ip_str, es_permanente=es_permanente)
    return (
        False,
        nombre_regla_firewall_ip(ip_str),
        "Sistema operativo o motor de firewall no soportado (modo solo investigación)",
    )


def desbloquear_ip_firewall_sincrono(
    ip_str: str,
    nombre_regla: Optional[str] = None,
    preferencia_linux: Optional[str] = None,
) -> tuple[bool, str, str]:
    backend = detectar_backend_firewall(preferencia_linux=preferencia_linux)
    if backend == BACKEND_WINDOWS_NETSH:
        return desbloquear_ip_windows_netsh_sincrono(ip_str, nombre_regla=nombre_regla)
    if backend == BACKEND_LINUX_NFTABLES:
        return desbloquear_ip_nftables_sincrono(ip_str, nombre_regla=nombre_regla)
    if backend == BACKEND_LINUX_IPTABLES:
        return desbloquear_ip_iptables_sincrono(ip_str, nombre_regla=nombre_regla)
    return (
        False,
        "error",
        "Sistema operativo o motor de firewall no soportado (no se pudo verificar eliminación de regla)",
    )


def purgar_todas_reglas_cybershield_sincrono(
    reglas_conocidas: Optional[List[str]] = None,
    preferencia_linux: Optional[str] = None,
) -> int:
    backend = detectar_backend_firewall(preferencia_linux=preferencia_linux)
    if backend == BACKEND_WINDOWS_NETSH:
        return purgar_reglas_windows_netsh_sincrono(reglas_conocidas=reglas_conocidas)
    if backend == BACKEND_LINUX_NFTABLES:
        return purgar_reglas_nftables_sincrono()
    if backend == BACKEND_LINUX_IPTABLES:
        return purgar_reglas_iptables_sincrono()
    return 0


# --- Red del SO: Gateways (Candado 1) y Resolución ARP/MAC LAN (Paso 2) ---
def detectar_gateways_so_sincrono() -> list[str]:
    """
    Detecta puertas de enlace reales del sistema operativo:
    - Windows: `route print 0.0.0.0`
    - Linux: `ip route show default`
    """
    gateways: list[str] = []

    if os.name == "nt":
        try:
            proc = subprocess.run(
                ["route", "print", "0.0.0.0"],
                shell=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=1.5,
                creationflags=_flags_creacion_so(),
            )
            for linea in (proc.stdout or "").splitlines():
                columnas = linea.split()
                if len(columnas) >= 4 and columnas[0] == "0.0.0.0" and columnas[1] == "0.0.0.0":
                    cand_gw = columnas[2].strip()
                    try:
                        ip_gw = ipaddress.ip_address(cand_gw)
                        if not ip_gw.is_loopback and not ip_gw.is_unspecified:
                            gw_str = str(ip_gw)
                            if gw_str not in gateways:
                                gateways.append(gw_str)
                    except ValueError:
                        pass
        except Exception:
            pass
    elif str(sys.platform).startswith("linux"):
        try:
            proc = subprocess.run(
                ["ip", "route", "show", "default"],
                shell=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=1.5,
            )
            for linea in (proc.stdout or "").splitlines():
                tokens = linea.split()
                if "via" in tokens:
                    idx_via = tokens.index("via")
                    if idx_via + 1 < len(tokens):
                        cand_gw = tokens[idx_via + 1].strip()
                        try:
                            ip_gw = ipaddress.ip_address(cand_gw)
                            if not ip_gw.is_loopback and not ip_gw.is_unspecified:
                                gw_str = str(ip_gw)
                                if gw_str not in gateways:
                                    gateways.append(gw_str)
                        except ValueError:
                            pass
        except Exception:
            pass

    return gateways


def _consultar_ip_neigh_linux(ip_canonica: str) -> tuple[bool, Optional[str]]:
    try:
        proc = subprocess.run(
            ["ip", "neigh", "show", ip_canonica],
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=1.0,
        )
        return True, _extraer_mac_normalizada(proc.stdout or "")
    except FileNotFoundError:
        return False, None
    except Exception:
        return True, None


def _consultar_arp_n_linux(ip_canonica: str) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["arp", "-n", ip_canonica],
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=1.0,
        )
        return _extraer_mac_normalizada(proc.stdout or "")
    except Exception:
        return None


def resolver_mac_lan_so_sincrono(ip_str: str) -> Optional[str]:
    """
    Resuelve la dirección MAC LAN del host y la normaliza a formato AA-BB-CC-DD-EE-FF:
    - Windows: `arp -a <ip>` -> si falta, `ping -n 1 -w 250 <ip>` + reintento `arp -a <ip>`
    - Linux: `ip neigh show <ip>` -> si falta, `ping -c 1 -W 1 <ip>` + reintento `ip neigh show <ip>`,
      con respaldo `arp -n <ip>`.
    """
    try:
        ip_canonica, version = normalizar_y_validar_ip(ip_str)
    except ValueError:
        return None

    if os.name == "nt":
        try:
            flags_arp = _flags_creacion_so()
            proc = subprocess.run(
                ["arp", "-a", ip_canonica],
                shell=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=1.0,
                creationflags=flags_arp,
            )
            mac = _extraer_mac_normalizada(proc.stdout or "")
            if not mac:
                subprocess.run(
                    ["ping", "-n", "1", "-w", "250", ip_canonica],
                    shell=False,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=0.6,
                    creationflags=flags_arp,
                )
                proc = subprocess.run(
                    ["arp", "-a", ip_canonica],
                    shell=False,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=1.0,
                    creationflags=flags_arp,
                )
                mac = _extraer_mac_normalizada(proc.stdout or "")
            return mac
        except Exception:
            return None

    if str(sys.platform).startswith("linux"):
        ip_disponible, mac = _consultar_ip_neigh_linux(ip_canonica)
        if mac:
            return mac

        if not ip_disponible:
            mac = _consultar_arp_n_linux(ip_canonica)
            if mac:
                return mac

        # Si la entrada expiró, provocar resolución ARP/NDP L2 con 1 paquete ping acotado
        try:
            cmd_ping = (
                ["ping", "-6", "-c", "1", "-W", "1", ip_canonica]
                if version == 6
                else ["ping", "-c", "1", "-W", "1", ip_canonica]
            )
            subprocess.run(
                cmd_ping,
                shell=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=1.5,
            )
        except Exception:
            pass

        if ip_disponible:
            _, mac = _consultar_ip_neigh_linux(ip_canonica)
            if mac:
                return mac

        return _consultar_arp_n_linux(ip_canonica)

    return None
