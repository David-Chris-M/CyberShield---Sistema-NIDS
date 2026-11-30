"""
Suite permanente de validación del Módulo SOAR / IPS Multiplataforma de CyberShield Pyme.

100% aislada:
- Usa BD SQLite temporal en un directorio efímero (nunca toca backend/ddos_records.db).
- Establece SOAR_PURGE_ORPHAN_RULES_ON_STARTUP=false antes de importar backend.*.
- Usa mocks estrictos de subprocess.run y archivos temporales para Windows y Linux
  (nunca modifica el firewall real del equipo ni backend/lan_arp_cache.json).
"""

import asyncio
import atexit
from dataclasses import replace
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

# --- Aislamiento estricto ANTES de importar backend.* ---
_DIR_TMP_PRUEBA = tempfile.mkdtemp(prefix="cybershield_soar_test_")
_RUTA_BD_TMP = os.path.join(_DIR_TMP_PRUEBA, "test_soar.db").replace(os.sep, "/")
os.environ["DATABASE_URL"] = f"sqlite:///{_RUTA_BD_TMP}"
os.environ.setdefault("SOAR_ENABLE_EXTERNAL_ENRICHMENT", "false")
os.environ.setdefault("SOAR_PURGE_ORPHAN_RULES_ON_STARTUP", "false")

_DIR_RAIZ = os.path.dirname(os.path.abspath(__file__))
if not os.path.exists(os.path.join(_DIR_RAIZ, ".env")):
    os.environ.setdefault("ADMIN_USER", "admin")
    os.environ.setdefault("ADMIN_PASSWORD", "SoarTestPass-2026!")
    os.environ.setdefault("SENSOR_API_KEY", "SoarTestSensorKey-2026!")
    os.environ.setdefault("SOAR_MASTER_PASSWORD", "SoarTestMaster-2026!")
    os.environ.setdefault("SESSION_SECRET_KEY", "b" * 64)

from fastapi.testclient import TestClient  # noqa: E402

import demonio_servicio  # noqa: E402
from backend.base_datos import motor_bd  # noqa: E402
from backend import principal, soar_firewall  # noqa: E402


def _limpiar_tmp() -> None:
    try:
        motor_bd.dispose()
    except Exception:
        pass
    shutil.rmtree(_DIR_TMP_PRUEBA, ignore_errors=True)


atexit.register(_limpiar_tmp)


def _proc_ok(stdout: str = "", stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)


def _proc_err(returncode: int = 1, stdout: str = "", stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


class _RespuestaUrlFalsa:
    def __init__(self, payload: dict) -> None:
        self._bytes = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._bytes

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _resetear_estado_soar_en_memoria() -> None:
    principal._modulo_soar_activo = False
    principal._autobloqueo_soar_activo = True
    principal._cuarentena_activa.clear()
    principal._eventos_soar_recientes.clear()
    principal._cache_forense_lan.clear()
    principal._cache_forense_wan.clear()
    principal._cache_sans_isc.clear()
    principal._ultimas_ips_investigadas.clear()
    principal._contador_eventos_soar = 0


def ejecutar_suite_soar() -> bool:
    print("=" * 76)
    print("  CYBERSHIELD PYME - SUITE DE PRUEBAS SOAR / IPS MULTIPLATAFORMA (AISLADA)")
    print(f"  BD Temporal Aislada: {_RUTA_BD_TMP}")
    print("=" * 76)

    superadas = 0
    totales = 0

    def afirmar(nombre: str, condicion: bool, extra: str = "") -> None:
        nonlocal superadas, totales
        totales += 1
        if condicion:
            superadas += 1
            print(f"  [OK - PASS] {nombre} {extra}".rstrip())
        else:
            print(f"  [ERROR - FAIL] {nombre} {extra}".rstrip())

    try:
        # ------------------------------------------------------------------
        # 1. S-01: Verificación real al desbloquear en POST /api/soar/unblock
        # ------------------------------------------------------------------
        _resetear_estado_soar_en_memoria()
        modo_unblock = {"caso": "ok"}

        def _mock_subproc_s01(cmd, *args, **kwargs):
            assert kwargs.get("shell") is False, "subprocess.run debe usar shell=False"
            cmd_txt = " ".join(str(x) for x in cmd).lower()
            if "delete" in cmd_txt and "rule" in cmd_txt:
                if modo_unblock["caso"] == "permiso":
                    return _proc_err(1, "", "La operación solicitada requiere elevación (Ejecutar como administrador).")
                if modo_unblock["caso"] == "timeout":
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=3.0)
                if modo_unblock["caso"] == "ausente":
                    return _proc_err(1, "Ninguna regla coincide con los criterios especificados.", "")
                return _proc_ok("Aceptar.")
            return _proc_ok("Aceptar.")

        with patch.object(soar_firewall.os, "name", "nt"), \
             patch.object(soar_firewall.subprocess, "run", side_effect=_mock_subproc_s01), \
             patch.object(soar_firewall, "detectar_gateways_so_sincrono", return_value=["192.168.18.1"]), \
             patch.object(principal, "_purgar_todas_reglas_cybershield_sincrono", return_value=0):
            with TestClient(principal.aplicacion) as cliente:
                r_login = cliente.post(
                    "/api/auth/login",
                    json={
                        "usuario": principal.configuracion.usuario_admin,
                        "contrasena": principal.configuracion.clave_admin,
                    },
                )
                r_on = cliente.post(
                    "/api/soar/toggle",
                    json={"enabled": True, "master_password": principal.configuracion.clave_maestra_soar},
                )

                # Bloquear IP de prueba con mock exitoso
                ip_s01 = "203.0.113.44"
                r_blk = cliente.post(
                    "/api/soar/block",
                    json={"ip": ip_s01, "protocol": "TCP", "duration_mode": "permanent"},
                )
                bloqueo_ok = (r_blk.status_code == 200 and ip_s01 in principal._cuarentena_activa)

                # 1a. Error real / sin privilegios -> HTTP 503 conservando cuarentena y evento
                modo_unblock["caso"] = "permiso"
                r_unb_perm = cliente.post("/api/soar/unblock", json={"ip": ip_s01})
                ev_tras_perm = next((e for e in principal._eventos_soar_recientes if e.get("src_ip") == ip_s01), {})
                perm_ok = (
                    r_unb_perm.status_code == 503
                    and ip_s01 in principal._cuarentena_activa
                    and ev_tras_perm.get("is_blocked") is True
                )

                # 1b. Timeout -> HTTP 503 conservando cuarentena
                modo_unblock["caso"] = "timeout"
                r_unb_to = cliente.post("/api/soar/unblock", json={"ip": ip_s01})
                to_ok = (
                    r_unb_to.status_code == 503
                    and ip_s01 in principal._cuarentena_activa
                )

                # 1c. Regla ya inexistente -> HTTP 200 limpiando cuarentena y actualizando evento
                modo_unblock["caso"] = "ausente"
                r_unb_aus = cliente.post("/api/soar/unblock", json={"ip": ip_s01})
                ev_tras_aus = next((e for e in principal._eventos_soar_recientes if e.get("src_ip") == ip_s01), {})
                aus_ok = (
                    r_unb_aus.status_code == 200
                    and r_unb_aus.json().get("firewall_os_removed") is True
                    and ip_s01 not in principal._cuarentena_activa
                    and ev_tras_aus.get("is_blocked") is False
                )

                # 1d. Eliminación normal (rc=0) -> HTTP 200
                ip_s01_b = "203.0.113.45"
                modo_unblock["caso"] = "ok"
                r_blk_b = cliente.post(
                    "/api/soar/block",
                    json={"ip": ip_s01_b, "protocol": "UDP", "duration_mode": "15m"},
                )
                r_unb_ok = cliente.post("/api/soar/unblock", json={"ip": ip_s01_b})
                ok_normal = (
                    r_blk_b.status_code == 200
                    and r_unb_ok.status_code == 200
                    and r_unb_ok.json().get("firewall_os_removed") is True
                    and ip_s01_b not in principal._cuarentena_activa
                )

                # Apagar SOAR limpiamente antes de salir
                cliente.post(
                    "/api/soar/toggle",
                    json={"enabled": False, "master_password": principal.configuracion.clave_maestra_soar},
                )

        afirmar(
            "1. S-01: Verificación real al desbloquear (503 en fallo/timeout conservando cuarentena; 200 en éxito/ausente)",
            r_login.status_code == 200 and r_on.status_code == 200 and bloqueo_ok and perm_ok and to_ok and aus_ok and ok_normal,
            f"(Perm={r_unb_perm.status_code}, Timeout={r_unb_to.status_code}, Ausente={r_unb_aus.status_code}, OK={r_unb_ok.status_code})",
        )

        # ------------------------------------------------------------------
        # 2. S-02: Purga preventiva en arranque controlada por config y privilegios
        # ------------------------------------------------------------------
        _resetear_estado_soar_en_memoria()
        llamadas_purga = {"a": 0, "b": 0, "c": 0}
        evento_purga_c = threading.Event()

        def _contar_purga(clave: str):
            def _fn(reglas):
                llamadas_purga[clave] += 1
                if clave == "c":
                    evento_purga_c.set()
                return 1
            return _fn

        cfg_off = replace(principal.configuracion, soar_purge_orphan_rules_on_startup=False)
        cfg_on = replace(principal.configuracion, soar_purge_orphan_rules_on_startup=True)

        async def _probar_lifespan_s02(cfg_prueba, tiene_priv: bool, clave: str, esperar_evento: bool = False):
            escritor_tmp = principal.EscritorBaseDatos()
            gestor_tmp = principal.GestorConexiones(principal.telemetria, tiempo_espera_envio_s=1.0)
            with patch.object(principal, "configuracion", cfg_prueba), \
                 patch.object(principal, "escritor_bd", escritor_tmp), \
                 patch.object(principal, "gestor_conexiones", gestor_tmp), \
                 patch.object(principal, "_tiene_privilegios_firewall_soar", return_value=tiene_priv), \
                 patch.object(principal, "_purgar_todas_reglas_cybershield_sincrono", side_effect=_contar_purga(clave)):
                async with principal.ciclo_vida_servidor(principal.aplicacion):
                    if esperar_evento:
                        for _ in range(30):
                            if evento_purga_c.is_set():
                                break
                            await asyncio.sleep(0.05)
                    else:
                        await asyncio.sleep(0.1)

        # 2a. Config=false, privilegios=True -> NO debe purgar
        asyncio.run(_probar_lifespan_s02(cfg_off, True, "a"))
        # 2b. Config=true, privilegios=False -> NO debe purgar
        asyncio.run(_probar_lifespan_s02(cfg_on, False, "b"))
        # 2c. Config=true, privilegios=True -> SÍ ejecuta purga asíncrona no bloqueante
        asyncio.run(_probar_lifespan_s02(cfg_on, True, "c", esperar_evento=True))

        # Verificación de detección Linux CAP_NET_ADMIN vía /proc/self/status simulado
        ruta_cap_si = os.path.join(_DIR_TMP_PRUEBA, "proc_status_cap_si")
        ruta_cap_no = os.path.join(_DIR_TMP_PRUEBA, "proc_status_cap_no")
        with open(ruta_cap_si, "w", encoding="utf-8") as f_s:
            f_s.write("Name:\tpython3\nCapPrm:\t0000000000003000\nCapEff:\t0000000000003000\n")
        with open(ruta_cap_no, "w", encoding="utf-8") as f_n:
            f_n.write("Name:\tpython3\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n")
        cap_ok = (
            soar_firewall._tiene_cap_net_admin_linux(ruta_cap_si) is True
            and soar_firewall._tiene_cap_net_admin_linux(ruta_cap_no) is False
        )

        afirmar(
            "2. S-02: Purga preventiva en arranque (controlada por flag y privilegios + CAP_NET_ADMIN)",
            llamadas_purga["a"] == 0
            and llamadas_purga["b"] == 0
            and llamadas_purga["c"] == 1
            and cap_ok,
            f"(FlagOff={llamadas_purga['a']}, SinPriv={llamadas_purga['b']}, FlagOn+Priv={llamadas_purga['c']})",
        )

        # ------------------------------------------------------------------
        # 3. S-03: Caché negativo 60s ante timeout vs 1800s en éxito
        # ------------------------------------------------------------------
        principal._cache_forense_wan.clear()
        principal._cache_sans_isc.clear()
        cfg_ext_on = replace(principal.configuracion, soar_enable_external_enrichment=True)
        reloj = {"t": 1000.0}
        conteo_http = {"wan": 0, "sans": 0}
        modo_http = {"fallar": True}

        def _mock_urlopen_s03(req, timeout=1.5):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if "ipwho.is" in url:
                conteo_http["wan"] += 1
                if modo_http["fallar"]:
                    raise TimeoutError("timed out ipwho.is")
                return _RespuestaUrlFalsa({
                    "success": True,
                    "country": "Germany",
                    "connection": {"isp": "Hetzner Online GmbH", "org": "Hetzner", "asn": 24940},
                })
            if "isc.sans.edu" in url:
                conteo_http["sans"] += 1
                if modo_http["fallar"]:
                    raise TimeoutError("timed out sans")
                return _RespuestaUrlFalsa({
                    "ip": {"count": 15, "attacks": 3, "maxdate": "2026-11-20"}
                })
            raise AssertionError(f"URL inesperada en mock S-03: {url}")

        ip_pub_s03 = "93.184.216.34"
        with patch.object(principal, "configuracion", cfg_ext_on), \
             patch.object(principal.time, "monotonic", side_effect=lambda: reloj["t"]), \
             patch.object(principal.urllib.request, "urlopen", side_effect=_mock_urlopen_s03):
            # Timeout inicial en t=1000 -> TTL debe ser 60s
            res_wan_err = principal._consultar_paso3_wan_asn_sincrono(ip_pub_s03)
            res_sans_err = principal._consultar_paso4_sans_isc_sincrono(ip_pub_s03)
            ttl_wan_err = principal._cache_forense_wan[ip_pub_s03][1]
            ttl_sans_err = principal._cache_sans_isc[ip_pub_s03][1]

            # A t=1030 (30s < 60s) -> hit en caché negativo (sin nueva llamada HTTP)
            reloj["t"] = 1030.0
            principal._consultar_paso3_wan_asn_sincrono(ip_pub_s03)
            principal._consultar_paso4_sans_isc_sincrono(ip_pub_s03)
            hits_neg_ok = (conteo_http["wan"] == 1 and conteo_http["sans"] == 1)

            # A t=1061 (61s > 60s) con red restaurada -> reconsulta y cachea por 1800s
            reloj["t"] = 1061.0
            modo_http["fallar"] = False
            res_wan_ok = principal._consultar_paso3_wan_asn_sincrono(ip_pub_s03)
            res_sans_ok = principal._consultar_paso4_sans_isc_sincrono(ip_pub_s03)
            ttl_wan_ok = principal._cache_forense_wan[ip_pub_s03][1]
            ttl_sans_ok = principal._cache_sans_isc[ip_pub_s03][1]

            # A t=2000 (939s < 1800s) -> hit en caché positivo (sin nueva llamada HTTP)
            reloj["t"] = 2000.0
            principal._consultar_paso3_wan_asn_sincrono(ip_pub_s03)
            principal._consultar_paso4_sans_isc_sincrono(ip_pub_s03)
            hits_pos_ok = (conteo_http["wan"] == 2 and conteo_http["sans"] == 2)

        afirmar(
            "3. S-03: Caché negativo 60s ante timeout de ipwho.is/SANS vs 1800s en éxito",
            principal.TTL_CACHE_FORENSE_ERROR_SEG == 60.0
            and principal.TTL_CACHE_FORENSE_SEG == 1800.0
            and ttl_wan_err == 60.0
            and ttl_sans_err == 60.0
            and hits_neg_ok
            and ttl_wan_ok == 1800.0
            and ttl_sans_ok == 1800.0
            and res_wan_ok.get("country") == "Germany"
            and res_sans_ok.get("reports") == 15
            and res_wan_err.get("country") == "Desconocido"
            and res_sans_err.get("reports") == 0
            and hits_pos_ok,
            f"(TTL_err={ttl_wan_err}/{ttl_sans_err}s | TTL_ok={ttl_wan_ok}/{ttl_sans_ok}s | Calls={conteo_http})",
        )

        # ------------------------------------------------------------------
        # 4. S-04: 16 hilos concurrentes sobre _guardar_mac_lan_persistente (escritura atómica)
        # ------------------------------------------------------------------
        dir_arp_tmp = os.path.join(_DIR_TMP_PRUEBA, "arp_concurrent")
        os.makedirs(dir_arp_tmp, exist_ok=True)
        ruta_arp_tmp = os.path.join(dir_arp_tmp, "lan_arp_cache.json")
        memoria_arp_aislada: dict[str, str] = {}
        barrera = threading.Barrier(16)
        errores_hilos: list[Exception] = []

        def _trabajador_arp(idx: int) -> None:
            try:
                barrera.wait(timeout=5.0)
                ip_h = f"192.168.77.{idx + 10}"
                mac_h = f"AA-BB-CC-DD-EE-{idx:02X}"
                principal._guardar_mac_lan_persistente(ip_h, mac_h)
            except Exception as exc:
                errores_hilos.append(exc)

        with patch.object(principal, "_ARCHIVO_CACHE_ARP_LAN", ruta_arp_tmp), \
             patch.object(principal, "_memoria_arp_lan_persistente", memoria_arp_aislada):
            hilos = [threading.Thread(target=_trabajador_arp, args=(i,)) for i in range(16)]
            for h in hilos:
                h.start()
            for h in hilos:
                h.join(timeout=10.0)

        datos_arp_disco = {}
        if os.path.exists(ruta_arp_tmp):
            with open(ruta_arp_tmp, encoding="utf-8") as f_arp:
                datos_arp_disco = json.load(f_arp)
        temporales_sobrantes = [n for n in os.listdir(dir_arp_tmp) if n.endswith(".tmp")]
        esperados_16 = {f"192.168.77.{i + 10}": f"AA-BB-CC-DD-EE-{i:02X}" for i in range(16)}

        afirmar(
            "4. S-04: 16 hilos concurrentes sobre _guardar_mac_lan_persistente (JSON atómico íntegro)",
            not errores_hilos
            and datos_arp_disco == esperados_16
            and len(temporales_sobrantes) == 0,
            f"(Registros={len(datos_arp_disco)}/16 | TmpRestantes={len(temporales_sobrantes)})",
        )

        # ------------------------------------------------------------------
        # 5. Linux nftables: tabla aislada inet cybershield_soar, IPv4/IPv6, desbloqueo y Candado 4
        # ------------------------------------------------------------------
        comandos_nft: list[tuple[list[str], str]] = []
        estado_nft = {"tabla_creada": False, "v4": set(), "v6": set()}

        def _mock_nft_subproc(cmd, *args, **kwargs):
            assert kwargs.get("shell") is False, "nft debe ejecutarse con shell=False"
            entrada = kwargs.get("input") or ""
            comandos_nft.append((list(cmd), entrada))
            if cmd[:3] == ["nft", "list", "table"]:
                if estado_nft["tabla_creada"]:
                    return _proc_ok(
                        "table inet cybershield_soar {\n"
                        "  set blocked_v4 { type ipv4_addr; }\n"
                        "  set blocked_v6 { type ipv6_addr; }\n"
                        "  chain input { type filter hook input priority filter - 10; policy accept; ip saddr @blocked_v4 drop; ip6 saddr @blocked_v6 drop; }\n"
                        "  chain output { type filter hook output priority filter - 10; policy accept; ip daddr @blocked_v4 drop; ip6 daddr @blocked_v6 drop; }\n"
                        "}\n"
                    )
                return _proc_err(1, "", "Error: No such file or directory")
            if cmd == ["nft", "-f", "-"]:
                estado_nft["tabla_creada"] = True
                return _proc_ok()
            if cmd[:5] == ["nft", "add", "element", "inet", "cybershield_soar"]:
                nombre_set = cmd[5]
                ip_el = cmd[6].strip("{ }")
                if nombre_set == "blocked_v4":
                    estado_nft["v4"].add(ip_el)
                elif nombre_set == "blocked_v6":
                    estado_nft["v6"].add(ip_el)
                return _proc_ok()
            if cmd[:5] == ["nft", "delete", "element", "inet", "cybershield_soar"]:
                nombre_set = cmd[5]
                ip_el = cmd[6].strip("{ }")
                conjunto = estado_nft["v4"] if nombre_set == "blocked_v4" else estado_nft["v6"]
                if ip_el in conjunto:
                    conjunto.remove(ip_el)
                    return _proc_ok()
                return _proc_err(1, "", "Error: Could not process rule: No such file or directory")
            if cmd == ["nft", "delete", "table", "inet", "cybershield_soar"]:
                estado_nft["tabla_creada"] = False
                estado_nft["v4"].clear()
                estado_nft["v6"].clear()
                return _proc_ok()
            return _proc_err(1, "", f"Comando nft inesperado: {cmd}")

        which_nft = lambda b: f"/usr/sbin/{b}" if b in ("nft", "iptables", "ip6tables") else None
        with patch.object(soar_firewall.os, "name", "posix"), \
             patch.object(soar_firewall.sys, "platform", "linux"), \
             patch.object(soar_firewall.shutil, "which", side_effect=which_nft), \
             patch.object(soar_firewall.subprocess, "run", side_effect=_mock_nft_subproc):
            info_nft = soar_firewall.obtener_info_motor_firewall("auto")

            # Sin privilegios -> fail-safe sin tocar subprocess
            with patch.object(soar_firewall, "tiene_privilegios_firewall", return_value=False):
                ok_sin_priv, _, det_sin_priv = soar_firewall.bloquear_ip_firewall_sincrono("203.0.113.10", False, "auto")
                unb_sin_priv, est_sp, _ = soar_firewall.desbloquear_ip_firewall_sincrono("203.0.113.10", None, "auto")
            fail_safe_nft_ok = (not ok_sin_priv and not unb_sin_priv and est_sp == "error" and len(comandos_nft) == 0 and "CAP_NET_ADMIN" in det_sin_priv)

            # Con privilegios -> IPv4, IPv6, unblock, not_found, Candado 4
            with patch.object(soar_firewall, "tiene_privilegios_firewall", return_value=True):
                ok_v4, r_v4, _ = soar_firewall.bloquear_ip_firewall_sincrono("203.0.113.10", False, "auto")
                ok_v6, r_v6, _ = soar_firewall.bloquear_ip_firewall_sincrono("2001:db8::99", True, "auto")
                unb_v4, est_v4, _ = soar_firewall.desbloquear_ip_firewall_sincrono("203.0.113.10", r_v4, "auto")
                unb_v4_2, est_v4_2, _ = soar_firewall.desbloquear_ip_firewall_sincrono("203.0.113.10", r_v4, "auto")
                purg_nft = soar_firewall.purgar_todas_reglas_cybershield_sincrono([], "auto")

        scripts_init = [inp for c, inp in comandos_nft if c == ["nft", "-f", "-"]]
        script_ok = (
            len(scripts_init) == 1
            and "add table inet cybershield_soar" in scripts_init[0]
            and "type ipv4_addr" in scripts_init[0]
            and "type ipv6_addr" in scripts_init[0]
            and "priority filter - 10; policy accept;" in scripts_init[0]
            and "flush ruleset" not in scripts_init[0]
        )
        tiene_delete_table = any(c == ["nft", "delete", "table", "inet", "cybershield_soar"] for c, _ in comandos_nft)

        afirmar(
            "5. Linux nftables: tabla aislada inet cybershield_soar, IPv4/IPv6, desbloqueo y Candado 4",
            info_nft["firewall_backend"] == "linux_nftables"
            and info_nft["firewall_label"] == "Linux Firewall (nftables)"
            and info_nft["step5_title"] == "Acción en Firewall (nftables)"
            and fail_safe_nft_ok
            and ok_v4 and ok_v6
            and unb_v4 and est_v4 == "removed"
            and unb_v4_2 and est_v4_2 == "not_found"
            and purg_nft == 1
            and script_ok
            and tiene_delete_table
            and not estado_nft["tabla_creada"],
            f"(Comandos={len(comandos_nft)} | InitScript={len(scripts_init)} | DeleteTable={tiene_delete_table})",
        )

        # ------------------------------------------------------------------
        # 6. Linux iptables / ip6tables: cadenas CYBERSHIELD_IN/OUT, -C idempotencia y Candado 4 sin -F global
        # ------------------------------------------------------------------
        comandos_ipt: list[list[str]] = []
        estado_ipt = {
            "iptables": {"chains": {"INPUT", "OUTPUT"}, "rules": []},
            "ip6tables": {"chains": {"INPUT", "OUTPUT"}, "rules": []},
        }

        def _mock_ipt_subproc(cmd, *args, **kwargs):
            assert kwargs.get("shell") is False, "iptables debe ejecutarse con shell=False"
            comandos_ipt.append(list(cmd))
            binario = cmd[0]
            st = estado_ipt[binario]
            # Saltar ["-w", "3"]
            op_args = cmd[3:] if len(cmd) >= 3 and cmd[1] == "-w" else cmd[1:]
            op = op_args[0]
            if op == "-N":
                ch = op_args[1]
                if ch in st["chains"]:
                    return _proc_err(1, "", "iptables: Chain already exists.")
                st["chains"].add(ch)
                return _proc_ok()
            if op == "-C":
                spec = tuple(op_args[1:])
                if spec in st["rules"]:
                    return _proc_ok()
                return _proc_err(1, "", "iptables: Bad rule (does a matching rule exist in that chain?).")
            if op == "-I":
                # -I CHAIN 1 ... -> regla almacenada sin posición "1"
                ch = op_args[1]
                resto = op_args[3:] if len(op_args) > 2 and op_args[2].isdigit() else op_args[2:]
                spec = (ch, *resto)
                st["rules"].append(spec)
                return _proc_ok()
            if op == "-D":
                spec = tuple(op_args[1:])
                if spec in st["rules"]:
                    st["rules"].remove(spec)
                    return _proc_ok()
                return _proc_err(1, "", "iptables: Bad rule (does a matching rule exist in that chain?).")
            if op == "-F":
                assert len(op_args) == 2 and op_args[1] in ("CYBERSHIELD_IN", "CYBERSHIELD_OUT"), (
                    f"PROHIBIDO -F global o sobre cadena ajena: {cmd}"
                )
                ch = op_args[1]
                if ch not in st["chains"]:
                    return _proc_err(1, "", "iptables: No chain/target/match by that name.")
                st["rules"] = [r for r in st["rules"] if r[0] != ch]
                return _proc_ok()
            if op == "-X":
                ch = op_args[1]
                if ch not in st["chains"]:
                    return _proc_err(1, "", "iptables: No chain/target/match by that name.")
                st["chains"].discard(ch)
                return _proc_ok()
            return _proc_err(1, "", f"Operación iptables inesperada: {cmd}")

        which_ipt = lambda b: f"/usr/sbin/{b}" if b in ("iptables", "ip6tables") else None
        with patch.object(soar_firewall.os, "name", "posix"), \
             patch.object(soar_firewall.sys, "platform", "linux"), \
             patch.object(soar_firewall.shutil, "which", side_effect=which_ipt), \
             patch.object(soar_firewall, "tiene_privilegios_firewall", return_value=True), \
             patch.object(soar_firewall.subprocess, "run", side_effect=_mock_ipt_subproc):
            info_ipt = soar_firewall.obtener_info_motor_firewall("auto")
            ok_i1, _, _ = soar_firewall.bloquear_ip_firewall_sincrono("203.0.113.20", False, "auto")
            reglas_tras_1 = list(estado_ipt["iptables"]["rules"])
            # Repetir bloqueo de la misma IP -> -C evita duplicados
            ok_i2, _, _ = soar_firewall.bloquear_ip_firewall_sincrono("203.0.113.20", False, "auto")
            reglas_tras_2 = list(estado_ipt["iptables"]["rules"])
            # Bloquear IPv6 -> ip6tables
            ok_i6, _, _ = soar_firewall.bloquear_ip_firewall_sincrono("2001:db8::77", True, "auto")
            # Desbloquear IPv4
            unb_i1, est_i1, _ = soar_firewall.desbloquear_ip_firewall_sincrono("203.0.113.20", None, "auto")
            unb_i2, est_i2, _ = soar_firewall.desbloquear_ip_firewall_sincrono("203.0.113.20", None, "auto")
            # Candado 4: purga aislada
            purg_ipt = soar_firewall.purgar_todas_reglas_cybershield_sincrono([], "auto")

        hubo_flush_global = any(
            "-F" in c and (c.index("-F") == len(c) - 1 or c[c.index("-F") + 1] not in ("CYBERSHIELD_IN", "CYBERSHIELD_OUT"))
            for c in comandos_ipt
        )
        cadenas_limpias = (
            "CYBERSHIELD_IN" not in estado_ipt["iptables"]["chains"]
            and "CYBERSHIELD_OUT" not in estado_ipt["iptables"]["chains"]
            and "CYBERSHIELD_IN" not in estado_ipt["ip6tables"]["chains"]
            and "CYBERSHIELD_OUT" not in estado_ipt["ip6tables"]["chains"]
            and len(estado_ipt["iptables"]["rules"]) == 0
            and len(estado_ipt["ip6tables"]["rules"]) == 0
        )

        # También comprobar SO no soportado (darwin -> unsupported)
        with patch.object(soar_firewall.os, "name", "posix"), \
             patch.object(soar_firewall.sys, "platform", "darwin"):
            info_unsup = soar_firewall.obtener_info_motor_firewall("auto")
            ok_unsup, _, _ = soar_firewall.bloquear_ip_firewall_sincrono("203.0.113.20", False, "auto")

        afirmar(
            "6. Linux iptables/ip6tables: CYBERSHIELD_IN/OUT, idempotencia -C, desbloqueo y Candado 4 sin -F global",
            info_ipt["firewall_backend"] == "linux_iptables"
            and info_ipt["firewall_label"] == "Linux Firewall (iptables)"
            and info_ipt["step5_title"] == "Acción en Firewall (iptables)"
            and ok_i1 and ok_i2 and ok_i6
            and reglas_tras_1 == reglas_tras_2
            and unb_i1 and est_i1 == "removed"
            and unb_i2 and est_i2 == "not_found"
            and purg_ipt > 0
            and not hubo_flush_global
            and cadenas_limpias
            and info_unsup["firewall_backend"] == "unsupported"
            and not ok_unsup,
            f"(Idempotencia={len(reglas_tras_1)}=={len(reglas_tras_2)} | FlushGlobal={hubo_flush_global} | PurgaOps={purg_ipt})",
        )

        # ------------------------------------------------------------------
        # 7. Linux ip route (gateway no-.1 en Candado 1) e ip neigh (MAC AA-BB-CC-DD-EE-FF + fallback arp -n)
        # ------------------------------------------------------------------
        intentos_neigh = {"n": 0, "ping": 0}

        def _mock_linux_net(cmd, *args, **kwargs):
            assert kwargs.get("shell") is False
            if cmd == ["ip", "route", "show", "default"]:
                return _proc_ok(
                    "default via 192.168.50.254 dev eth0 proto dhcp src 192.168.50.10 metric 100\n"
                )
            if cmd == ["ip", "neigh", "show", "192.168.50.33"]:
                intentos_neigh["n"] += 1
                if intentos_neigh["n"] == 1:
                    return _proc_ok("192.168.50.33 dev eth0 FAILED\n")
                return _proc_ok("192.168.50.33 dev eth0 lladdr 08:00:27:ab:cd:ef REACHABLE\n")
            if cmd == ["ping", "-c", "1", "-W", "1", "192.168.50.33"]:
                intentos_neigh["ping"] += 1
                return _proc_ok("1 packets transmitted, 1 received\n")
            if cmd == ["ip", "neigh", "show", "192.168.50.34"]:
                raise FileNotFoundError("ip not found")
            if cmd == ["arp", "-n", "192.168.50.34"]:
                return _proc_ok(
                    "Address                  HWtype  HWaddress           Flags Mask            Iface\n"
                    "192.168.50.34            ether   f8:ac:65:80:ec:5b   C                     eth0\n"
                )
            return _proc_err(1, "", "cmd no mockeado")

        gws_previos = set(principal._gateways_detectados)
        gw_princ_prev = principal._gateway_principal
        ruta_arp_linux = os.path.join(_DIR_TMP_PRUEBA, "lan_arp_linux.json")
        mem_arp_linux: dict[str, str] = {}

        try:
            principal._gateways_detectados.clear()
            principal._gateway_principal = ""
            principal._cache_forense_lan.clear()
            with patch.object(soar_firewall.os, "name", "posix"), \
                 patch.object(soar_firewall.sys, "platform", "linux"), \
                 patch.object(soar_firewall.subprocess, "run", side_effect=_mock_linux_net), \
                 patch.object(principal, "_ARCHIVO_CACHE_ARP_LAN", ruta_arp_linux), \
                 patch.object(principal, "_memoria_arp_lan_persistente", mem_arp_linux), \
                 patch.object(principal, "_resolver_hostname_con_timeout", return_value="kali-lab.lan"):
                principal._inicializar_gateways_candado1()
                gw_protegido, _ = principal._evaluar_candado1_ip_protegida("192.168.50.254")
                paso2_linux = principal._consultar_paso2_arp_lan_sincrono("192.168.50.33", ttl_observado=64.0)
                mac_arp_fallback = soar_firewall.resolver_mac_lan_so_sincrono("192.168.50.34")
                gw_principal_detectado = principal._gateway_principal
        finally:
            principal._gateways_detectados.clear()
            principal._gateways_detectados.update(gws_previos)
            principal._gateway_principal = gw_princ_prev

        afirmar(
            "7. Linux ip route (gateway .254 en Candado 1) e ip neigh / arp -n (MAC AA-BB-CC-DD-EE-FF + OUI VM)",
            gw_protegido is True
            and gw_principal_detectado == "192.168.50.254"
            and intentos_neigh["ping"] == 1
            and intentos_neigh["n"] == 2
            and paso2_linux.get("mac") == "08-00-27-AB-CD-EF"
            and "VirtualBox" in str(paso2_linux.get("vendor"))
            and mem_arp_linux.get("192.168.50.33") == "08-00-27-AB-CD-EF"
            and mac_arp_fallback == "F8-AC-65-80-EC-5B",
            f"(GW={gw_principal_detectado} | MAC={paso2_linux.get('mac')} | Fallback={mac_arp_fallback})",
        )

        # ------------------------------------------------------------------
        # 8. Plantilla Linux systemd (CAP_NET_RAW y CAP_NET_ADMIN)
        # ------------------------------------------------------------------
        ruta_unit_tmp = os.path.join(_DIR_TMP_PRUEBA, "cybershield-nids.service")
        generada = demonio_servicio.generar_unidad_systemd(ruta_unit_tmp)
        with open(generada, encoding="utf-8") as f_unit:
            contenido_unit = f_unit.read()

        afirmar(
            "8. generar_unidad_systemd() incluye AmbientCapabilities y CapabilityBoundingSet (CAP_NET_RAW CAP_NET_ADMIN)",
            os.path.exists(generada)
            and "AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN" in contenido_unit
            and "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN" in contenido_unit,
        )

        # ------------------------------------------------------------------
        # 9. Bloque C: Visibilidad en /api/soar/status, /api/soar/dashboard y Paso 5 dinámico
        # ------------------------------------------------------------------
        _resetear_estado_soar_en_memoria()
        escritor_c = principal.EscritorBaseDatos()
        gestor_c = principal.GestorConexiones(principal.telemetria, tiempo_espera_envio_s=1.0)
        with patch.object(principal, "escritor_bd", escritor_c), \
             patch.object(principal, "gestor_conexiones", gestor_c), \
             patch.object(soar_firewall.os, "name", "posix"), \
             patch.object(soar_firewall.sys, "platform", "linux"), \
             patch.object(soar_firewall.shutil, "which", side_effect=which_nft), \
             patch.object(soar_firewall, "tiene_privilegios_firewall", return_value=True), \
             patch.object(soar_firewall, "detectar_gateways_so_sincrono", return_value=["192.168.18.254"]), \
             patch.object(soar_firewall.subprocess, "run", side_effect=_mock_nft_subproc), \
             patch.object(principal, "_purgar_todas_reglas_cybershield_sincrono", return_value=0):
            with TestClient(principal.aplicacion) as cliente_c:
                cliente_c.post(
                    "/api/auth/login",
                    json={
                        "usuario": principal.configuracion.usuario_admin,
                        "contrasena": principal.configuracion.clave_admin,
                    },
                )
                r_st_off = cliente_c.get("/api/soar/status").json()
                cliente_c.post(
                    "/api/soar/toggle",
                    json={"enabled": True, "master_password": principal.configuracion.clave_maestra_soar},
                )
                r_blk_lin = cliente_c.post(
                    "/api/soar/block",
                    json={"ip": "203.0.113.80", "protocol": "TCP", "duration_mode": "permanent"},
                )
                r_dash = cliente_c.get("/api/soar/dashboard").json()
                paso5_tit = (r_blk_lin.json().get("event", {}).get("steps", {}).get("step5_firewall", {}) or {}).get("title", "")
                cliente_c.post(
                    "/api/soar/toggle",
                    json={"enabled": False, "master_password": principal.configuracion.clave_maestra_soar},
                )

        afirmar(
            "9. Bloque C: /api/soar/status, /api/soar/dashboard y step5_firewall.title reflejan motor Linux nftables",
            r_st_off.get("firewall_backend") == "linux_nftables"
            and r_st_off.get("firewall_label") == "Linux Firewall (nftables)"
            and r_dash.get("firewall_backend") == "linux_nftables"
            and r_dash.get("firewall_label") == "Linux Firewall (nftables)"
            and paso5_tit == "Acción en Firewall (nftables)"
            and "netsh" not in paso5_tit.lower(),
            f"(Backend={r_dash.get('firewall_backend')} | Title='{paso5_tit}')",
        )

        # ------------------------------------------------------------------
        # 10. Validación estricta de IP (bloquea inyección de comandos antes de subprocess)
        # ------------------------------------------------------------------
        llamadas_iny = []
        with patch.object(soar_firewall.subprocess, "run", side_effect=lambda *a, **k: llamadas_iny.append(a)):
            ok_inj1, _, _ = soar_firewall.bloquear_ip_firewall_sincrono("203.0.113.1; rm -rf /")
            ok_inj2, est_inj2, _ = soar_firewall.desbloquear_ip_firewall_sincrono("203.0.113.1 && calc")
            mac_inj = soar_firewall.resolver_mac_lan_so_sincrono("192.168.1.1; id")

        afirmar(
            "10. Validación estricta ipaddress.ip_address (rechazo fail-safe sin invocar subprocesos)",
            not ok_inj1 and not ok_inj2 and est_inj2 == "error" and mac_inj is None and len(llamadas_iny) == 0,
        )

        print("=" * 76)
        print(f"  RESULTADO FINAL SOAR: {superadas}/{totales} PRUEBAS SUPERADAS SATISFACTORIAMENTE")
        print("=" * 76)
        return superadas == totales
    finally:
        _resetear_estado_soar_en_memoria()
        _limpiar_tmp()


if __name__ == "__main__":
    exito = ejecutar_suite_soar()
    sys.exit(0 if exito else 1)
