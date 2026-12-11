import json
import os
import socket
import struct
from datetime import datetime, timezone, timedelta

ARQUIVO_DADOS = "dados.json"

SERVIDORES = [
    {
        "id": "usa",
        "nome": "|FURIA TATICA BRASIL |FTB| - [USA]",
        "ip": "furia-tatica-brasil-ftb-usa.mcsvr.io",
        "porta": 28067,
        "jogadores_max": 16,
    },
    {
        "id": "uk",
        "nome": "|FURIA TATICA BRASIL|FTB|-[UK]",
        "ip": "warden.craftyservers.com",
        "porta": 28607,
        "jogadores_max": 16,
    },
    {
        "id": "br",
        "nome": "FURIA TATICA BRASIL - BR",
        "ip": "151.242.142.75",
        "porta": 2312,
        "jogadores_max": 16,
    },
]

MODOS_AC = {
    0: "TDM",
    1: "Co-op",
    2: "DM",
    3: "SURV",
    4: "CTF",
    5: "PF",
    6: "LSS",
    7: "OSOK",
    8: "TOSOK",
    9: "HOBBY",
    10: "BOT TDM",
    11: "BOT LSS",
    12: "BOT DM",
    13: "TOSOK TEAM",
    14: "LSS TEAM",
    15: "CTF TEAM",
}


def ler_cstring(buf: bytes, pos: int):
    if pos >= len(buf):
        return "", pos
    tamanho = buf[pos]
    pos += 1
    fim = min(len(buf), pos + tamanho)
    texto = buf[pos:fim].decode("latin-1", errors="ignore").strip()
    return texto, fim


def ler_int(buf: bytes, pos: int):
    if pos + 4 > len(buf):
        return 0, len(buf)
    valor = struct.unpack_from("<i", buf, pos)[0]
    return valor, pos + 4


def consultar_servidor_ac(ip: str, porta: int, timeout: float = 2.5):
    resultado = {
        "status": "offline",
        "ip": ip,
        "porta": porta,
        "jogadores_online": 0,
        "jogadores_max": 16,
        "mapa": "-",
        "modo": "-",
        "jogadores": [],
    }

    try:
        alvo = (socket.gethostbyname(ip), porta + 1)
    except socket.gaierror:
        return resultado

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    try:
        # Ping básico de informação do AssaultCube (\x01)
        sock.sendto(b"\x01", alvo)
        dados_info, _ = sock.recvfrom(4096)
        if not dados_info:
            return resultado

        resultado["status"] = "online"

        pos = 1
        if len(dados_info) >= 5 and dados_info[0] == 0x01:
            _, pos = ler_int(dados_info, 1)
            modo_id, pos = ler_int(dados_info, pos)
            num_jogadores, pos = ler_int(dados_info, pos)
            _, pos = ler_int(dados_info, pos)
            mapa, pos = ler_cstring(dados_info, pos)
            _, pos = ler_cstring(dados_info, pos)
            max_jogadores, _ = ler_int(dados_info, pos)

            resultado["modo"] = MODOS_AC.get(modo_id, f"Modo {modo_id}" if modo_id >= 0 else "-")
            resultado["jogadores_online"] = max(0, num_jogadores)
            if max_jogadores > 0:
                resultado["jogadores_max"] = max_jogadores
            if mapa:
                resultado["mapa"] = mapa

        # Consulta de estatísticas estendidas de jogadores (extinfo \x00\x01)
        if resultado["jogadores_online"] > 0:
            try:
                sock.sendto(b"\x00\x01", alvo)
                dados_ext, _ = sock.recvfrom(8192)
                if len(dados_ext) > 7 and dados_ext[:5] == b"\x00\x01\xf8\x01\x00":
                    p = 7
                    jogadores = []
                    while p < len(dados_ext):
                        cn, p = ler_int(dados_ext, p)
                        ping, p = ler_int(dados_ext, p)
                        nick, p = ler_cstring(dados_ext, p)
                        team, p = ler_int(dados_ext, p)
                        frags, p = ler_int(dados_ext, p)
                        flags, p = ler_int(dados_ext, p)
                        deaths, p = ler_int(dados_ext, p)
                        tks, p = ler_int(dados_ext, p)
                        state, p = ler_int(dados_ext, p)
                        if nick:
                            jogadores.append({
                                "nick": nick,
                                "kills": max(0, frags),
                                "deaths": max(0, deaths),
                                "bandeiras": max(0, flags),
                            })
                    jogadores.sort(key=lambda j: (-j["kills"], -j["bandeiras"], j["deaths"]))
                    resultado["jogadores"] = jogadores
            except socket.timeout:
                pass

    except (socket.timeout, OSError):
        resultado["status"] = "offline"
    finally:
        sock.close()

    return resultado


def carregar_dados_anteriores():
    if not os.path.exists(ARQUIVO_DADOS):
        return {"ranking_historico": [], "eventos": [], "servidores": []}
    try:
        with open(ARQUIVO_DADOS, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {"ranking_historico": [], "eventos": [], "servidores": []}


def main():
    anterior = carregar_dados_anteriores()
    tz_br = timezone(timedelta(hours=-3))
    agora = datetime.now(tz_br)
    agora_str = agora.strftime("%d/%m/%Y %H:%M:%S (BRT)")
    hora_curta = agora.strftime("%H:%M:%S")

    servidores_anteriores = {s.get("nome"): s for s in anterior.get("servidores", [])}
    servidores_atuais = []
    eventos = list(anterior.get("eventos", []))

    historico_map = {}
    for item in anterior.get("ranking_historico", []):
        nick = (item.get("nick") or "").strip()
        if nick:
            historico_map[nick] = {
                "nick": nick,
                "kills": int(item.get("kills", 0)),
                "deaths": int(item.get("deaths", 0)),
                "bandeiras": int(item.get("bandeiras", 0)),
            }

    for cfg in SERVIDORES:
        srv = consultar_servidor_ac(cfg["ip"], cfg["porta"])
        srv["nome"] = cfg["nome"]
        srv["jogadores_max"] = cfg.get("jogadores_max", srv["jogadores_max"])
        servidores_atuais.append(srv)

        srv_ant = servidores_anteriores.get(cfg["nome"])
        if srv_ant and srv_ant.get("status") != srv["status"]:
            eventos.insert(0, {
                "hora": hora_curta,
                "tipo": "server",
                "texto": f"{cfg['nome']} mudou para {srv['status'].upper()}.",
            })

        for j in srv["jogadores"]:
            nick = j["nick"].strip()
            if not nick:
                continue
            if nick not in historico_map:
                historico_map[nick] = {"nick": nick, "kills": 0, "deaths": 0, "bandeiras": 0}
            historico_map[nick]["kills"] = max(historico_map[nick]["kills"], int(j["kills"]))
            historico_map[nick]["deaths"] = max(historico_map[nick]["deaths"], int(j["deaths"]))
            historico_map[nick]["bandeiras"] = max(historico_map[nick]["bandeiras"], int(j["bandeiras"]))

    ranking_historico = sorted(
        historico_map.values(),
        key=lambda x: (-x["kills"], -x["bandeiras"], x["deaths"]),
    )

    dados_finais = {
        "atualizado_em": agora_str,
        "servidores": servidores_atuais,
        "ranking_historico": ranking_historico,
        "eventos": eventos[:40],
    }

    with open(ARQUIVO_DADOS, "w", encoding="utf-8") as f:
        json.dump(dados_finais, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
