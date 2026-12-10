import json
import os
import socket
import struct
from datetime import datetime, timedelta, timezone

ARQUIVO_DADOS = "dados.json"

MODOS = {
    0: "TDM", 1: "COOP", 2: "DM", 3: "SURV", 4: "TSURV", 5: "CTF",
    6: "PF", 7: "BTDM", 8: "BDM", 9: "LSS", 10: "OSOK", 11: "TOSOK",
    12: "BOSOK", 13: "HTF", 14: "TKTF", 15: "KTF", 16: "TPF", 17: "TLSS",
    18: "BPF", 19: "BLSS", 20: "BTSURV", 21: "BTOSOK"
}


def ler_int(buf, pos):
    if pos >= len(buf):
        return 0, pos
    b = buf[pos]
    if b == 0x80 and pos + 3 <= len(buf):
        return struct.unpack_from("<h", buf, pos + 1)[0], pos + 3
    if b == 0x81 and pos + 5 <= len(buf):
        return struct.unpack_from("<i", buf, pos + 1)[0], pos + 5
    return struct.unpack_from("<b", buf, pos)[0], pos + 1


def ler_string(buf, pos):
    fim = buf.find(b"\x00", pos)
    if fim == -1:
        return "", len(buf)
    bruto = buf[pos:fim].decode("latin1", errors="ignore")
    limpo = []
    i = 0
    while i < len(bruto):
        if bruto[i] == "\x0c" and i + 1 < len(bruto):
            i += 2
        else:
            limpo.append(bruto[i])
            i += 1
    return "".join(limpo).strip(), fim + 1


def consultar_servidor_udp(host, porta):
    if not host or str(host).startswith("SEU_IP_"):
        return None

    alvo = (host, int(porta) + 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.5)

    try:
        # 1) Consulta básica de status (\x01)
        sock.sendto(b"\x01", alvo)
        dados, _ = sock.recvfrom(4096)
        pos = 1
        _, pos = ler_int(dados, pos)       # protocolo
        modo_id, pos = ler_int(dados, pos)
        online, pos = ler_int(dados, pos)
        _, pos = ler_int(dados, pos)       # tempo restante
        mapa, pos = ler_string(dados, pos)
        desc, pos = ler_string(dados, pos)
        max_jog, pos = ler_int(dados, pos)

        jogadores = []

        # 2) Consulta de lista de jogadores (\x00) quando houver resposta extra
        try:
            sock.sendto(b"\x00", alvo)
            p_dados, _ = sock.recvfrom(4096)
            p_pos = 1
            _, p_pos = ler_int(p_dados, p_pos)  # tipo/ext
            while p_pos < len(p_dados):
                nick, p_pos = ler_string(p_dados, p_pos)
                if not nick:
                    break
                _, p_pos = ler_int(p_dados, p_pos)     # ping
                _, p_pos = ler_int(p_dados, p_pos)     # equipe
                kills, p_pos = ler_int(p_dados, p_pos)
                bandeiras, p_pos = ler_int(p_dados, p_pos)
                deaths, p_pos = ler_int(p_dados, p_pos)
                jogadores.append({
                    "nick": nick,
                    "kills": max(0, int(kills)),
                    "deaths": max(0, int(deaths)),
                    "bandeiras": max(0, int(bandeiras))
                })
        except Exception:
            pass

        return {
            "status": "online",
            "nome": desc if desc else None,
            "mapa": mapa if mapa else "-",
            "modo": MODOS.get(modo_id, f"Modo {modo_id}"),
            "jogadores_online": max(0, int(online)),
            "jogadores_max": max(1, int(max_jog)) if max_jog else 16,
            "jogadores": jogadores
        }
    except Exception:
        return {
            "status": "offline",
            "mapa": "-",
            "modo": "-",
            "jogadores_online": 0,
            "jogadores": []
        }
    finally:
        sock.close()


def atualizar_ranking_historico(dados, servidores_atuais):
    acumulado = {}
    for item in dados.get("ranking_historico", []):
        nick = (item.get("nick") or "").strip()
        if nick:
            acumulado[nick] = {
                "nick": nick,
                "kills": int(item.get("kills", 0)),
                "deaths": int(item.get("deaths", 0)),
                "bandeiras": int(item.get("bandeiras", 0))
            }

    for srv in servidores_atuais:
        for j in srv.get("jogadores", []):
            nick = (j.get("nick") or "").strip()
            if not nick:
                continue
            if nick not in acumulado:
                acumulado[nick] = {"nick": nick, "kills": 0, "deaths": 0, "bandeiras": 0}
            acumulado[nick]["kills"] = max(acumulado[nick]["kills"], int(j.get("kills", 0)))
            acumulado[nick]["deaths"] = max(acumulado[nick]["deaths"], int(j.get("deaths", 0)))
            acumulado[nick]["bandeiras"] = max(acumulado[nick]["bandeiras"], int(j.get("bandeiras", 0)))

    dados["ranking_historico"] = sorted(
        acumulado.values(),
        key=lambda x: (x["kills"], x["bandeiras"], -x["deaths"]),
        reverse=True
    )


def main():
    if os.path.exists(ARQUIVO_DADOS):
        with open(ARQUIVO_DADOS, "r", encoding="utf-8") as f:
            dados = json.load(f)
    else:
        dados = {"servidores": [], "ranking_historico": []}

    for srv in dados.get("servidores", []):
        host = srv.get("ip", "")
        porta = int(srv.get("porta", 28763))
        res = consultar_servidor_udp(host, porta)
        if res:
            srv["status"] = res["status"]
            if res.get("nome"):
                srv["nome"] = res["nome"]
            srv["mapa"] = res["mapa"]
            srv["modo"] = res["modo"]
            srv["jogadores_online"] = res["jogadores_online"]
            srv["jogadores_max"] = res["jogadores_max"]
            srv["jogadores"] = res["jogadores"]

    atualizar_ranking_historico(dados, dados.get("servidores", []))

    fuso_br = timezone(timedelta(hours=-3))
    dados["atualizado_em"] = datetime.now(fuso_br).strftime("%d/%m/%Y %H:%M:%S (BRT)")

    with open(ARQUIVO_DADOS, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2)

    print("dados.json atualizado via UDP.")


if __name__ == "__main__":
    main()
