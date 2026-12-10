import json
import os
import socket
import struct
from datetime import datetime, timezone, timedelta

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


def consultar_udp(ip, porta):
    if not ip or ip.startswith("SEU_IP_"):
        return None

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.5)
    try:
        sock.sendto(b"\x01", (ip, int(porta) + 1))
        dados, _ = sock.recvfrom(4096)
        pos = 1
        _, pos = ler_int(dados, pos)       # protocolo
        modo_id, pos = ler_int(dados, pos)
        online, pos = ler_int(dados, pos)
        _, pos = ler_int(dados, pos)       # tempo restante
        mapa, pos = ler_string(dados, pos)
        desc, pos = ler_string(dados, pos)
        max_jog, pos = ler_int(dados, pos)

        return {
            "status": "online",
            "nome": desc if desc else None,
            "mapa": mapa if mapa else "-",
            "modo": MODOS.get(modo_id, f"Modo {modo_id}"),
            "jogadores_online": max(0, int(online)),
            "jogadores_max": max(1, int(max_jog)) if max_jog else 16
        }
    except Exception:
        return {
            "status": "offline",
            "mapa": "-",
            "modo": "-",
            "jogadores_online": 0
        }
    finally:
        sock.close()


def main():
    if os.path.exists(ARQUIVO_DADOS):
        with open(ARQUIVO_DADOS, "r", encoding="utf-8") as f:
            dados = json.load(f)
    else:
        dados = {"servidores": []}

    for srv in dados.get("servidores", []):
        ip = srv.get("ip", "")
        porta = int(srv.get("porta", 28763))
        resultado = consultar_udp(ip, porta)

        if resultado:
            srv["status"] = resultado["status"]
            if resultado.get("nome"):
                srv["nome"] = resultado["nome"]
            srv["mapa"] = resultado["mapa"]
            srv["modo"] = resultado["modo"]
            srv["jogadores_online"] = resultado["jogadores_online"]
            if "jogadores_max" in resultado:
                srv["jogadores_max"] = resultado["jogadores_max"]

    fuso_br = timezone(timedelta(hours=-3))
    dados["atualizado_em"] = datetime.now(fuso_br).strftime("%d/%m/%Y %H:%M:%S (BRT)")

    with open(ARQUIVO_DADOS, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2)

    print("dados.json processado com sucesso.")


if __name__ == "__main__":
    main()
