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


def limpar_texto_ac(texto):
    if not texto:
        return ""
    limpo = []
    i = 0
    n = len(texto)
    while i < n:
        ch = texto[i]
        code = ord(ch)
        if code == 0x0C:
            i += 2
            continue
        if code < 0x20 or (0x7F <= code <= 0x9F):
            i += 1
            continue
        if 0x20 <= code <= 0x7E or 0xA0 <= code <= 0xFF:
            limpo.append(ch)
        i += 1
    return " ".join("".join(limpo).split()).strip()


def ler_string(buf, pos):
    fim = buf.find(b"\x00", pos)
    if fim == -1:
        return "", len(buf)
    bruto = buf[pos:fim].decode("latin1", errors="ignore")
    return limpar_texto_ac(bruto), fim + 1


def consultar_servidor_udp(host, porta):
    if not host or str(host).startswith("SEU_IP_"):
        return None

    alvo = (host, int(porta) + 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5.0)

    try:
        # 1) Consulta básica de status (\x01)
        sock.sendto(b"\x01", alvo)
        dados, _ = sock.recvfrom(4096)
        pos = 1
        _, pos = ler_int(dados, pos)
        modo_id, pos = ler_int(dados, pos)
        online, pos = ler_int(dados, pos)
        _, pos = ler_int(dados, pos)
        mapa, pos = ler_string(dados, pos)
        desc, pos = ler_string(dados, pos)
        max_jog, pos = ler_int(dados, pos)

        jogadores = []

        # 2) Consulta extinfo de todos os jogadores (\x00\x01\xff)
        if online > 0:
            try:
                sock.sendto(b"\x00\x01\xff", alvo)
                sock.settimeout(1.5)
                vistos_cn = set()
                while True:
                    p_dados, _ = sock.recvfrom(4096)
                    # Pacote de resposta de jogador tem prefixo \x00\x01\xff e byte de erro == 0
                    if len(p_dados) < 8 or p_dados[0:3] != b"\x00\x01\xff":
                        continue
                    p_pos = 3
                    ack, p_pos = ler_int(p_dados, p_pos)
                    ver, p_pos = ler_int(p_dados, p_pos)
                    err, p_pos = ler_int(p_dados, p_pos)
                    if err != 0:
                        continue
                    resp_tipo, p_pos = ler_int(p_dados, p_pos)
                    if resp_tipo != -11:  # EXT_PLAYERSTATS_RESP_STATS = -11
                        continue

                    cn, p_pos = ler_int(p_dados, p_pos)
                    ping, p_pos = ler_int(p_dados, p_pos)
                    nick, p_pos = ler_string(p_dados, p_pos)
                    equipe, p_pos = ler_string(p_dados, p_pos)
                    kills, p_pos = ler_int(p_dados, p_pos)
                    bandeiras, p_pos = ler_int(p_dados, p_pos)
                    deaths, p_pos = ler_int(p_dados, p_pos)

                    if nick and cn not in vistos_cn:
                        vistos_cn.add(cn)
                        jogadores.append({
                            "nick": nick,
                            "kills": max(0, int(kills)),
                            "deaths": max(0, int(deaths)),
                            "bandeiras": max(0, int(bandeiras))
                        })
                    if len(jogadores) >= online:
                        break
            except socket.timeout:
                pass
            except Exception as e:
                print(f"[UDP extinfo] Erro em {alvo}: {e}")

        print(
            f"[UDP] {alvo} -> online={online}, mapa={mapa or '-'}, "
            f"modo={MODOS.get(modo_id, f'Modo {modo_id}')}, jog_lidos={len(jogadores)}"
        )

        return {
            "status": "online",
            "nome": desc if desc else None,
            "mapa": mapa if mapa else "-",
            "modo": MODOS.get(modo_id, f"Modo {modo_id}"),
            "jogadores_online": max(0, int(online)),
            "jogadores_max": max(1, int(max_jog)) if max_jog else 16,
            "jogadores": jogadores
        }
    except Exception as e:
        print(f"[UDP] Falha ao consultar {alvo}: {e}")
        return {
            "status": "offline",
            "mapa": "-",
            "modo": "-",
            "jogadores_online": 0,
            "jogadores_max": 16,
            "jogadores": []
        }
    finally:
        sock.close()


def atualizar_ranking_historico(dados, servidores_atuais):
    acumulado = {}

    for item in dados.get("ranking_historico", []):
        nick = limpar_texto_ac(item.get("nick") or "")
        kills = int(item.get("kills", 0))
        deaths = int(item.get("deaths", 0))
        bandeiras = int(item.get("bandeiras", 0))
        if nick and (kills > 0 or deaths > 0 or bandeiras > 0):
            acumulado[nick] = {
                "nick": nick,
                "kills": kills,
                "deaths": deaths,
                "bandeiras": bandeiras
            }

    for srv in servidores_atuais:
        for j in srv.get("jogadores", []):
            nick = limpar_texto_ac(j.get("nick") or "")
            kills = max(0, int(j.get("kills", 0)))
            deaths = max(0, int(j.get("deaths", 0)))
            bandeiras = max(0, int(j.get("bandeiras", 0)))
            if not nick:
                continue
            if kills == 0 and deaths == 0 and bandeiras == 0 and nick not in acumulado:
                continue
            if nick not in acumulado:
                acumulado[nick] = {"nick": nick, "kills": 0, "deaths": 0, "bandeiras": 0}
            acumulado[nick]["kills"] = max(acumulado[nick]["kills"], kills)
            acumulado[nick]["deaths"] = max(acumulado[nick]["deaths"], deaths)
            acumulado[nick]["bandeiras"] = max(acumulado[nick]["bandeiras"], bandeiras)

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
            srv["jogadores_max"] = res.get("jogadores_max", srv.get("jogadores_max", 16))
            srv["jogadores"] = res.get("jogadores", [])

    atualizar_ranking_historico(dados, dados.get("servidores", []))

    fuso_br = timezone(timedelta(hours=-3))
    dados["atualizado_em"] = datetime.now(fuso_br).strftime("%d/%m/%Y %H:%M:%S (BRT)")

    with open(ARQUIVO_DADOS, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2)

    print("dados.json atualizado via UDP.")


if __name__ == "__main__":
    main()
