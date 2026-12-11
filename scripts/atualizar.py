import json
import os
import socket
import struct
from datetime import datetime, timedelta, timezone

ARQUIVO_DADOS = "dados.json"
MAX_EVENTOS = 25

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


def tag_servidor(nome_srv, srv_id):
    nome = (nome_srv or "").upper()
    if "[USA]" in nome or srv_id == "srv-1":
        return "[USA]"
    if "[UK]" in nome or srv_id == "srv-2":
        return "[UK]"
    return f"[{srv_id}]"


def consultar_servidor_udp(host, porta):
    if not host or str(host).startswith("SEU_IP_"):
        return None

    alvo = (host, int(porta) + 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5.0)

    try:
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

        if online > 0:
            try:
                sock.sendto(b"\x00\x01\xff", alvo)
                sock.settimeout(1.5)
                vistos_cn = set()
                while True:
                    p_dados, _ = sock.recvfrom(4096)
                    if len(p_dados) < 8 or p_dados[0:3] != b"\x00\x01\xff":
                        continue
                    p_pos = 3
                    _, p_pos = ler_int(p_dados, p_pos)
                    _, p_pos = ler_int(p_dados, p_pos)
                    err, p_pos = ler_int(p_dados, p_pos)
                    if err != 0:
                        continue
                    resp_tipo, p_pos = ler_int(p_dados, p_pos)
                    if resp_tipo != -11:
                        continue

                    cn, p_pos = ler_int(p_dados, p_pos)
                    _, p_pos = ler_int(p_dados, p_pos)
                    nick, p_pos = ler_string(p_dados, p_pos)
                    _, p_pos = ler_string(p_dados, p_pos)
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


def gerar_novos_eventos(estado_anterior, servidores_atuais, lider_anterior, lider_atual, hora_str):
    novos = []

    def add_evento(tipo, texto):
        novos.append({
            "hora": hora_str,
            "tipo": tipo,
            "texto": texto
        })

    for srv in servidores_atuais:
        sid = srv.get("id", "")
        tag = tag_servidor(srv.get("nome"), sid)
        ant = estado_anterior.get(sid)

        status_atual = srv.get("status", "offline")
        mapa_atual = srv.get("mapa", "-")
        modo_atual = srv.get("modo", "-")

        if ant:
            status_ant = ant.get("status", "offline")
            mapa_ant = ant.get("mapa", "-")
            modo_ant = ant.get("modo", "-")

            if status_ant != status_atual:
                if status_atual == "online":
                    add_evento("server", f"Servidor {tag} ficou ONLINE ({modo_atual}).")
                else:
                    add_evento("server", f"Servidor {tag} ficou OFFLINE.")
            elif status_atual == "online":
                if mapa_atual != "-" and mapa_atual != mapa_ant:
                    add_evento("mapa", f"Mapa alterado para {mapa_atual} ({modo_atual}) em {tag}.")
                elif modo_atual != "-" and modo_atual != modo_ant and mapa_atual != "-":
                    add_evento("mapa", f"Modo alterado para {modo_atual} em {tag} ({mapa_atual}).")

        jog_ant = (ant or {}).get("jogadores", {})
        jog_atuais = {}
        for j in srv.get("jogadores", []):
            nick = limpar_texto_ac(j.get("nick") or "")
            if not nick:
                continue
            jog_atuais[nick] = {
                "kills": int(j.get("kills", 0)),
                "deaths": int(j.get("deaths", 0)),
                "bandeiras": int(j.get("bandeiras", 0))
            }

        for nick, st in jog_atuais.items():
            if nick not in jog_ant:
                local = f"em {mapa_atual} " if mapa_atual and mapa_atual != "-" else ""
                add_evento("entrada", f"{nick} entrou {local}no servidor {tag}.")
                if st["bandeiras"] > 0:
                    add_evento("flag", f"{nick} já soma {st['bandeiras']} bandeira(s) em {tag}!")
                if st["kills"] > 0:
                    add_evento("frag", f"{nick} está com {st['kills']} kill(s) em {tag}.")
            else:
                st_ant = jog_ant[nick]
                dk = st["kills"] - st_ant.get("kills", 0)
                df = st["bandeiras"] - st_ant.get("bandeiras", 0)
                dd = st["deaths"] - st_ant.get("deaths", 0)

                if df > 0:
                    add_evento("flag", f"{nick} pontuou +{df} bandeira(s) em {tag}!")
                if dk > 0:
                    add_evento("frag", f"{nick} fez +{dk} kill(s) em {tag} (total na rodada: {st['kills']}).")
                elif dd > 0 and dk == 0 and df == 0:
                    add_evento("death", f"{nick} sofreu +{dd} death(s) em {tag}.")

        for nick, st_ant in jog_ant.items():
            if nick not in jog_atuais:
                k_fin = st_ant.get("kills", 0)
                d_fin = st_ant.get("deaths", 0)
                f_fin = st_ant.get("bandeiras", 0)
                if k_fin > 0 or d_fin > 0 or f_fin > 0:
                    add_evento(
                        "saida",
                        f"{nick} encerrou a sessão em {tag} ({k_fin}K / {d_fin}D / {f_fin}F)."
                    )
                else:
                    add_evento("saida", f"{nick} saiu do servidor {tag}.")

    if lider_atual and lider_atual != lider_anterior:
        add_evento("ranking", f"{lider_atual} assumiu a liderança do Ranking Consolidado!")

    return novos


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
        dados = {"servidores": [], "ranking_historico": [], "eventos": []}

    # Snapshot anterior para comparação
    estado_anterior = {}
    for srv in dados.get("servidores", []):
        sid = srv.get("id", "")
        jog_map = {}
        for j in srv.get("jogadores", []):
            nick = limpar_texto_ac(j.get("nick") or "")
            if nick:
                jog_map[nick] = {
                    "kills": int(j.get("kills", 0)),
                    "deaths": int(j.get("deaths", 0)),
                    "bandeiras": int(j.get("bandeiras", 0))
                }
        estado_anterior[sid] = {
            "status": srv.get("status", "offline"),
            "mapa": srv.get("mapa", "-"),
            "modo": srv.get("modo", "-"),
            "jogadores": jog_map
        }

    ranking_ant = dados.get("ranking_historico", [])
    lider_anterior = ranking_ant[0]["nick"] if ranking_ant else None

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

    ranking_novo = dados.get("ranking_historico", [])
    lider_atual = ranking_novo[0]["nick"] if ranking_novo else None

    fuso_br = timezone(timedelta(hours=-3))
    agora = datetime.now(fuso_br)
    hora_curta = agora.strftime("%d/%m %H:%M")
    dados["atualizado_em"] = agora.strftime("%d/%m/%Y %H:%M:%S (BRT)")

    novos_eventos = gerar_novos_eventos(
        estado_anterior,
        dados.get("servidores", []),
        lider_anterior,
        lider_atual,
        hora_curta
    )

    eventos_existentes = dados.get("eventos", [])
    if not eventos_existentes and not novos_eventos:
        novos_eventos.append({
            "hora": hora_curta,
            "tipo": "server",
            "texto": "Boletim automático do clã FTB ativado e monitorando servidores."
        })

    dados["eventos"] = (novos_eventos + eventos_existentes)[:MAX_EVENTOS]

    with open(ARQUIVO_DADOS, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2)

    print(f"dados.json atualizado via UDP ({len(novos_eventos)} novo(s) evento(s)).")


if __name__ == "__main__":
    main()
