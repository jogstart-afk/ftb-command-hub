import json
import os
import re
import socket
import struct
from datetime import datetime, timezone, timedelta

ARQUIVO_DADOS = "dados.json"
ARQUIVO_RETROATIVO = "retroativo.json"
FUSO_BR = timezone(timedelta(hours=-3))
MAX_EVENTOS = 40
TIMEOUT_UDP = 2.5

# True = imprime os pacotes extinfo brutos no log do GitHub Actions.
# Depois que a lista nominal voltar a funcionar, troque para False.
DEBUG_RAW = True

# Marca que o servidor coloca no início do registro de cada jogador (extinfo)
MARCA_STATS = 0xF5

# Travas anti-salto por ciclo de coleta
MAX_DELTA_KILLS = 50
MAX_DELTA_DEATHS = 50
MAX_DELTA_FLAGS = 20

# Tempo jogado: intervalo máximo (segundos) entre duas coletas que ainda é somado.
# O workflow roda a cada 15 min; acima de 45 min considera falha e ignora o intervalo.
LIMITE_INTERVALO_TEMPO = 45 * 60

SERVIDORES = [
    {
        "id": "usa",
        "nome": "FURIA TATICA BRASIL - [USA] 1#",
        "nome_feed": "FURIA TATICA BRASIL - [USA] 1#",
        "tag_curta": "[USA] 1#",
        "ip": "diamond.craftyservers.com",
        "porta": 30557,
        "portas_consulta": [30558, 30557],
        "jogadores_max": 16,
    },
    {
        "id": "usa2",
        "nome": "FURIA TATICA BRASIL - [USA] #2",
        "nome_feed": "FURIA TATICA BRASIL - [USA] #2",
        "tag_curta": "[USA] #2",
        "ip": "51.81.49.151",
        "porta": 30081,
        "portas_consulta": [30082, 30081],
        "jogadores_max": 16,
    },
    {
        "id": "uk",
        "nome": "FURIA TATICA BRASIL - [UK]",
        "nome_feed": "FURIA TATICA BRASIL - [UK]",
        "tag_curta": "[UK]",
        "ip": "warden.craftyservers.com",
        "porta": 28607,
        "portas_consulta": [28608, 28607],
        "jogadores_max": 16,
    },
    {
        "id": "br",
        "nome": "FURIA TATICA BRASIL - [BR]",
        "nome_feed": "FURIA TATICA BRASIL - [BR]",
        "tag_curta": "[BR]",
        "ip": "84.75.130.143",
        "porta": 2312,
        "portas_consulta": [2313, 2312],
        "jogadores_max": 16,
    },
]

MODOS_AC = {
    0: "TDM",
    1: "Coop Edit",
    2: "DM",
    3: "Survivor",
    4: "Team Survivor",
    5: "CTF",
    6: "Pistol Frenzy",
    7: "Bot TDM",
    8: "Bot DM",
    9: "Bot Survivor",
    10: "Last Swiss Standing",
    11: "One Shot, One Kill",
    12: "Team One Shot, One Kill",
    13: "Bot One Shot, One Kill",
    14: "Hunt the Flag",
    15: "Team Keep the Flag",
    16: "Keep the Flag",
    17: "Team Pistol Frenzy",
    18: "Team Last Swiss Standing",
    19: "Bot Pistol Frenzy",
    20: "Bot Last Swiss Standing",
    21: "Bot Team Survivor",
    22: "Bot Team One Shot, One Kill",
}

NICKS_IGNORADOS = {"unarmed"}

RENOMEAR_NICKS = {
    "ftb|gil-2sgt'": "FTB|Gil/Brasil",
    "ftb|1cap": "1Cap",
    "ftb|noobinho": "Noobinho",
}


class LeitorCube:
    def __init__(self, dados: bytes, pos: int = 0):
        self.dados = dados
        self.pos = pos

    def restante(self) -> int:
        return len(self.dados) - self.pos

    def getint(self) -> int:
        if self.pos >= len(self.dados):
            raise EOFError("Fim inesperado do pacote")
        c = struct.unpack_from("b", self.dados, self.pos)[0]
        self.pos += 1
        if c == -128:
            if self.pos + 2 > len(self.dados):
                raise EOFError("Fim inesperado em int16")
            val = struct.unpack_from("<h", self.dados, self.pos)[0]
            self.pos += 2
            return val
        if c == -127:
            if self.pos + 4 > len(self.dados):
                raise EOFError("Fim inesperado em int32")
            val = struct.unpack_from("<i", self.dados, self.pos)[0]
            self.pos += 4
            return val
        return c

    def getuint(self) -> int:
        if self.pos >= len(self.dados):
            raise EOFError("Fim inesperado do pacote")
        n = self.dados[self.pos]
        self.pos += 1
        if n & (1 << 7):
            if self.pos >= len(self.dados):
                raise EOFError("Fim inesperado em uint")
            n += (self.dados[self.pos] << 7) - (1 << 7)
            self.pos += 1
        if n & (1 << 14):
            if self.pos >= len(self.dados):
                raise EOFError("Fim inesperado em uint")
            n += (self.dados[self.pos] << 14) - (1 << 14)
            self.pos += 1
        if n & (1 << 21):
            if self.pos >= len(self.dados):
                raise EOFError("Fim inesperado em uint")
            n += (self.dados[self.pos] << 21) - (1 << 21)
            self.pos += 1
        if n & (1 << 28):
            n |= -1 << 28
        return n

    def getstring(self) -> str:
        chars = []
        while self.pos < len(self.dados):
            b = self.dados[self.pos]
            self.pos += 1
            if b == 0:
                break
            chars.append(chr(b))
        return "".join(chars)


def limpar_nick(nick: str) -> str:
    limpo = re.sub(r"\x0c.?", "", nick or "")
    limpo = re.sub(r"\\f[0-9r]", "", limpo, flags=re.IGNORECASE)
    limpo = re.sub(r"[\x00-\x1f\x7f]", "", limpo).strip()
    if not limpo:
        return ""
    return RENOMEAR_NICKS.get(limpo.lower(), limpo)


def calcular_semana_br(dt: datetime) -> dict:
    """Calcula a janela semanal de Domingo 00:00:00 até Sábado 23:59:59 (BRT)."""
    dias_desde_domingo = (dt.weekday() + 1) % 7
    inicio = (dt - timedelta(days=dias_desde_domingo)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    fim = inicio + timedelta(days=6, hours=23, minutes=59, seconds=59)
    return {
        "id": inicio.strftime("%Y-%m-%d"),
        "inicio_iso": inicio.isoformat(timespec="seconds"),
        "fim_iso": fim.isoformat(timespec="seconds"),
        "periodo": f"{inicio.strftime('%d/%m/%Y')} (Dom 00:00) a {fim.strftime('%d/%m/%Y')} (Sáb 23:59)",
        "periodo_curto": f"{inicio.strftime('%d/%m')} a {fim.strftime('%d/%m')}",
    }


def consultar_info_basica(sock: socket.socket, addr: tuple) -> dict | None:
    sock.sendto(b"\x01", addr)
    data, _ = sock.recvfrom(4096)
    p = LeitorCube(data)
    if p.getint() != 1:
        return None
    protocolo = p.getint()
    modo = p.getint()
    num_clientes = p.getint()
    min_restantes = p.getint()
    mapa = p.getstring()
    descricao = p.getstring()
    max_clientes = p.getint()
    return {
        "protocolo": protocolo,
        "modo": MODOS_AC.get(modo, f"Modo {modo}"),
        "jogadores_online": max(0, int(num_clientes)),
        "minutos_restantes": max(0, int(min_restantes)),
        "mapa": mapa or "-",
        "descricao": limpar_nick(descricao),
        "jogadores_max": max_clientes if max_clientes > 0 else 16,
    }


def parsear_pacote_stats(data: bytes) -> list[dict]:
    """Lê os registros de jogadores de UM pacote extinfo.

    Cada registro começa com 0xF5:
      cn | ping | nome | equipe (texto: CLA/RVSF/...) | frags | flags |
      deaths | teamkills | precisão | vida | armadura | arma | role | state |
      3 bytes de IP
    """
    jogadores = []
    if not data or len(data) < 8:
        return jogadores

    pos = 0
    while pos < len(data):
        if data[pos] != MARCA_STATS:
            pos += 1
            continue

        r = LeitorCube(data, pos + 1)
        try:
            cn = r.getint()
            ping = r.getint()
            nome = limpar_nick(r.getstring())
            equipe = r.getstring().strip()
            frags = r.getint()
            flags = r.getint()
            deaths = r.getint()
            tks = r.getint()
            r.getint()  # precisão
            r.getint()  # vida
            r.getint()  # armadura
            r.getint()  # arma
            role = r.getint()
            state = r.getint()
            r.pos = min(len(data), r.pos + 3)  # 3 bytes do IP
        except EOFError:
            pos += 1
            continue

        valido = (
            0 <= cn <= 64
            and -2 <= ping <= 9999
            and 1 <= len(nome) <= 24
            and nome.isprintable()
            and 1 <= len(equipe) <= 12
            and equipe.isprintable()
            and -200 <= frags <= 2000
            and 0 <= flags <= 200
            and 0 <= deaths <= 2000
            and 0 <= tks <= 2000
        )
        if not valido:
            pos += 1
            continue

        jogadores.append({
            "cn": cn,
            "nick": nome,
            "time": equipe,
            "kills": max(0, frags),
            "deaths": max(0, deaths),
            "bandeiras": max(0, flags),
            "ping": ping,
            "role": role,
            "state": state,
        })
        pos = r.pos

    return jogadores


def consultar_jogadores_extinfo(sock: socket.socket, addr: tuple, online: int = 0) -> list[dict]:
    por_cn = {}
    sock.settimeout(0.8)

    for req in (b"\x00\x01\xff\x01", b"\x00\x01\xff"):
        try:
            sock.sendto(req, addr)
        except OSError:
            continue

        for _ in range(40):
            try:
                data, _ = sock.recvfrom(8192)
            except (socket.timeout, OSError):
                break
            if DEBUG_RAW:
                print(f"[{addr[0]}:{addr[1]}] EXT RAW ({len(data)} bytes): {data.hex(' ')}")
            for j in parsear_pacote_stats(data):
                if j["nick"].lower() not in NICKS_IGNORADOS:
                    por_cn[j["cn"]] = j

        if online > 0 and len(por_cn) >= online:
            break

    return sorted(
        por_cn.values(),
        key=lambda j: (-j["kills"], -j["bandeiras"], j["deaths"], j["nick"].lower()),
    )


def consultar_servidor(cfg: dict) -> dict:
    ip = cfg["ip"]
    porta_jogo = cfg["porta"]
    portas_tentativa = cfg.get("portas_consulta") or [porta_jogo + 1, porta_jogo]

    info = None
    jogadores = []

    for porta_q in portas_tentativa:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(TIMEOUT_UDP)
        try:
            addr = (ip, porta_q)
            res = consultar_info_basica(sock, addr)
            if res is not None:
                info = res
                jogadores = consultar_jogadores_extinfo(sock, addr, info["jogadores_online"])
                break
        except Exception:
            continue
        finally:
            sock.close()

    if info is None:
        return {
            "id": cfg["id"],
            "nome": cfg["nome"],
            "ip": ip,
            "porta": porta_jogo,
            "status": "offline",
            "mapa": "-",
            "modo": "-",
            "jogadores_online": 0,
            "jogadores_max": cfg.get("jogadores_max", 16),
            "jogadores": [],
        }

    print(
        f"[{cfg['nome']}] ONLINE | mapa={info['mapa']} | modo={info['modo']} | "
        f"min_restantes={info['minutos_restantes']} | "
        f"online={info['jogadores_online']} | extinfo_jogadores={len(jogadores)}"
    )

    q_online = max(info["jogadores_online"], len(jogadores))
    # Servidor vazio não tem partida real em andamento: não informa o tempo
    minutos_restantes = info["minutos_restantes"] if q_online > 0 else None
    return {
        "id": cfg["id"],
        "nome": cfg["nome"],
        "ip": ip,
        "porta": porta_jogo,
        "status": "online",
        "mapa": info["mapa"],
        "modo": info["modo"],
        "minutos_restantes": minutos_restantes,
        "jogadores_online": q_online,
        "jogadores_max": info["jogadores_max"],
        "jogadores": jogadores,
    }


def carregar_dados_anteriores() -> dict:
    padrao = {
        "servidores": [],
        "eventos": [],
        "ranking_historico": [],
        "ranking_semanal": [],
        "semana_atual": None,
        "vencedores_semanais": [],
        "imports_processados": [],
        "ultimo_snapshot": {},
    }
    if not os.path.exists(ARQUIVO_DADOS):
        return padrao
    try:
        with open(ARQUIVO_DADOS, "r", encoding="utf-8") as f:
            dados = json.load(f)
            if isinstance(dados, dict):
                return dados
    except Exception:
        pass
    return padrao


def normalizar_lista_ranking(lista_raw: list) -> dict[str, dict]:
    mapa: dict[str, dict] = {}
    for item in lista_raw or []:
        nick = limpar_nick(item.get("nick", ""))
        if not nick or nick.lower() in NICKS_IGNORADOS:
            continue
        reg = mapa.setdefault(
            nick,
            {
                "nick": nick,
                "kills": 0,
                "deaths": 0,
                "bandeiras": 0,
                "segundos": 0,
                "ultimo_visto_ts": "",
                "ultimo_visto_srv": "",
            },
        )
        reg["segundos"] = int(reg.get("segundos", 0) or 0) + int(item.get("segundos", 0) or 0)
        reg["kills"] += int(item.get("kills", 0) or 0)
        reg["deaths"] += int(item.get("deaths", 0) or 0)
        reg["bandeiras"] += int(item.get("bandeiras", 0) or 0)

        ts = str(item.get("ultimo_visto_ts", "") or "").strip()
        srv = str(item.get("ultimo_visto_srv", "") or "").strip()
        if ts and ts >= reg["ultimo_visto_ts"]:
            reg["ultimo_visto_ts"] = ts
            if srv:
                reg["ultimo_visto_srv"] = srv
    return mapa


def ordenar_ranking(mapa: dict[str, dict]) -> list[dict]:
    return sorted(
        mapa.values(),
        key=lambda x: (-x["kills"], -x["bandeiras"], x["deaths"], x["nick"].lower()),
    )


def processar_retroativo(mapa_hist: dict[str, dict], imports_feitos: list[str]) -> list[str]:
    if not os.path.exists(ARQUIVO_RETROATIVO):
        return imports_feitos

    try:
        with open(ARQUIVO_RETROATIVO, "r", encoding="utf-8") as f:
            retro = json.load(f)
    except Exception as e:
        print(f"Aviso ao ler {ARQUIVO_RETROATIVO}: {e}")
        return imports_feitos

    if not isinstance(retro, dict):
        print(f"Aviso: {ARQUIVO_RETROATIVO} inválido; ignorado.")
        return imports_feitos

    # Exige import_id não vazio para aplicar e registrar em imports_processados
    import_id = str(retro.get("import_id", "") or "").strip()
    if not import_id:
        print(f"Aviso: {ARQUIVO_RETROATIVO} sem 'import_id'; ignorado por segurança.")
        return imports_feitos

    if import_id in imports_feitos:
        print(f"Importação retroativa '{import_id}' já registrada em imports_processados; ignorada.")
        return imports_feitos

    for j in retro.get("jogadores", []) or []:
        nick = limpar_nick(j.get("nick", ""))
        if not nick or nick.lower() in NICKS_IGNORADOS:
            continue
        reg = mapa_hist.setdefault(
            nick,
            {
                "nick": nick,
                "kills": 0,
                "deaths": 0,
                "bandeiras": 0,
                "ultimo_visto_ts": "",
                "ultimo_visto_srv": "",
            },
        )
        reg["kills"] += max(0, int(j.get("kills", 0) or 0))
        reg["deaths"] += max(0, int(j.get("deaths", 0) or 0))
        reg["bandeiras"] += max(0, int(j.get("bandeiras", 0) or 0))

    imports_feitos.append(import_id)
    print(f"Importação retroativa '{import_id}' aplicada ao histórico e registrada em dados.json.")
    return imports_feitos


def main():
    agora_br = datetime.now(FUSO_BR)
    agora_iso = agora_br.isoformat(timespec="seconds")
    hora_fmt = agora_br.strftime("%H:%M:%S")
    semana_corrente = calcular_semana_br(agora_br)

    dados_ant = carregar_dados_anteriores()

    # Tempo (em segundos) desde a coleta anterior, usado para somar tempo jogado.
    try:
        delta_seg = int((agora_br - datetime.fromisoformat(str(dados_ant.get("atualizado_em", "")))).total_seconds())
    except (ValueError, TypeError):
        delta_seg = 0
    if delta_seg <= 0 or delta_seg > LIMITE_INTERVALO_TEMPO:
        delta_seg = 0

    mapa_hist = normalizar_lista_ranking(dados_ant.get("ranking_historico", []))
    imports_feitos = list(dados_ant.get("imports_processados", []) or [])
    imports_feitos = processar_retroativo(mapa_hist, imports_feitos)

    vencedores_semanais = list(dados_ant.get("vencedores_semanais", []) or [])
    semana_salva = dados_ant.get("semana_atual")
    eventos_antigos = list(dados_ant.get("eventos", []) or [])
    novos_eventos = []

    if (
        isinstance(semana_salva, dict)
        and semana_salva.get("id")
        and semana_salva.get("id") != semana_corrente["id"]
    ):
        sem_ant_id = str(semana_salva["id"])
        ja_registrada = any(v.get("semana_id") == sem_ant_id for v in vencedores_semanais)

        if not ja_registrada:
            mapa_sem_ant = normalizar_lista_ranking(dados_ant.get("ranking_semanal", []))
            ordenados_ant = [
                j for j in ordenar_ranking(mapa_sem_ant)
                if (j["kills"] + j["bandeiras"] + j["deaths"]) > 0
            ]
            top3 = ordenados_ant[:3]
            if top3:
                podio = []
                for idx, jog in enumerate(top3, start=1):
                    k = int(jog["kills"])
                    d = int(jog["deaths"])
                    kd = round(k / d, 2) if d > 0 else round(float(k), 2)
                    podio.append({
                        "posicao": idx,
                        "nick": jog["nick"],
                        "kills": k,
                        "deaths": d,
                        "kd": kd,
                        "bandeiras": int(jog["bandeiras"]),
                    })

                numero_edicao = len(vencedores_semanais) + 1
                vencedores_semanais.insert(0, {
                    "edicao": numero_edicao,
                    "semana_id": sem_ant_id,
                    "periodo": semana_salva.get("periodo", sem_ant_id),
                    "periodo_curto": semana_salva.get("periodo_curto", sem_ant_id),
                    "encerrado_em": agora_iso,
                    "podio": podio,
                })

                nomes_podio = ", ".join(f"{p['posicao']}º {p['nick']}" for p in podio)
                novos_eventos.append({
                    "hora": hora_fmt,
                    "texto": f"[RANKING SEMANAL] Semana encerrada! Pódio: {nomes_podio}.",
                })

        mapa_semanal = {}
    else:
        mapa_semanal = normalizar_lista_ranking(dados_ant.get("ranking_semanal", []))

    snapshot_ant = dados_ant.get("ultimo_snapshot", {}) or {}
    novo_snapshot = {}
    resultados_servidores = []

    for cfg in SERVIDORES:
        srv = consultar_servidor(cfg)
        resultados_servidores.append(srv)

        srv_id = cfg["id"]
        nome_feed = cfg["nome_feed"]
        tag_curta = cfg["tag_curta"]

        ant_srv = snapshot_ant.get(srv_id, {}) or {}
        endpoint_mudou = (
            ant_srv.get("ip") not in (None, "") and ant_srv.get("ip") != cfg["ip"]
        ) or (
            ant_srv.get("porta") is not None and ant_srv.get("porta") != cfg["porta"]
        )

        # Se o IP ou a porta do servidor mudou, descarta o snapshot anterior desta rodada
        if endpoint_mudou:
            ant_jogs = {}
            ant_mapa = "-"
            ant_status = "offline"
        else:
            ant_jogs = ant_srv.get("jogadores", {}) or {}
            ant_mapa = ant_srv.get("mapa", "-")
            ant_status = ant_srv.get("status", "offline")

        if srv["status"] == "online" and ant_status == "offline":
            novos_eventos.append({"hora": hora_fmt, "texto": f"[{nome_feed}] Servidor ficou ONLINE."})
        elif srv["status"] == "offline" and ant_status == "online":
            novos_eventos.append({"hora": hora_fmt, "texto": f"[{nome_feed}] Servidor ficou OFFLINE."})

        if srv["status"] == "online" and ant_mapa not in ("-", "") and srv["mapa"] not in ("-", "") and srv["mapa"] != ant_mapa:
            novos_eventos.append({"hora": hora_fmt, "texto": f"[{nome_feed}] Mapa alterado para {srv['mapa']}."})

        atuais_jogs = {}
        for j in srv["jogadores"]:
            nick = j["nick"]
            k = int(j["kills"] or 0)
            d = int(j["deaths"] or 0)
            f = int(j["bandeiras"] or 0)

            if nick not in ant_jogs:
                novos_eventos.append({"hora": hora_fmt, "texto": f"[{nome_feed}] {nick} entrou na partida."})
                # Registra o snapshot inicial na entrada e conta deltas a partir da próxima coleta
                dk, dd, df = 0, 0, 0
                ds = 0
            else:
                # Estava na coleta anterior e continua: soma o intervalo ao tempo jogado
                ds = delta_seg
                prev = ant_jogs[nick]
                pk = int(prev.get("kills", 0) or 0)
                pd = int(prev.get("deaths", 0) or 0)
                pf = int(prev.get("bandeiras", 0) or 0)

                dk = (k - pk) if k >= pk else 0
                dd = (d - pd) if d >= pd else 0
                df = (f - pf) if f >= pf else 0

                if dk > MAX_DELTA_KILLS or dd > MAX_DELTA_DEATHS or df > MAX_DELTA_FLAGS:
                    dk, dd, df = 0, 0, 0

            dk = max(0, dk)
            dd = max(0, dd)
            df = max(0, df)

            for alvo_mapa in (mapa_hist, mapa_semanal):
                reg = alvo_mapa.setdefault(
                    nick,
                    {
                        "nick": nick,
                        "kills": 0,
                        "deaths": 0,
                        "bandeiras": 0,
                        "segundos": 0,
                        "ultimo_visto_ts": "",
                        "ultimo_visto_srv": "",
                    },
                )
                reg["segundos"] = int(reg.get("segundos", 0) or 0) + ds
                reg["ultimo_visto_ts"] = agora_iso
                reg["ultimo_visto_srv"] = tag_curta
                reg["kills"] += dk
                reg["deaths"] += dd
                reg["bandeiras"] += df

            if df > 0:
                novos_eventos.append(
                    {"hora": hora_fmt, "texto": f"[{nome_feed}] {nick} pontuou +{df} bandeira(s)!"}
                )

            atuais_jogs[nick] = {"kills": k, "deaths": d, "bandeiras": f}

        for nick_ant in ant_jogs:
            if nick_ant not in atuais_jogs and srv["status"] == "online":
                novos_eventos.append({"hora": hora_fmt, "texto": f"[{nome_feed}] {nick_ant} saiu da partida."})

        novo_snapshot[srv_id] = {
            "ip": cfg["ip"],
            "porta": cfg["porta"],
            "status": srv["status"],
            "mapa": srv["mapa"],
            "jogadores": atuais_jogs,
        }

    eventos_finais = (novos_eventos + eventos_antigos)[:MAX_EVENTOS]
    ranking_hist_ordenado = ordenar_ranking(mapa_hist)
    ranking_sem_ordenado = ordenar_ranking(mapa_semanal)

    saida = {
        "atualizado_em": agora_iso,
        "semana_atual": semana_corrente,
        "servidores": resultados_servidores,
        "eventos": eventos_finais,
        "ranking_historico": ranking_hist_ordenado,
        "ranking_semanal": ranking_sem_ordenado,
        "vencedores_semanais": vencedores_semanais,
        "imports_processados": imports_feitos[-50:],
        "ultimo_snapshot": novo_snapshot,
    }

    with open(ARQUIVO_DADOS, "w", encoding="utf-8") as f:
        json.dump(saida, f, ensure_ascii=False, indent=2)

    print(
        f"Atualizado em {agora_iso} | Histórico: {len(ranking_hist_ordenado)} | "
        f"Semanal ({semana_corrente['id']}): {len(ranking_sem_ordenado)} | "
        f"Semanas encerradas: {len(vencedores_semanais)}"
    )


if __name__ == "__main__":
    main()
