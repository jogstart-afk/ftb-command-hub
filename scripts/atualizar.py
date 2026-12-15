import json
import os
import re
import socket
from datetime import datetime, timezone, timedelta

ARQUIVO_DADOS = "dados.json"

# True = imprime os pacotes extinfo brutos no log do GitHub Actions.
# Depois que tudo estiver funcionando, pode trocar para False.
DEBUG_RAW = True

# Renomeia/mescla nicks no ranking histórico (chave em minúsculo -> nick final).
RENOMEAR_RANKING = {
    "ftb|gil-2sgt'": "FTB|Gil/Brasil",
    "ftb|1cap": "1Cap",
    "ftb|noobinho": "Noobinho",
}

SERVIDORES = [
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

# No extinfo do AssaultCube, cada jogador vem em um registro que começa com
# este byte (-11 em complemento de dois). O servidor também envia um pacote
# só com os números dos jogadores (marca 0xF6), que é ignorado aqui.
MARCA_STATS = 0xF5


class PacketReader:
    def __init__(self, buf: bytes, pos: int = 0):
        self.buf = buf
        self.pos = pos

    def remaining(self) -> int:
        return len(self.buf) - self.pos

    def getbyte(self) -> int:
        if self.pos >= len(self.buf):
            return 0
        b = self.buf[self.pos]
        self.pos += 1
        return b

    def getint(self) -> int:
        c = self.getbyte()
        if c == 0x80:
            if self.pos + 2 > len(self.buf):
                self.pos = len(self.buf)
                return 0
            val = int.from_bytes(self.buf[self.pos:self.pos + 2], "little", signed=True)
            self.pos += 2
            return val
        if c == 0x81:
            if self.pos + 4 > len(self.buf):
                self.pos = len(self.buf)
                return 0
            val = int.from_bytes(self.buf[self.pos:self.pos + 4], "little", signed=True)
            self.pos += 4
            return val
        return c - 256 if c >= 128 else c

    def getstring(self) -> str:
        chars = []
        while self.pos < len(self.buf):
            c = self.getbyte()
            if c == 0:
                break
            chars.append(c)
        raw = bytes(chars).decode("latin-1", errors="ignore")
        limpo = []
        i = 0
        while i < len(raw):
            # remove códigos de cor do AssaultCube (\f + caractere)
            if raw[i] == "\x0c" and i + 1 < len(raw):
                i += 2
            else:
                limpo.append(raw[i])
                i += 1
        return "".join(limpo).strip()


def nick_valido(nick: str) -> bool:
    """Aceita nicks de 1 a 24 caracteres imprimíveis (inclusive 1 letra ou símbolo)."""
    if not nick:
        return False
    nick = nick.strip()
    if not nick or len(nick) > 24:
        return False
    return all(c.isprintable() for c in nick)


def aplicar_renomeio_nick(nick: str) -> str:
    limpo = (nick or "").strip()
    if not limpo:
        return ""
    return RENOMEAR_RANKING.get(limpo.lower(), limpo)


def parsear_pacote_stats(dados: bytes) -> list:
    """Lê os registros de jogadores de UM pacote extinfo.

    Formato de cada registro (AssaultCube):
      0xF5 | cn | ping | nome (texto) | equipe (texto: CLA/RVSF/...) |
      frags | flags | deaths | teamkills | precisão | vida | armadura |
      arma | privilégio | estado | 3 bytes de IP
    """
    jogadores = []
    if not dados or len(dados) < 8:
        return jogadores

    pos = 0
    while pos < len(dados):
        if dados[pos] != MARCA_STATS:
            pos += 1
            continue
        r = PacketReader(dados, pos + 1)
        cn = r.getint()
        ping = r.getint()
        nick = r.getstring()
        equipe = r.getstring()
        frags = r.getint()
        flags = r.getint()
        deaths = r.getint()
        tks = r.getint()
        _precisao = r.getint()
        _vida = r.getint()
        _armadura = r.getint()
        _arma = r.getint()
        _priv = r.getint()
        _estado = r.getint()
        r.pos = min(len(dados), r.pos + 3)  # 3 bytes do IP

        valido = (
            0 <= cn <= 64
            and -2 <= ping <= 9999
            and nick_valido(nick)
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
            "nick": nick,
            "kills": max(0, frags),
            "deaths": max(0, deaths),
            "bandeiras": max(0, flags),
        })
        pos = r.pos

    return jogadores


def _coletar_pacotes(sock, alvo, requisicao: bytes, espera: float = 0.8) -> list:
    """Envia a requisição e lê TODOS os pacotes de resposta (o servidor pode
    mandar um pacote por jogador)."""
    pacotes = []
    try:
        sock.sendto(requisicao, alvo)
    except OSError:
        return pacotes

    sock.settimeout(espera)
    while len(pacotes) < 40:
        try:
            dados, _ = sock.recvfrom(8192)
        except (socket.timeout, OSError):
            break
        pacotes.append(dados)
    return pacotes


def consultar_jogadores_extinfo(sock, alvo, nome_log: str, online: int) -> list:
    por_cn = {}

    for req_ext in (b"\x00\x01\xff\x01", b"\x00\x01\xff"):
        pacotes = _coletar_pacotes(sock, alvo, req_ext)
        for dados_ext in pacotes:
            if DEBUG_RAW:
                print(f"[{nome_log}] EXT RAW ({len(dados_ext)} bytes): {dados_ext.hex(' ')}")
            for j in parsear_pacote_stats(dados_ext):
                por_cn[j["cn"]] = j
        if online > 0 and len(por_cn) >= online:
            break

    jogadores = [
        {
            "nick": j["nick"],
            "kills": j["kills"],
            "deaths": j["deaths"],
            "bandeiras": j["bandeiras"],
        }
        for j in por_cn.values()
    ]
    jogadores.sort(key=lambda j: (-j["kills"], -j["bandeiras"], j["deaths"]))
    return jogadores


def consultar_servidor_ac(cfg: dict, timeout: float = 4.5) -> dict:
    ip = cfg["ip"]
    porta_principal = cfg["porta"]
    portas_consulta = cfg.get("portas_consulta", [porta_principal + 1, porta_principal])

    resultado = {
        "status": "offline",
        "ip": ip,
        "porta": porta_principal,
        "jogadores_online": 0,
        "jogadores_max": cfg.get("jogadores_max", 16),
        "mapa": "-",
        "modo": "-",
        "jogadores": [],
    }

    try:
        host_ip = socket.gethostbyname(ip)
    except socket.gaierror:
        print(f"[{cfg['nome']}] Falha DNS para {ip}")
        return resultado

    pacotes_ping = [b"\x01", b"\x01\x00"]

    for porta_udp in portas_consulta:
        for pkt in pacotes_ping:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            try:
                alvo = (host_ip, porta_udp)
                sock.sendto(pkt, alvo)
                dados_info, _ = sock.recvfrom(4096)
                if not dados_info:
                    continue

                resultado["status"] = "online"

                r = PacketReader(dados_info, 0)
                tag = r.getint()
                if len(pkt) == 2 and tag == 1:
                    _ = r.getint()
                _protocolo = r.getint()
                modo_id = r.getint()
                num_jogadores = r.getint()
                _minutos_restantes = r.getint()
                mapa = r.getstring()
                _descricao = r.getstring()
                max_jogadores = r.getint()

                if 0 <= modo_id <= 30:
                    resultado["modo"] = MODOS_AC.get(modo_id, f"Modo {modo_id}")
                if 0 <= num_jogadores <= 64:
                    resultado["jogadores_online"] = num_jogadores
                if 1 <= max_jogadores <= 64:
                    resultado["jogadores_max"] = max_jogadores
                if mapa:
                    resultado["mapa"] = mapa

                jogadores_ext = []
                if resultado["jogadores_online"] > 0:
                    jogadores_ext = consultar_jogadores_extinfo(
                        sock, alvo, cfg["nome"], resultado["jogadores_online"]
                    )

                resultado["jogadores"] = jogadores_ext
                print(
                    f"[{cfg['nome']}] ONLINE na porta UDP {porta_udp} | "
                    f"mapa={resultado['mapa']} | modo={resultado['modo']} | "
                    f"online={resultado['jogadores_online']} | extinfo_jogadores={len(jogadores_ext)}"
                )
                return resultado
            except (socket.timeout, OSError):
                continue
            finally:
                sock.close()

    print(f"[{cfg['nome']}] OFFLINE nas portas {portas_consulta}")
    return resultado


def calcular_delta(atual: int, anterior: int, mapa_mudou: bool) -> int:
    """Quanto o jogador ganhou desde a coleta anterior.

    Os contadores do AssaultCube zeram a cada mapa. Se o mapa mudou ou o valor
    caiu, o valor atual já é tudo o que foi feito desde o reset."""
    if mapa_mudou or atual < anterior:
        return max(0, atual)
    return atual - anterior


def carregar_dados_anteriores() -> dict:
    if not os.path.exists(ARQUIVO_DADOS):
        return {"ranking_historico": [], "eventos": [], "servidores": []}
    try:
        with open(ARQUIVO_DADOS, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {"ranking_historico": [], "eventos": [], "servidores": []}


def carregar_retroativo() -> dict | None:
    for nome_arq in ("retroativo.json", "retroativos.json"):
        if os.path.exists(nome_arq):
            try:
                with open(nome_arq, "r", encoding="utf-8") as f:
                    dados = json.load(f)
                if isinstance(dados, dict) and isinstance(dados.get("jogadores"), list):
                    return dados
            except (OSError, json.JSONDecodeError):
                pass
    return None


def main():
    anterior = carregar_dados_anteriores()
    tz_br = timezone(timedelta(hours=-3))
    agora = datetime.now(tz_br)
    agora_str = agora.strftime("%d/%m/%Y %H:%M:%S (BRT)")
    agora_iso = agora.isoformat()
    hora_curta = agora.strftime("%H:%M:%S")

    servidores_anteriores = {s.get("nome"): s for s in anterior.get("servidores", [])}
    servidores_atuais = []
    eventos = list(anterior.get("eventos", []))

    historico_map = {}
    for item in anterior.get("ranking_historico", []):
        nick_orig = (item.get("nick") or "").strip()
        if not nick_valido(nick_orig):
            continue
        nick = aplicar_renomeio_nick(nick_orig)
        if not nick_valido(nick):
            continue
        if nick not in historico_map:
            historico_map[nick] = {
                "nick": nick,
                "kills": 0,
                "deaths": 0,
                "bandeiras": 0,
                "ultimo_visto_ts": "",
                "ultimo_visto_srv": "",
            }
        historico_map[nick]["kills"] += int(item.get("kills", 0))
        historico_map[nick]["deaths"] += int(item.get("deaths", 0))
        historico_map[nick]["bandeiras"] += int(item.get("bandeiras", 0))

        ts_item = str(item.get("ultimo_visto_ts") or "").strip()
        srv_item = str(item.get("ultimo_visto_srv") or "").strip()
        if ts_item and ts_item >= historico_map[nick]["ultimo_visto_ts"]:
            historico_map[nick]["ultimo_visto_ts"] = ts_item
            if srv_item:
                historico_map[nick]["ultimo_visto_srv"] = srv_item

    retroativos_aplicados = list(anterior.get("retroativos_aplicados", []))
    retro_dados = carregar_retroativo()
    if retro_dados:
        import_id = str(retro_dados.get("import_id") or "").strip()
        if import_id and import_id not in retroativos_aplicados:
            for jog in retro_dados.get("jogadores", []):
                nick_orig = (jog.get("nick") or "").strip()
                if not nick_valido(nick_orig):
                    continue
                nick = aplicar_renomeio_nick(nick_orig)
                if not nick_valido(nick):
                    continue
                if nick not in historico_map:
                    historico_map[nick] = {
                        "nick": nick,
                        "kills": 0,
                        "deaths": 0,
                        "bandeiras": 0,
                        "ultimo_visto_ts": "",
                        "ultimo_visto_srv": "",
                    }
                historico_map[nick]["kills"] += max(0, int(jog.get("kills", 0)))
                historico_map[nick]["deaths"] += max(0, int(jog.get("deaths", 0)))
                historico_map[nick]["bandeiras"] += max(0, int(jog.get("bandeiras", 0)))
            retroativos_aplicados.append(import_id)
            print(f"[RETROATIVO] Importação {import_id} aplicada com sucesso.")

    for cfg in SERVIDORES:
        srv = consultar_servidor_ac(cfg)
        srv["nome"] = cfg["nome"]
        nome_exibicao = cfg.get("nome_feed", cfg["nome"])
        tag_curta = cfg.get("tag_curta", cfg["nome"])
        servidores_atuais.append(srv)

        srv_ant = servidores_anteriores.get(cfg["nome"])

        jog_ant_map = {}
        baseline_ok = False
        mapa_mudou = False

        if srv_ant:
            jog_ant_map = {
                (j.get("nick") or "").strip(): j
                for j in srv_ant.get("jogadores", [])
                if nick_valido((j.get("nick") or "").strip())
            }
            ant_online = int(srv_ant.get("jogadores_online") or 0)
            baseline_ok = srv_ant.get("status") == "online" and (ant_online == 0 or bool(jog_ant_map))
            mapa_ant = srv_ant.get("mapa")
            mapa_mudou = (
                mapa_ant not in (None, "", "-")
                and srv["mapa"] not in (None, "", "-")
                and mapa_ant != srv["mapa"]
            )

            if srv_ant.get("status") != srv["status"]:
                eventos.insert(0, {
                    "hora": hora_curta,
                    "tipo": "server",
                    "texto": f"[{nome_exibicao}] Servidor ficou {srv['status'].upper()}.",
                })

            if (
                srv["status"] == "online"
                and srv_ant.get("mapa") not in (None, "", "-")
                and srv["mapa"] not in (None, "", "-")
                and srv_ant.get("mapa") != srv["mapa"]
            ):
                eventos.insert(0, {
                    "hora": hora_curta,
                    "tipo": "mapa",
                    "texto": f"[{nome_exibicao}] Mapa alterado para {srv['mapa']}.",
                })

            jog_atu_map = {
                (j.get("nick") or "").strip(): j
                for j in srv["jogadores"]
                if nick_valido((j.get("nick") or "").strip())
            }

            for nick, j_atu in jog_atu_map.items():
                if nick not in jog_ant_map:
                    eventos.insert(0, {
                        "hora": hora_curta,
                        "tipo": "entrada",
                        "texto": f"[{nome_exibicao}] {nick} entrou na partida.",
                    })
                else:
                    j_ant = jog_ant_map[nick]
                    diff_kills = int(j_atu.get("kills", 0)) - int(j_ant.get("kills", 0))
                    diff_flags = int(j_atu.get("bandeiras", 0)) - int(j_ant.get("bandeiras", 0))
                    if diff_kills > 0:
                        eventos.insert(0, {
                            "hora": hora_curta,
                            "tipo": "frag",
                            "texto": f"[{nome_exibicao}] {nick} fez +{diff_kills} frag(s) (total: {j_atu['kills']}).",
                        })
                    if diff_flags > 0:
                        eventos.insert(0, {
                            "hora": hora_curta,
                            "tipo": "flag",
                            "texto": f"[{nome_exibicao}] {nick} pontuou +{diff_flags} bandeira(s)!",
                        })

            for nick in jog_ant_map:
                if nick not in jog_atu_map:
                    eventos.insert(0, {
                        "hora": hora_curta,
                        "tipo": "saida",
                        "texto": f"[{nome_exibicao}] {nick} saiu da partida.",
                    })

        for j in srv["jogadores"]:
            nick_orig = j["nick"].strip()
            if not nick_valido(nick_orig):
                continue
            nick = aplicar_renomeio_nick(nick_orig)
            if not nick_valido(nick):
                continue
            if nick not in historico_map:
                historico_map[nick] = {
                    "nick": nick,
                    "kills": 0,
                    "deaths": 0,
                    "bandeiras": 0,
                    "ultimo_visto_ts": "",
                    "ultimo_visto_srv": "",
                }

            # Atualiza o carimbo de última atividade sempre que o jogador é detectado ao vivo
            historico_map[nick]["ultimo_visto_ts"] = agora_iso
            historico_map[nick]["ultimo_visto_srv"] = tag_curta

            if not baseline_ok:
                continue

            j_ant = jog_ant_map.get(nick_orig)
            for campo in ("kills", "deaths", "bandeiras"):
                atual = int(j.get(campo, 0))
                if j_ant is None:
                    delta = atual
                else:
                    delta = calcular_delta(atual, int(j_ant.get(campo, 0)), mapa_mudou)
                historico_map[nick][campo] += delta

    ranking_historico = sorted(
        historico_map.values(),
        key=lambda x: (-x["kills"], -x["bandeiras"], x["deaths"]),
    )

    dados_finais = {
        "atualizado_em": agora_str,
        "servidores": servidores_atuais,
        "ranking_historico": ranking_historico,
        "eventos": eventos[:40],
        "retroativos_aplicados": retroativos_aplicados,
    }

    with open(ARQUIVO_DADOS, "w", encoding="utf-8") as f:
        json.dump(dados_finais, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
