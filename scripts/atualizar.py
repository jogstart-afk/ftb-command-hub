import json
import os
import re
import socket
from datetime import datetime, timezone, timedelta

ARQUIVO_DADOS = "dados.json"

# Coloque True para imprimir o pacote extinfo bruto no log do GitHub Actions.
# Útil para ajustar o parser se os dados ainda vierem estranhos.
DEBUG_RAW = True

SERVIDORES = [
    {
        "id": "usa",
        "nome": "FURIA TATICA BRASIL - [USA]",
        "nome_feed": "FURIA TATICA BRASIL - [USA]",
        "ip": "diamond.craftyservers.com",
        "porta": 30557,
        "portas_consulta": [30558, 30557],
        "jogadores_max": 16,
    },
    {
        "id": "uk",
        "nome": "FURIA TATICA BRASIL - [UK]",
        "nome_feed": "FURIA TATICA BRASIL - [UK]",
        "ip": "warden.craftyservers.com",
        "porta": 28607,
        "portas_consulta": [28608, 28607],
        "jogadores_max": 16,
    },
    {
        "id": "br",
        "nome": "FURIA TATICA BRASIL - [BR]",
        "nome_feed": "FURIA TATICA BRASIL - [BR]",
        "ip": "151.242.142.75",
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

# Layouts possíveis dos campos que vêm DEPOIS de "teamkills" em cada jogador.
# (quantidade de inteiros extras, bytes extras no final, descrição)
#  - layout longo (AssaultCube padrão): acc, health, armour, gun, priv, state + 3 bytes de IP
#  - variações mais curtas, caso o servidor seja diferente
LAYOUTS_JOGADOR = [
    (6, 3),
    (6, 0),
    (5, 3),
    (5, 0),
    (1, 0),
]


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


def _tentar_ler_bloco_ext(dados_ext: bytes, pos_inicial: int, max_esperado: int,
                          extras_int: int, extras_bytes: int):
    """Tenta ler a lista de jogadores a partir de pos_inicial usando um layout.
    Retorna (lista_jogadores, posicao_final)."""
    if pos_inicial < 0 or pos_inicial >= len(dados_ext):
        return [], pos_inicial

    er = PacketReader(dados_ext, pos_inicial)
    jogadores = []
    limite = max(max_esperado, 16)

    while er.remaining() >= 4 and len(jogadores) < limite:
        inicio = er.pos

        cn = er.getint()
        ping = er.getint()
        nick = er.getstring()
        team = er.getint()
        frags = er.getint()
        flags = er.getint()
        deaths = er.getint()
        _tks = er.getint()
        for _ in range(extras_int):
            er.getint()
        er.pos = min(len(dados_ext), er.pos + extras_bytes)

        if cn < 0 or cn > 64:
            er.pos = inicio
            break
        if ping < -2 or ping > 9999:
            er.pos = inicio
            break
        if team < 0 or team > 10:
            er.pos = inicio
            break
        if frags < -200 or frags > 2000 or deaths < 0 or deaths > 2000 or flags < 0 or flags > 200:
            er.pos = inicio
            break
        if not nick_valido(nick):
            er.pos = inicio
            break

        jogadores.append({
            "nick": nick,
            "kills": max(0, frags),
            "deaths": max(0, deaths),
            "bandeiras": max(0, flags),
        })

    return jogadores, er.pos


def parsear_jogadores_extinfo(dados_ext: bytes, max_esperado: int = 16) -> list:
    if not dados_ext or len(dados_ext) < 8:
        return []

    idx = dados_ext.find(b"\x00\x01\xff")
    if idx == -1:
        # alguns servidores respondem sem esse marcador; tenta a partir do início
        idx = -3

    candidatos = []
    for base in range(max(0, idx + 3), min(idx + 14, len(dados_ext))):
        for extras_int, extras_bytes in LAYOUTS_JOGADOR:
            lista, pos_final = _tentar_ler_bloco_ext(
                dados_ext, base, max_esperado, extras_int, extras_bytes
            )
            if not lista:
                continue
            consumiu_tudo = 1 if pos_final >= len(dados_ext) - 1 else 0
            candidatos.append((lista, consumiu_tudo))

    if not candidatos:
        return []

    escolhida, _ = max(
        candidatos,
        key=lambda c: (
            1 if len(c[0]) == max_esperado else 0,   # quantidade bate com o "online"
            c[1],                                    # leu o pacote até o fim
            -abs(len(c[0]) - max_esperado),
            len(c[0]),
        ),
    )
    escolhida.sort(key=lambda j: (-j["kills"], -j["bandeiras"], j["deaths"]))
    return escolhida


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
                    for req_ext in (b"\x00\x01\xff\x01", b"\x00\x01\xff"):
                        try:
                            sock.sendto(req_ext, alvo)
                            dados_ext, _ = sock.recvfrom(8192)
                            if DEBUG_RAW:
                                print(
                                    f"[{cfg['nome']}] EXT RAW ({len(dados_ext)} bytes): "
                                    f"{dados_ext.hex(' ')}"
                                )
                            jogadores_ext = parsear_jogadores_extinfo(
                                dados_ext,
                                max_esperado=resultado["jogadores_online"],
                            )
                            if jogadores_ext:
                                break
                        except socket.timeout:
                            continue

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


def carregar_dados_anteriores() -> dict:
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
        if nick_valido(nick):
            historico_map[nick] = {
                "nick": nick,
                "kills": int(item.get("kills", 0)),
                "deaths": int(item.get("deaths", 0)),
                "bandeiras": int(item.get("bandeiras", 0)),
            }

    for cfg in SERVIDORES:
        srv = consultar_servidor_ac(cfg)
        srv["nome"] = cfg["nome"]
        nome_exibicao = cfg.get("nome_feed", cfg["nome"])
        servidores_atuais.append(srv)

        srv_ant = servidores_anteriores.get(cfg["nome"])
        if srv_ant:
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

            jog_ant_map = {
                (j.get("nick") or "").strip(): j
                for j in srv_ant.get("jogadores", [])
                if nick_valido((j.get("nick") or "").strip())
            }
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
            nick = j["nick"].strip()
            if not nick_valido(nick):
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
