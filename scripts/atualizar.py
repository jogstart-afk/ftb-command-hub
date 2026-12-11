import json
import os
import socket
from datetime import datetime, timezone, timedelta

ARQUIVO_DADOS = "dados.json"

SERVIDORES = [
    {
        "id": "usa",
        "nome": "|FURIA TATICA BRASIL |FTB| - [USA]",
        "ip": "furia-tatica-brasil-ftb-usa.mcsvr.io",
        "porta": 28067,
        "portas_consulta": [28068, 28067],
        "jogadores_max": 16,
    },
    {
        "id": "uk",
        "nome": "|FURIA TATICA BRASIL|FTB|-[UK]",
        "ip": "warden.craftyservers.com",
        "porta": 28607,
        "portas_consulta": [28608, 28607],
        "jogadores_max": 16,
    },
    {
        "id": "br",
        "nome": "FURIA TATICA BRASIL - BR",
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
            if raw[i] == "\x0c" and i + 1 < len(raw):
                i += 2
            else:
                limpo.append(raw[i])
                i += 1
        return "".join(limpo).strip()


def consultar_servidor_ac(cfg: dict, timeout: float = 3.0) -> dict:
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
        return resultado

    # Testa pacotes padrão do AssaultCube (1 byte \x01 e 2 bytes \x01\x00)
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
                    _ = r.getint()  # eco do segundo byte do ping
                protocolo = r.getint()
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

                # Consulta de estatísticas individuais via extinfo (\x00\x01\xff)
                try:
                    sock.sendto(b"\x00\x01\xff", alvo)
                    dados_ext, _ = sock.recvfrom(8192)
                    if len(dados_ext) > 7 and dados_ext[:4] == b"\x00\x01\xff\x01":
                        er = PacketReader(dados_ext, 4)
                        ack = er.getint()
                        ver = er.getint()
                        err = er.getint()
                        if ack == -1 and err == 0:
                            jogadores = []
                            while er.remaining() > 0:
                                cn = er.getint()
                                ping = er.getint()
                                nick = er.getstring()
                                team = er.getint()
                                frags = er.getint()
                                flags = er.getint()
                                deaths = er.getint()
                                tks = er.getint()
                                state = er.getint()
                                if nick:
                                    jogadores.append({
                                        "nick": nick,
                                        "kills": max(0, frags),
                                        "deaths": max(0, deaths),
                                        "bandeiras": max(0, flags),
                                    })
                            jogadores.sort(key=lambda j: (-j["kills"], -j["bandeiras"], j["deaths"]))
                            resultado["jogadores"] = jogadores
                            if jogadores and resultado["jogadores_online"] == 0:
                                resultado["jogadores_online"] = len(jogadores)
                except socket.timeout:
                    pass

                return resultado
            except (socket.timeout, OSError):
                continue
            finally:
                sock.close()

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
        if nick:
            historico_map[nick] = {
                "nick": nick,
                "kills": int(item.get("kills", 0)),
                "deaths": int(item.get("deaths", 0)),
                "bandeiras": int(item.get("bandeiras", 0)),
            }

    for cfg in SERVIDORES:
        srv = consultar_servidor_ac(cfg)
        srv["nome"] = cfg["nome"]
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
