# gvpn

VPN minimalista em Go puro — sem dependências externas.

## Arquitetura

```
cmd/
  server/main.go        — ponto de entrada do servidor
  client/main.go        — ponto de entrada do cliente

internal/
  tun/tun.go            — interface TUN via syscall ioctl
  crypto/session.go     — ECDH X25519 + AES-256-GCM
  proto/proto.go        — framing de mensagens UDP
  transport/tunnel.go   — loop de I/O + máquina de estados do handshake
```

## Fluxo de dados

```
App → kernel → TUN (gvpn0) → [readFromTUN]
  → Session.Seal()          (AES-256-GCM encrypt)
  → proto.SendData()        (UDP frame: type | len | ciphertext)
  → rede pública
  → servidor UDP
  → proto.ParseMessage()
  → Session.Open()          (AES-256-GCM decrypt)
  → TUN write → kernel → destino
```

## Handshake

```
Cliente                          Servidor
  |                                  |
  |── MsgHandshake(pubKey_C) ───────>|
  |                                  | DeriveSession(privS, pubKey_C)
  |<── MsgHandshake(pubKey_S) ───────|
  | DeriveSession(privC, pubKey_S)   |
  |                                  |
  | shared = X25519(privC, pubKey_S) = X25519(privS, pubKey_C)
  | sessionKey = SHA-256(shared)
  | aead = AES-256-GCM(sessionKey)
```

A segurança do ECDH garante que mesmo que alguém capture os dois `MsgHandshake`
(que trafegam em plaintext), não consegue derivar o `shared secret` sem uma das
chaves privadas. Isso é a propriedade de **Perfect Forward Secrecy** quando as
chaves são efêmeras (geradas a cada conexão).

## Criptografia

Cada pacote de dados tem o formato:

```
[ nonce (12 bytes) | ciphertext + tag (N + 16 bytes) ]
```

O nonce é um contador sequencial (sendSeq) serializado em big-endian.
Nunca reutilizamos o mesmo nonce com a mesma chave — se reutilizarmos,
o AES-GCM quebra catastroficamente (vazamento de plaintext).

## Como rodar (requer root para criar interface TUN)

### Terminal 1 — servidor
```bash
sudo go run ./cmd/server \
  --listen :51820 \
  --local 10.0.0.1 \
  --peer 10.0.0.2
```

### Terminal 2 — cliente (mesma máquina para teste)
```bash
sudo go run ./cmd/client \
  --server 127.0.0.1:51820 \
  --local 10.0.0.2 \
  --peer 10.0.0.1
```

### Testar conectividade
```bash
ping 10.0.0.1   # do cliente
ping 10.0.0.2   # do servidor
```

## O que falta para produção

- Autenticação mútua (PSK ou certificados) — hoje qualquer um pode fazer handshake
- MTU path discovery (PMTUD)
- Roteamento de subnets inteiras (não só ponto-a-ponto)
- Configuração via arquivo (estilo WireGuard)
- Rekeying periódico (trocar chave de sessão após N minutos ou M pacotes)

## Já implementado

- Replay protection com janela deslizante de 64 pacotes (bitmap) e recvMax
- Retry exponencial de handshake no cliente (1s, 2s, 4s… até 32s, com timeout global de 30s)
- Reconexão sinalizada via `Tunnel.Ready()` — o cliente espera a sessão real, sem `sleep` arbitrário
- Rejeição de dados vindos de peer diferente do que completou o handshake
- Versionamento de protocolo (byte 0 de todo pacote UDP)
