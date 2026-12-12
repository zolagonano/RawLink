# RawLink

RawLink is a fast, encrypted TCP tunnel written in Rust.

**NOTE:** The code was written with the assistance of AI, and I have thoroughly reviewed it. However, it still needs a more thorough and in-depth security audit. Use it at your own risk, and apply appropriate security measures when using it for sensitive work.


## Features

- Encrypted connections using AES-256-GCM by default or ChaCha20-Poly1305.
- One connection can carry many streams.
- Optional traffic obfuscation to make the connection harder to recognize.
- Optional SSH traffic mimicry.
- Automatically reconnects when a tunnel fails.
- Supports multiple tunnels.
- Uses a pre-shared key to authenticate connections.
- Per-stream receive flow control keeps slow downloads from blocking other connections.

**Upgrade note:** Protocol v4 adds mandatory per-stream receive credit. Upgrade
both client and server together; v3 and v4 peers are not compatible. Each stream
allows up to 4 MiB of unread tunnel data per direction. A slow reader pauses only
that stream's sender and can resume without a timeout-based reset. Streams still
share a TCP carrier, so packet loss and link saturation can affect all streams.

## Throughput

Use a release build. On CPUs without hardware AES acceleration, try
ChaCha20-Poly1305 by building **both endpoints** with:

```sh
cargo build --release --features chacha
```

Run `target/release/rawlink` with the usual arguments. The cipher is fixed at
build time; mixed builds cannot authenticate. To use AES-256-GCM, build both
ends with `cargo build --release` instead.

For 200 MB/s you need more than 1.6 Gbit/s of link capacity. The 4 MiB stream
window also limits throughput at higher latency: at 50 ms round-trip time
one stream tops out around 84 MB/s. Independent parallel transfers can use
separate windows.

## How It Works

RawLink takes traffic from a local SOCKS5 proxy, encrypts it, and sends it through a tunnel to the remote server. The server decrypts the data and forwards it to its destination. Multiple connections can share the same tunnel.

### Packet Format

RawLink authenticates the session ID and packet number and encrypts each packet body. TCP adds a length prefix. The diagram shows the default AES build.

```text
 byte 0        bytes 1..9              bytes 9..17          bytes 17..
+-------+-----------+-----------------+----------------+------------------+
|ver|kp|r| session id (u64, LE)       | packet number  | encrypted body   |
| 4|1|3 |       8 bytes               | (u64, LE)      | + 16-byte tag    |
+-------+-----------+-----------------+----------------+------------------+
 \______ ___________/                   \______ _______/
        v                                      v
   17-byte header (AAD)                    AES-256-GCM
```

The header is not encrypted because the receiver must read the session id and packet number *before* it can look up the key to decrypt the body. To fix this issue every 17-byte header is **XOR-masked with an XChaCha20 keystream** before it goes on the wire. After this, the entire packet shoud appear as uniform random to anyone without the PSK

### Obfuscation Layer

The optional obfuscation layer modifies how traffic looks on the network, making it harder to recognize as RawLink traffic. It can also use optional SSH traffic mimicry. The layer is separate from the core protocol.

For now it has two optional obfuscation modes to make its traffic harder to recognize:

- rand: Makes traffic look like random data. It masks packet headers, adds random padding, and can send dummy traffic during idle periods.

- ssh: Makes the connection look like an SSH session, including the initial handshake, before switching to encrypted tunnel traffic.

## How to Use

```
# server
rawlink server --listen 0.0.0.0:6123 \
    --psk <64-hex-chars>

# client
rawlink client --server <server-ip>:6123 \
    --socks-listen 127.0.0.1:1080 \
    --psk <64-hex-chars>

# use it
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

### Slow or lossy upstream links

If uploads cause retransmission stalls or make other connections stop responding,
try pacing the client's upload below the usable upstream capacity:

```sh
rawlink client --server <server-ip>:6123 --psk <64-hex-chars> \
    --obfs ssh --upload-rate 50K
```

`50K` means **50,000 bytes/second**, not 50 kilobits/second. Plain byte counts,
`K`/`KB`, `M`/`MB`, and binary `KiB`/`MiB` suffixes are supported. The default is
`--upload-rate off`; faster links are not throttled automatically.

The budget is shared across all client tunnels (including reconnects), counts
post-handshake framing/padding/dummy bytes, and releases small writes rather
than bursting whole packets. TCP/IP and WireGuard overhead and retransmissions
are additional, so leave headroom below your measured upload speed. Reads and
downloads are not rate-limited. The SSH/obfs handshake is unchanged; no server
configuration or additional protocol change is needed for pacing. This mitigates
bursts but does not eliminate packet loss or shared-TCP head-of-line blocking.

With SSH obfuscation:

```
# server: SSH camouflage, makes it looks like an ordinary sshd
target/release/rawlink server --listen 0.0.0.0:6123 --psk <64-hex> \
    --obfs ssh --ssh-banner 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5'

# client (banners must mach)
target/release/rawlink client --server <server-ip>:6123 \
    --socks-listen 127.0.0.1:1080 --psk <64-hex> --obfs ssh
```

With random noise obfuscation:

```
# server
target/release/rawlink server --listen 0.0.0.0:6123 --psk <64-hex> --obfs rand

# client (must match the server's mode)
target/release/rawlink client --server <server-ip>:6123 \
    --socks-listen 127.0.0.1:1080 --psk <64-hex> --obfs rand
```


## Documentation

I've published a blog post on my personal blog explaining how the protocol and its implementation work, if you're interested:

- [https://zola.ink/blog/posts/rawlink-building-a-vpn-protocol-from-scratch](https://zola.ink/blog/posts/rawlink-building-a-vpn-protocol-from-scratch)

The specifications and more detailed documentation are still a work in progress.

## Status

RawLink is under development. Its security and resistance to network censorship have not yet been verified. I appreciate all feedback on this project, so feel free to open issues and submit PRs.

## Support

If you would like to support the development of this project, you can do so here:

[https://zola.ink/support](https://zola.ink/support)

## License

Under the MIT or Apache-2.0 license.
