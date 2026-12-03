# TCP implementation

这是一份放在 `svc_net` 里的小型 TCP，不是 UDP 外面套一层。评估过把成熟的 `no_std` 栈搬进来。现成栈要 `alloc`、自己的网卡模型和外部 CSPRNG，和这里的 VirtIO-Net、固定 BSS、16 KiB EL0 栈对不上，所以没有引入 smoltcp。

## 状态

`LISTEN`、`SYN_SENT`、`SYN_RCVD`、`ESTAB`、`FIN_WAIT`、`CLOSE_WAIT`、`LAST_ACK`、`TIME_WAIT`。标志有 SYN、ACK、FIN、RST、PSH。初始序号来自 `getrandom`，取不到 4 字节熵时 TCP `SOCK_CREATE` 返回 `E_NOTFOUND`，监听端丢弃这个 SYN。

校验和不对的段计入 `bad_packets` 并丢弃。没有乱序重组，序号对不上就发重复 ACK。重传间隔约 300 ms，大约 5 次后放弃。`TIME_WAIT` 约 200 ms 后释放。

每段载荷 1440 字节。`NetCaps.tcp_mss` 就是 1440。

回环（`127.0.0.0/8` 和本机地址）在 `svc_net` 内部注入，不经过网卡，也不递归进 `drain`。

## 本轮 QEMU 已确认

- 同一进程回环：监听 7301，连接 `127.0.0.1`，收发 `tcp-loop-ok`。`[net:nf] PASS tcp_loopback`。
- 两台虚拟机：A 监听 7401，B 连接 `10.9.0.1`，B 发送 `hello_tcp_ab`，A 接受并收到这 12 字节。见 `reports/net-two-vm-udp-20261203-202446.txt`。
- Shell 命令：`net nlisten`、`naccept`、`nconnect`、`nsend`、`nrecv`、`nclose`。

## 限制

`close` 对 ESTAB / CLOSE_WAIT 先发 FIN，然后马上 `free_sock`，不等待对端 ACK。半关闭要走 `TCP_SHUTDOWN`，这次双机脚本没有单独走半关闭。没有在人为丢包的链路上统计重传次数。
