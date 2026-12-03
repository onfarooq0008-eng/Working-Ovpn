# Free OpenVPN servers (auto-updated)

Updated **2026-12-03 11:13 UTC** - **6 countries**, **11 servers**. A GitHub Actions workflow refreshes this repo every 3 hours.

Every server listed answered a real OpenVPN handshake from the GitHub runner just before publishing. Ping is measured from that runner (US data center), so treat it as a quality signal rather than your own latency.

| Country | Servers | Fastest |
|---|---:|---:|
| 🇮🇳 [India](#in) | 1 | 223.4 ms |
| 🇯🇵 [Japan](#jp) | 3 | 166 ms |
| 🇰🇷 [Korea Republic of](#kr) | 3 | 187.6 ms |
| 🇷🇴 [Romania](#ro) | 1 | 192.7 ms |
| 🇷🇺 [Russian Federation](#ru) | 2 | 130.1 ms |
| 🇹🇭 [Thailand](#th) | 1 | 262.1 ms |

<a id="in"></a>
## 🇮🇳 India

| # | Config | Proto | Port | Ping | Source |
|--:|---|---|--:|--:|---|
| 1 | [IN_183.82.144.243_tcp_1221.ovpn](servers/IN/IN_183.82.144.243_tcp_1221.ovpn) | tcp | 1221 | 223.4 ms | vpngate |

<a id="jp"></a>
## 🇯🇵 Japan

| # | Config | Proto | Port | Ping | Source |
|--:|---|---|--:|--:|---|
| 1 | [JP_180.5.55.173_tcp_1994.ovpn](servers/JP/JP_180.5.55.173_tcp_1994.ovpn) | tcp | 1994 | 166 ms | vpngate |
| 2 | [JP_221.171.34.165_udp_1624.ovpn](servers/JP/JP_221.171.34.165_udp_1624.ovpn) | udp | 1624 | 176 ms | vpngate |
| 3 | [JP_133.203.27.90_tcp_1341.ovpn](servers/JP/JP_133.203.27.90_tcp_1341.ovpn) | tcp | 1341 | 176.4 ms | vpngate |

<a id="kr"></a>
## 🇰🇷 Korea Republic of

| # | Config | Proto | Port | Ping | Source |
|--:|---|---|--:|--:|---|
| 1 | [KR_1.243.127.70_tcp_1456.ovpn](servers/KR/KR_1.243.127.70_tcp_1456.ovpn) | tcp | 1456 | 187.6 ms | vpngate |
| 2 | [KR_58.233.25.152_tcp_995.ovpn](servers/KR/KR_58.233.25.152_tcp_995.ovpn) | tcp | 995 | 189.1 ms | vpngate |
| 3 | [KR_1.240.213.9_tcp_995.ovpn](servers/KR/KR_1.240.213.9_tcp_995.ovpn) | tcp | 995 | 189.4 ms | vpngate |

<a id="ro"></a>
## 🇷🇴 Romania

| # | Config | Proto | Port | Ping | Source |
|--:|---|---|--:|--:|---|
| 1 | [RO_217.138.212.62_tcp_443.ovpn](servers/RO/RO_217.138.212.62_tcp_443.ovpn) | tcp | 443 | 192.7 ms | vpngate |

<a id="ru"></a>
## 🇷🇺 Russian Federation

| # | Config | Proto | Port | Ping | Source |
|--:|---|---|--:|--:|---|
| 1 | [RU_95.24.183.250_udp_1756.ovpn](servers/RU/RU_95.24.183.250_udp_1756.ovpn) | udp | 1756 | 130.1 ms | vpngate |
| 2 | [RU_94.190.50.143_tcp_1470.ovpn](servers/RU/RU_94.190.50.143_tcp_1470.ovpn) | tcp | 1470 | 141 ms | vpngate |

<a id="th"></a>
## 🇹🇭 Thailand

| # | Config | Proto | Port | Ping | Source |
|--:|---|---|--:|--:|---|
| 1 | [TH_183.89.8.107_udp_1704.ovpn](servers/TH/TH_183.89.8.107_udp_1704.ovpn) | udp | 1704 | 262.1 ms | vpngate |

---

These are public relays run by third parties. The operator can see your unencrypted traffic, so do not use them for banking, logins or anything sensitive. Configs are sanitised (script, plugin and file-path directives removed) before they are saved here.
