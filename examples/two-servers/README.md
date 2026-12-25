# দুই সার্ভারে সেটআপ: DNS আর proxy

গ্রাহক শুধু DNS সার্ভারের সাথে যুক্ত হয়। Bangladeshi (BD) ডোমেইনের ট্রাফিক যায় proxy সার্ভার দিয়ে, আর সেটা শুধু সাবস্ক্রিপশন থাকা গ্রাহকের জন্য।

```
গ্রাহক ──DoT / DoH / DoQ──► DNS সার্ভার    টেন্যান্ট চেনে, মেয়াদ দেখে
                               │
                               │ TCP 53: গ্রাহকের IP + কোড + প্রশ্ন
                               ▼
গ্রাহক ──────443──────────► Proxy সার্ভার  গেটপাস আর মেয়াদ দেখে ──► BD সাইট
```

- মেয়াদ শেষ হলে DNS সার্ভার BD ডোমেইনের উত্তর দেয় না। বাকি সব চলে।
- যে শুধু proxy সার্ভারের IP জানে, তার গেটপাস নেই, তাই সে ঢুকতে পারে না।

| ফোল্ডার | কোথায় যাবে |
|---|---|
| [`dns/`](dns) | DNS সার্ভারে |
| [`proxy/`](proxy) | Proxy সার্ভারে |
| [`wireguard/`](wireguard) | লাগে না। শুধু নিজের WireGuard ব্যবহার করতে চাইলে |

`config.toml` বদলাতে হয় না, সব মান `.env`-এ।

## ১. যা লাগবে

- দুটো Linux সার্ভার, Docker 25 বা নতুন আর Compose 2.24 বা নতুন (`docker version`, `docker compose version`)
- `v0.3.0`-এর পরের রিলিজ। তার আগের image-এ `LINK_SECRET` নেই।
- DNS রেকর্ড `*.dns.example.com` → **DNS সার্ভারের** IPv4। AAAA রেকর্ড দেবেন না: গ্রাহক DNS-এ IPv6 আর সাইটে IPv4 দিয়ে এলে গেটপাস মেলে না।
- `*.dns.example.com`-এর wildcard সার্টিফিকেট, **শুধু DNS সার্ভারে**। Let's Encrypt এটা শুধু DNS-01 দিয়ে দেয়। Proxy সার্ভারে সার্টিফিকেট লাগে না: ট্রাফিক সেখানে খোলা হয় না, গ্রাহক সাইটের আসল সার্টিফিকেটই পায়।
- গ্রাহকের তালিকার API: `MAP_BASE_URL`, `BIND_BASE_URL`, `API_KEY`
- **বাংলাদেশি IP।** Proxy সার্ভার বাংলাদেশে হলে আর কিছু লাগে না, সেটা নিজেই সরাসরি BD সাইটে যায়। বিদেশে হলে বাংলাদেশি IP-র একটা SOCKS5 বা HTTP proxy লাগে।

Proxy সার্ভার থেকে সাইট খোলে কি না দেখতে: `curl -sSI -m 10 https://BD_DOMAIN/`

খোলা পোর্ট:

| সার্ভার | সবার জন্য | শুধু অন্য সার্ভারের জন্য |
|---|---|---|
| DNS | 853 আর 443, TCP ও UDP | |
| Proxy | 443 আর 20002, TCP | 53/TCP |

**SOCKS5/HTTP proxy ব্যবহার করলে সেটা যেন সবার জন্য খোলা না থাকে।** সেটায় শুধু proxy সার্ভারের IP ঢুকতে দিন। নইলে অন্যরা সরাসরি সেটাই ব্যবহার করবে, গেটপাস তা আটকাতে পারে না।

## ২. ফোল্ডার কপি

```sh
git clone --depth 1 https://github.com/rtlbd/routedns-rs
cp -r routedns-rs/examples/two-servers/dns   ~/dns      # DNS সার্ভারে
cp -r routedns-rs/examples/two-servers/proxy ~/proxy    # Proxy সার্ভারে
docker login ghcr.io                                    # image private হলে
```

## ৩. দুই সার্ভারের মাঝের লাইন

DNS সার্ভার proxy সার্ভারকে জানায় কোন গ্রাহক, কোন IP থেকে, কোন ডোমেইন চাইছে। লাইনটা এনক্রিপ্ট করতে একটা গোপন লেখা বানিয়ে **দুই সার্ভারের `.env`-এ একই** বসান:

```sh
openssl rand -hex 32
```

```
LINK_SECRET=যা_এসেছে
```

আর কিছু লাগে না: বাড়তি প্রোগ্রাম, পোর্ট বা সার্টিফিকেট নেই। এটা TLS 1.3, আর দুই সার্ভার একে অপরকে এই গোপন লেখা দিয়েই চেনে।

DNS সার্ভার ঠিক করে লাইনটা এনক্রিপ্ট হবে কি না। চালু থাকতেই বদলানো যায়, নিচের "লাইন বদল" দেখুন।

### নিজের WireGuard দিয়ে

আগে থেকে WireGuard থাকলে বা 53 পোর্ট বাইরে একেবারেই খুলতে না চাইলে। তখন `LINK_SECRET` খালি রাখা যায়, আর `.env`-এ পাবলিক IP-র বদলে `PROXY_SERVER_IP=10.77.0.2`, `DNS_SERVER_IP=10.77.0.1`, `DNS_LISTEN_IP=10.77.0.2`। দুই সার্ভারে UDP 51820 একে অপরের জন্য খুলুন।

দুই সার্ভারেই:

```sh
sudo apt install -y wireguard
sudo sh -c 'umask 077; wg genkey > /etc/wireguard/key; wg pubkey < /etc/wireguard/key > /etc/wireguard/pub'
sudo cat /etc/wireguard/pub      # অন্য সার্ভারে লাগবে
```

`key` ফাইল কাউকে দেবেন না। এবার [`wireguard/dns.conf.example`](wireguard/dns.conf.example) DNS সার্ভারে আর [`wireguard/proxy.conf.example`](wireguard/proxy.conf.example) proxy সার্ভারে `/etc/wireguard/wg0.conf` নামে রেখে বড় হাতের লেখাগুলো বদলান। তারপর দুটোতেই:

```sh
sudo chmod 600 /etc/wireguard/wg0.conf
sudo ufw allow from OTHER_SERVER_IP to any port 51820 proto udp    # ufw থাকলে
sudo systemctl enable --now wg-quick@wg0
sudo wg show                     # "latest handshake" আসা চাই
```

`latest handshake` না এলে DNS সার্ভার থেকে `ping 10.77.0.2` দিয়ে আবার দেখুন।

শুধু proxy সার্ভারে, যেন রিবুটের পর Docker WireGuard-এর পরে চালু হয়:

```sh
sudo mkdir -p /etc/systemd/system/docker.service.d
sudo cp routedns-rs/examples/two-servers/wireguard/docker-after-wireguard.conf /etc/systemd/system/docker.service.d/wireguard.conf
sudo systemctl daemon-reload
```

## ৪. সার্টিফিকেট

শুধু DNS সার্ভারে, `certs/`-এ `fullchain.pem` আর `privkey.pem` রাখুন। Container চলে 1000 নম্বর user হিসেবে:

```sh
sudo chown 1000:1000 certs/*.pem
sudo chmod 600 certs/privkey.pem
```

নবায়নের পর একই নামে নতুন ফাইল রাখলেই হয়, restart লাগে না।

ফাইলটা পুরো কি না দেখুন। `1` এলে মাঝের সার্টিফিকেট নেই, আর Android-এর Private DNS যুক্ত হবে না:

```sh
grep -c 'BEGIN CERTIFICATE' certs/fullchain.pem      # 2 বা বেশি চাই
```

## ৫. `.env`

```sh
cp .env.example .env && chmod 600 .env
nano .env
```

**DNS সার্ভার**

| নাম | কী |
|---|---|
| `ZONE` | `dns.example.com`, শুরুতে `*.` ছাড়া |
| `PROXY_SERVER_IP` | Proxy সার্ভারের পাবলিক IP |
| `LINK_SECRET` | দুই সার্ভারে একই, `openssl rand -hex 32` |
| `MAP_BASE_URL`, `BIND_BASE_URL`, `API_KEY` | গ্রাহকের তালিকা আর ডিভাইসের API |
| `ADMIN_KEY` | `openssl rand -hex 32` |

**Proxy সার্ভার**

| নাম | কী |
|---|---|
| `ZONE`, `MAP_BASE_URL`, `API_KEY` | DNS সার্ভারের মতো একই |
| `PUBLIC_IP` | এই সার্ভারের পাবলিক IP |
| `DNS_SERVER_IP` | DNS সার্ভারের পাবলিক IP। একাধিক হলে মাঝে কমা |
| `DNS_LISTEN_IP` | সাধারণত `PUBLIC_IP`-র মান |
| `LINK_SECRET` | DNS সার্ভারের মতো হুবহু একই |
| `BD_SOCKS5`, `BD_HTTP` | বাংলাদেশি সার্ভারে দুটোই **খালি**। বিদেশে হলে যেকোনো একটা |
| `ADMIN_KEY` | আলাদা একটা, `openssl rand -hex 32` |

কোনো মান বাদ পড়লে চালু হয় না, আর কোনটা নেই তা বলে দেয়।

## ৬. চালু

আগে proxy সার্ভার, তারপর DNS সার্ভার। নিজ নিজ ফোল্ডারে:

```sh
docker compose up -d --wait
docker compose ps          # healthy দেখানো চাই
```

## ৭. যাচাই

**DNS:** অন্য কোনো কম্পিউটার থেকে, একজন active গ্রাহকের কোড আর তালিকার একটা ডোমেইন দিয়ে (`apt install knot-dnsutils`):

```sh
kdig +tls-ca +tls-hostname=482913.dns.example.com @DNS_SERVER_PUBLIC_IP BD_DOMAIN
```

উত্তরে **proxy সার্ভারের পাবলিক IP** আসবে। মেয়াদ শেষ এমন কোড দিলে `NXDOMAIN`।

**ট্রাফিক:** সঙ্গে সঙ্গে একই কম্পিউটার থেকে:

```sh
curl -sSI --resolve BD_DOMAIN:443:PROXY_SERVER_PUBLIC_IP https://BD_DOMAIN/
```

**গেটপাস:** proxy সার্ভারে, `~/proxy` ফোল্ডারে:

```sh
set -a; . ./.env; set +a
api() { curl -sS -H "X-API-Key: $ADMIN_KEY" "$@"; }
api http://127.0.0.1:8443/api/v1/passes
```

`passes`-এ আপনার IP আর কোড থাকবে। `api` নিচের কমান্ডগুলোতেও লাগবে।

Proxy সার্ভারের admin API-তে TLS নেই, কারণ `8443` পোর্ট শুধু এই মেশিনের ভেতরে খোলে। তাই চালু হওয়ার সময় লগে `others may see the key of the API` আসে, এটা ঠিক আছে। কিন্তু **পোর্টটা বাইরে খুলবেন না**। দূরের প্যানেল থেকে লাগলে আগে `config.toml`-এ `server-crt` আর `server-key` দিন।

## ৮. `log` থেকে `enforce`

শুরুতে মুড `log`: সবাই ঢুকতে পারে, কিন্তু কাদের সাবস্ক্রিপশন নেই তা `refused`-এ লেখা হয়। কয়েক দিন দেখুন।

| `refused`-এ | মানে |
|---|---|
| শুধু অচেনা IP | `enforce` দিন |
| আসল গ্রাহকের IP, `no-pass` | তার ফোনের DNS আর সাইট আলাদা IP দিয়ে যাচ্ছে, বা সে আপনার DNS ব্যবহার করছে না। আগে কারণ বের করুন। |
| `inactive`, `suspended` | ঠিকই আছে, মেয়াদ নেই |

```sh
api -X PATCH -d '{"mode": "enforce"}' http://127.0.0.1:8443/api/v1/passes    # চালু
api -X PATCH -d '{"mode": "log"}' http://127.0.0.1:8443/api/v1/passes        # ফেরত
```

মুড restart-এর পরেও থাকে।

`enforce`-এ একজন আটকে গেলে সবার জন্য `log`-এ ফেরার দরকার নেই। শুধু তার IP-কে কিছুক্ষণের গেটপাস দিন, `seconds` না দিলে এক ঘণ্টা:

```sh
api -X PUT -d '{"note": "monitor", "seconds": 86400}' http://127.0.0.1:8443/api/v1/passes/IP
api -X DELETE http://127.0.0.1:8443/api/v1/passes/IP                         # আগেই শেষ করতে
```

## ৯. রোজকার কাজ

| কাজ | কীভাবে |
|---|---|
| আপডেট | `docker compose pull && docker compose up -d --wait`, আগে proxy সার্ভারে |
| আগের ভার্সনে ফেরা | `.env`-এ `ROUTEDNS_RS_IMAGE=ghcr.io/rtlbd/routedns-rs:vX.Y.Z`, তারপর `docker compose up -d --wait` |
| `.env` বা `config.toml` বদলের পর | `docker compose up -d --force-recreate --wait` |
| লগ | `docker compose logs -f` |
| একজন গ্রাহকের কেন চলছে না | দুই সার্ভারে `GET tenants/<code>/diagnose?ip=IP`। `ip` না দিলেও চলে |
| গ্রাহক suspend | **দুই সার্ভারেই** `POST tenants/<code>/suspend` |
| BD ডোমেইন যোগ | **দুই সার্ভারেই** `POST bd/names`, যেমন `{"name": "*.example.com"}` |
| আরও পোর্ট | Proxy সার্ভারে `docker-compose.yml`-এর `ports` আর `config.toml`-এর `additional-ports`, দুটোতেই |

### Telegram-এ খবর

সার্ভার নিজেই জানায়: সার্টিফিকেটের মেয়াদ ফুরাচ্ছে, গ্রাহকের তালিকা আসছে না, অন্য সার্ভার উত্তর দিচ্ছে না, বা বেশির ভাগ সাইট খুলছে না। গ্রাহকের IP, কোড বা সাইটের নাম পাঠায় না।

1. Telegram-এ [@BotFather](https://t.me/BotFather)-কে `/newbot` লিখুন, একটা token দেবে।
2. নতুন bot-কে যেকোনো কিছু লিখুন, তারপর নিজের নম্বর দেখুন। `"chat":{"id":` এর পরের সংখ্যাটাই:

```sh
read -rsp 'token: ' T; echo; curl -sS "https://api.telegram.org/bot$T/getUpdates"; unset T
```

3. দুই সার্ভারের `.env`-এ `TELEGRAM_TOKEN` আর `TELEGRAM_CHAT` বসান, তারপর `docker compose up -d --wait`।
4. পরীক্ষা, proxy সার্ভারে:

```sh
api -X POST http://127.0.0.1:8443/api/v1/alerts/test
api http://127.0.0.1:8443/api/v1/alerts          # এখন কী কী সমস্যা আছে
```

একটা সার্ভার পুরো বন্ধ হলে সে নিজে জানাতে পারে না, অন্যটা জানায়।

### লাইন বদল

DNS সার্ভারে, `~/dns` ফোল্ডারে:

```sh
set -a; . ./.env; set +a
api() { curl -sS --resolve "api.$ZONE:8443:127.0.0.1" -H "X-API-Key: $ADMIN_KEY" "$@"; }
api https://api.$ZONE:8443/api/v1/links                                                   # কী অবস্থায় আছে
api -X PATCH -d '{"encrypted": false}' https://api.$ZONE:8443/api/v1/links/proxy-server    # এনক্রিপশন ছাড়া
api -X PATCH -d '{"encrypted": true}' https://api.$ZONE:8443/api/v1/links/proxy-server     # আবার এনক্রিপ্ট
```

Restart লাগে না, আর restart-এর পরেও থাকে। নতুন পথে proxy সার্ভার উত্তর না দিলে কিছুই বদলায় না, কারণটা বলে দেয়।

`data` volume-এ থাকে গ্রাহকের তালিকার কপি, BD list, ban আর গেটপাস। Backup:

```sh
docker run --rm -v routedns-proxy_data:/data:ro -v "$PWD:/backup" alpine tar czf /backup/data.tgz -C /data .
```

DNS সার্ভারে `routedns-dns_data`। `docker compose down -v` দেবেন না, `-v` এই volume মুছে দেয়।

## ১০. সমস্যা হলে

| যা দেখছেন | কারণ আর সমাধান |
|---|---|
| `cannot assign requested address` | `DNS_LISTEN_IP` এই সার্ভারে নেই: `ip -br addr`। WireGuard-এর IP হলে সেটা চালু কি না দেখুন |
| `address already in use` | অন্য প্রোগ্রাম ওই পোর্টে আছে: `sudo ss -ltnup` |
| `write it to .env` | লেখার শুরুতে যে নাম আছে, `.env`-এ সেটা নেই |
| DNS ঠিক, কিন্তু BD সাইট খোলে না | Proxy সার্ভার থেকে `curl -sSI -m 10 https://BD_DOMAIN/`। না খুললে `.env`-এ বাংলাদেশি IP-র proxy দিন |
| Container বারবার বন্ধ হচ্ছে | `docker compose logs`। DNS সার্ভারে বেশির ভাগ সময় সার্টিফিকেট 1000 নম্বর user পড়তে পারে না |
| BD ডোমেইনে `SERVFAIL`, বাকি সব ঠিক | DNS সার্ভার proxy সার্ভারের 53-এ পৌঁছাতে পারছে না। DNS সার্ভার থেকে `nc -vz PROXY_SERVER_IP 53`, আর দুই `.env`-এর IP মেলান |
| DNS সার্ভারের লগে `the server doesn't answer` | ওপরের মতো। শুধু এনক্রিপশন চালু থাকলে হয়? তাহলে দুই `.env`-এর `LINK_SECRET` এক নয় |
| `passes` খালি | গ্রাহক BD ডোমেইনের প্রশ্ন করেনি, বা DNS সার্ভারের পথে cache বসানো হয়েছে |
| সব গ্রাহক আটকে যাচ্ছে | মুড `log`-এ ফেরান, তারপর `refused`-এর কারণ দেখুন |
| নতুন যোগ করা ডোমেইন proxy দিয়ে যায় না | নামটা দুই সার্ভারেই যোগ করতে হয় |

## সীমা

- একই পাবলিক IP-তে (একই WiFi বা মোবাইল অপারেটর) active গ্রাহক থাকলে, সেখানকার অন্যরাও proxy ব্যবহার করতে পারে।
- শুধু TLS, অর্থাৎ HTTPS-এর মতো সংযোগ যায়। সাধারণ HTTP আর UDP যায় না।
- Proxy সার্ভার বন্ধ থাকলে BD ডোমেইন চলে না, বাকি সব চলে।
