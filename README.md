# share-edge 0.3.1

Your own replacement for Kiri's sharing server (`edge.runkiri.com`). The
`kiri share` command and the Kiri app's Share button work with it unchanged,
but every connection goes through **your** server, under **your** domain,
with **your** accounts. Nothing touches runkiri.com.

```
your computer                        your VPS (Docker)                  anyone
kiri share 3000  ── one outgoing ──▶  share-edge  ◀── https://myapp.tunnel.example.com
                    HTTPS link        │
                                      ├─ Cloudflare API: DNS records + certificate checks
                                      └─ Let's Encrypt: wildcard certificate, renewed by itself
```

Everything is in one Rust program. You don't install certbot, a reverse
proxy, or anything else.

**Tested only on Cloudflare's Free plan.** Everything here was set up and
checked against a zone on the Free plan. Paid plans raise the limits below
and should work the same, but that hasn't been tried.

**Words used in this document**

- **Edge**: the server program (share-edge) on your VPS.
- **Domain**: the name you choose for tunnels, e.g. `tunnel.example.com`.
  Each share gets a name under it: `myapp.tunnel.example.com`. It must sit
  inside a domain (a "zone") you already have in Cloudflare, here `example.com`.
- **Zone**: a domain registered in your Cloudflare account.
- **Wildcard certificate**: one HTTPS certificate valid for
  `tunnel.example.com` and every `*.tunnel.example.com` name.
- **ACME / DNS-01**: how Let's Encrypt checks you own the domain before it
  issues a certificate: share-edge adds a temporary TXT record in Cloudflare,
  Let's Encrypt looks it up, then share-edge removes it.
- **Invite code**: a one-time code that lets one person sign in.

**Machines in this document** — every step names one:

- **[Browser]**: the Cloudflare or GitHub website, from any computer.
- **[VPS]**: the server that runs share-edge (Linux with Docker).
- **[Your computer]**: where you run Kiri (macOS, Linux or Windows).
- **[Build machine]**: where you compile your own Kiri, if you do (Part 6);
  usually your computer.

---

## How the pieces fit (read once)

**DNS.** share-edge creates two records in Cloudflare and keeps them right:
`tunnel.example.com` and `*.tunnel.example.com`, both pointing at your VPS.
The `*` record means every share name works at once, with nothing to add per
share. The address comes from `dns.ipv4` in the config: either a fixed
address (needed when the VPS has more than one, Step 3.3) or `auto`, which
asks what address the VPS uses for outgoing traffic. With `auto` it checks
every 10 minutes and updates the records if it changes. The records are always "DNS only" (grey cloud):
Cloudflare's proxy would end the HTTPS connection itself and break the
tunnel link, and Cloudflare's free certificate doesn't cover names two
levels deep like `myapp.tunnel.example.com` anyway.

**Certificates.** share-edge gets one wildcard certificate from Let's Encrypt
for `tunnel.example.com` + `*.tunnel.example.com`, proving ownership through
Cloudflare TXT records (DNS-01). It stores it on the data volume, renews it 30
days before it runs out, and switches to the new one without a restart. You
don't build or run anything for this.

**Sign-in.** Three ways. The first two can be used together; the third
replaces them:
- *Invite codes* (on by default): on the VPS you run `share-edge invite NAME`,
  and that person signs in once with `kiri share login --dev NAME:CODE`.
- *GitHub* (optional): `kiri share login` and the Kiri app's
  "Continue with GitHub". Needs a GitHub OAuth app (Part 2). **The Kiri app
  window can only sign in this way**, so set it up if you use the app's Share
  button.
- *The portal* (optional, Part 9): a web page where an admin makes accounts
  with email and password, and each person approves their own computers.
  `kiri share login` then opens the portal instead of GitHub. With the portal
  on, invite codes and GitHub are off.

**Cloudflare's limits.** Two of them matter here; both are Cloudflare's, not
share-edge's, and can change (check
https://developers.cloudflare.com/dns/manage-dns-records/ and
https://developers.cloudflare.com/fundamentals/api/reference/limits/).

| Limit | Free plan | Pro / Business |
|---|---|---|
| DNS records per zone | **200** for zones created on or after 2024-09-01; 1,000 for older zones | 3,500 |
| API requests | 1,200 per 5 minutes per user, counted across the dashboard and every token together | same (Enterprise can ask for more) |

What share-edge takes out of that:

- *DNS records.* Wildcard mode (the default) uses **2 records** for good:
  `tunnel` and `*.tunnel`. Per-tunnel mode uses one record per live share
  instead, kept `keep_after_close_mins` after it ends. The portal (Part 9)
  uses one record for the portal name plus **one permanent record per user**.
  Each certificate request also adds 2 TXT records for a minute or so, then
  removes them. The records you already have in the zone count too, and the
  dashboard warns at 85% of the quota.
- *API requests.* A handful at start, a few per certificate (adding and
  removing the TXT records), and one lookup per `refresh_mins` (10 minutes)
  to keep the records right. Far below the limit
  on its own; the limit only matters if other tools use the same Cloudflare
  account heavily at the same time. Over the limit, Cloudflare answers
  `429 Too Many Requests` for five minutes; share-edge keeps the records it
  has and tries again later.

**What's in the package**

| Path | What it is |
|---|---|
| `src/` | share-edge source code (Rust) |
| `Cargo.toml`, `Cargo.lock` | build settings and exact dependency versions |
| `Dockerfile`, `docker-compose.yml`, `.dockerignore` | container build and run |
| `share-edge.example.toml` | every setting, commented: copy to `share-edge.toml` |
| `.env.example` | secrets file template: copy to `.env` |
| `kiri-fork/kiri-share-edge.patch` | the Kiri change, as a patch |
| `kiri-fork/share.rs` | the same change as the full file |
| `examples/mock_cloudflare.rs`, `tests/` | test tools; not part of the image |

---

## Part 1 — Cloudflare API token

**Purpose:** share-edge needs permission to edit DNS records in your zone
(for the tunnel records and the certificate checks). This creates a token
limited to exactly that zone.
**When:** one time.

**Step 1.1 [Browser] — Check the name is free.**
Purpose: share-edge creates the `tunnel` and `*.tunnel` records itself; an
existing CNAME at either name would block that.
1. Open https://dash.cloudflare.com and pick your zone (e.g. `example.com`).
2. Go to **DNS → Records**.
3. Make sure there is no record named `tunnel` or `*.tunnel` (use your chosen
   name). If one exists, delete it or pick a different name for `domain`.
   Leave everything else alone.

**Step 1.2 [Browser] — Create the token.**
Purpose: a token that can only read the zone and edit its DNS records.
1. Click your profile icon (top right) → **My Profile** → **API Tokens** →
   **Create Token**.
2. Next to **Edit zone DNS**, click **Use template**.
3. Under **Permissions** you will see `Zone · DNS · Edit`. Click
   **+ Add more** and add `Zone · Zone · Read`.
4. Under **Zone Resources**: `Include · Specific zone · example.com`.
5. **Continue to summary** → **Create Token**.
6. Copy the token now (Cloudflare shows it once). You will paste it into
   `.env` in Step 3.4.

---

## Part 2 — GitHub sign-in (optional)

**Purpose:** lets people sign in with their GitHub account, which the Kiri
app window needs. Skip this part if you only use the `kiri` command with
invite codes.
**When:** one time.

**Step 2.1 [Browser] — Create the OAuth app.**
Purpose: GitHub's "device flow" sign-in (type a short code at
github.com/login/device) needs an app registration. No client secret is used.
1. Open https://github.com → your picture → **Settings** →
   **Developer settings** → **OAuth Apps** → **New OAuth App**.
2. Fill in:
   - Application name: `share-edge`
   - Homepage URL: `https://tunnel.example.com`
   - Authorization callback URL: `https://tunnel.example.com` (not used by
     device flow, but GitHub requires a value)
3. **Register application**.
4. Tick **Enable Device Flow** and click **Update application**.
5. Copy the **Client ID** (looks like `Ov23li...`). Don't generate a secret.

---

## Part 3 — Set up the VPS

**Purpose:** build and start share-edge in Docker, prove the whole
certificate process on Let's Encrypt's test server, then switch to real
certificates.
**When:** one time. (Updating later: Part 8.)

What the VPS needs: a public IPv4 address for share-edge (this procedure
assumes the VPS has two: `203.0.113.10` for your other use and
`203.0.113.20` for share-edge — replace both with yours), Docker Engine with
the Compose plugin (`docker compose version` works), ports 80 and 443 free
on share-edge's address, and about 2 GB of memory for the build (compiling
Rust is the heavy part; running uses very little).

**Step 3.1 [Your computer] — Copy the package to the VPS.**
Purpose: put the source and Docker files on the server.
```bash
scp share-edge-0.3.1.tar.gz johndoe@YOUR-VPS:~/
```

**Step 3.2 [VPS] — Unpack it.**
Purpose: everything in Part 3, 4 and 8 runs from this folder.
```bash
cd ~
tar xzf share-edge-0.3.1.tar.gz
cd ~/share-edge
```

**Step 3.3 [VPS] — Pick the address share-edge uses.**
Purpose: share-edge must answer only on its own address and leave the other
one to your other use. This lists the VPS's addresses, and shows what already
listens on ports 80 and 443, so you can see nothing else holds them on
share-edge's address.
```bash
ip -4 addr show scope global
sudo ss -tlnp | grep -E ':(80|443)\s'
```
- The first command should list both addresses, e.g. `inet 203.0.113.10/24`
  and `inet 203.0.113.20/32`. If share-edge's address isn't listed, it isn't
  set up on the server yet (some providers add a second address only in their
  panel); set it up first, following your provider's instructions.
- In the second command's output, `203.0.113.10:443` (your other service on
  its own address) is fine. `0.0.0.0:443`, `*:443` or `[::]:443` means that
  service takes port 443 on **every** address, including share-edge's: change
  it to listen on `203.0.113.10` only, or Docker can't open share-edge's ports
  in Step 3.9. The same goes for port 80.

Write down share-edge's address; Steps 3.4 and 3.5 use it.

**Step 3.4 [VPS] — Create the secrets file `.env`.**
Purpose: keeps the Cloudflare token (and the GitHub client id, if any) out of
the config file, and tells Docker which address to open ports 80 and 443 on.
Docker passes these to share-edge as environment variables. Create
`~/share-edge/.env` with this content, using your values:
```bash
# Cloudflare API token: Zone > DNS > Edit and Zone > Zone > Read on your zone.
CLOUDFLARE_API_TOKEN=paste-the-token-from-step-1.2

# Optional: GitHub OAuth app client id (Device Flow enabled). Turns on
# `kiri share login` with GitHub and the Kiri app's "Continue with GitHub".
# Leave empty to sign in with invite codes only.
GITHUB_CLIENT_ID=paste-the-client-id-from-step-2.1-or-leave-empty

# Which of the VPS's addresses share-edge answers on (ports 80 and 443).
# Empty: all of them. On a VPS with more than one address, put share-edge's
# address here, and the same address in share-edge.toml as dns.ipv4.
SHARE_EDGE_IP=203.0.113.20

# Log detail: info, or debug when troubleshooting.
RUST_LOG=info
```
Then make it readable by you only:
```bash
chmod 600 ~/share-edge/.env
```

**Step 3.5 [VPS] — Create the config file `share-edge.toml`.**
Purpose: tells share-edge its domain, the address its DNS records point to,
and to start with Let's Encrypt's **staging** (test) server. Staging runs the exact same steps, but mistakes
don't count against Let's Encrypt's limits (5 failed checks per hour). Browsers
won't trust a staging certificate; Step 3.11 switches to real ones.

Create `~/share-edge/share-edge.toml` with this content. Change `domain` and
`ipv4` (share-edge's address from Step 3.3); in `[auth]`, list GitHub logins
only if you did Part 2.
```toml
# share-edge configuration (full reference: share-edge.example.toml).

# Tunnels get addresses like https://myapp.tunnel.example.com.
domain = "tunnel.example.com"
state_dir = "/data"

[listen]
# Inside the container: leave these as they are. The outside address is
# SHARE_EDGE_IP in .env.
https = "0.0.0.0:443"
http = "0.0.0.0:80"

[tls]
source = "acme"

[acme]
email = ""
# First run: staging. Step 3.11 changes this to "letsencrypt".
directory = "letsencrypt-staging"
renew_days_before = 30
dns_wait_secs = 30

[cloudflare]
# The token comes from .env (CLOUDFLARE_API_TOKEN).
api_token = ""
zone_id = ""
api_url = "https://api.cloudflare.com/client/v4"

[dns]
manage = true
mode = "wildcard"
# share-edge's own address (Step 3.3). Not "auto": that would find the
# address the VPS uses for outgoing traffic, which can be the other one.
ipv4 = "203.0.113.20"
ipv6 = "off"
ttl = 300
refresh_mins = 10
keep_after_close_mins = 60

[auth]
invites = true
invite_valid_hours = 24
# The client id comes from .env (GITHUB_CLIENT_ID). If you set one, list who
# may sign in with GitHub, e.g. ["johndoe"]; ["*"] lets any GitHub user in.
github_client_id = ""
github_allow = []

[limits]
tunnels_per_account = 0
reserved_names_per_account = 0
bytes_per_sec = 0
monthly_transfer_mb = 0

[http]
extra_ca_file = ""
```
If you set `GITHUB_CLIENT_ID` in `.env`, `github_allow` must not be empty —
share-edge refuses to start otherwise, so that nobody is let in by accident.

**Step 3.6 [VPS] — Open the firewall.**
Purpose: tunnels and visitors arrive on 443; port 80 only sends plain-HTTP
visitors on to HTTPS. The rule covers share-edge's address only. If your VPS
provider also has a firewall in its web panel, allow TCP 80 and 443 to
`203.0.113.20` there too.
```bash
sudo ufw allow proto tcp to 203.0.113.20 port 80,443
```

**Step 3.7 [VPS] — Build the image.**
Purpose: compiles share-edge inside Docker (official Rust image) and packs it
into a small image (about 30 MB) that runs as an unprivileged user. Takes a
few minutes the first time.
```bash
cd ~/share-edge
docker compose build
```

**Step 3.8 [VPS] — Check everything before it changes anything.**
Purpose: `check` reads the config, tests the Cloudflare token, finds your zone,
looks up the VPS's public address, and shows the DNS records it would create.
It changes nothing.
```bash
docker compose run --rm share-edge check
```
Expected:
```
config      OK, domain tunnel.example.com
cloudflare  token active
cloudflare  zone example.com (…)
cloudflare  DNS access OK
dns         will point tunnel.example.com at A 203.0.113.20
dns         will point *.tunnel.example.com at A 203.0.113.20
tls         certificate for tunnel.example.com and *.tunnel.example.com from https://acme-staging-v02.api.letsencrypt.org/directory
sign-in     invite codes on, GitHub off

All checks passed.
```
The address on both `dns` lines must be share-edge's address from Step 3.3.
If it isn't, fix `ipv4` in `share-edge.toml` and run the check again.

**Step 3.9 [VPS] — First start, on staging.**
Purpose: runs the whole real process — DNS records, ACME account, TXT
challenge, certificate — against the test server.
```bash
docker compose up -d
docker compose logs -f share-edge
```
Within about a minute you should see these lines, each after a timestamp
(press Ctrl+C to stop watching; share-edge keeps running):
```
INFO Cloudflare: token active, zone example.com (…)
INFO public address: 203.0.113.20
INFO DNS: tunnel.example.com A 203.0.113.20
INFO DNS: *.tunnel.example.com A 203.0.113.20
INFO TLS: requesting a certificate for tunnel.example.com and *.tunnel.example.com from https://acme-staging-v02.api.letsencrypt.org/directory
INFO TLS: created an ACME account at https://acme-staging-v02.api.letsencrypt.org/directory
INFO TLS: published 2 TXT record(s); waiting 30s for DNS
INFO TLS: new certificate in use (valid until …)
INFO share-edge 0.3.1 ready on 0.0.0.0:443: tunnels at https://<name>.tunnel.example.com, sign-in by invite codes
```
`0.0.0.0:443` in the last line is inside the container; which outside
address Docker opens comes from `SHARE_EDGE_IP`. If you see
`TLS: could not get a certificate`, read the reason on that line (see
Troubleshooting). share-edge retries by itself with growing pauses.

Then confirm Docker opened ports 80 and 443 on share-edge's address only, so
your other address is untouched:
```bash
sudo ss -tlnp | grep -E ':(80|443)\s'
```
Expected: lines with `203.0.113.20:80` and `203.0.113.20:443` (process
`docker-proxy`) for share-edge, and your other service still on
`203.0.113.10`. No `0.0.0.0:80`/`0.0.0.0:443` line from `docker-proxy`.

**Step 3.10 [Your computer] — Confirm the staging certificate.**
Purpose: proves DNS points at the VPS and the certificate covers both names.
"(STAGING)" in the issuer is expected at this point.
```bash
openssl s_client -connect tunnel.example.com:443 -servername tunnel.example.com </dev/null 2>/dev/null | openssl x509 -noout -issuer -ext subjectAltName
```
Expected: an issuer containing `(STAGING)`, and
`DNS:tunnel.example.com, DNS:*.tunnel.example.com` (in either order).

**Step 3.11 [VPS] — Switch to real certificates.**
Purpose: get a certificate browsers trust. share-edge notices that the
configured certificate authority changed and requests a new certificate on
its own at the next start.
1. In `~/share-edge/share-edge.toml`, change the line
   `directory = "letsencrypt-staging"` to `directory = "letsencrypt"`.
2. Restart with the new config:
```bash
cd ~/share-edge
docker compose up -d --force-recreate
docker compose logs -f share-edge
```
Wait for `TLS: new certificate in use` and the `ready` line again.

**Step 3.12 [Your computer] — Final check.**
Purpose: confirms both names lead to share-edge's address, then makes a
normal HTTPS request with full certificate checking.
```bash
nslookup tunnel.example.com
nslookup anything.tunnel.example.com
curl https://tunnel.example.com/healthz
```
Expected: both lookups answer `203.0.113.20` (not your other address), and
`curl` prints `ok`. Also, on the VPS, `docker compose ps` shows the container
as `(healthy)`.

---

## Part 4 — Accounts

**Purpose:** give people access, see who is using the edge, and remove access.
**When:** whenever needed. All commands run in `~/share-edge` on the VPS,
while share-edge is running. (With the portal on, Part 9, accounts are made
in the browser instead: `invite` and `revoke` answer `accounts are managed at
https://portal.example.com`, while `users` and `tunnels` still work.)

**Step 4.1 [VPS] — Invite someone.**
Purpose: makes a one-time sign-in code for one name. It works once, for that
name only, for 24 hours (`invite_valid_hours`; or add `--hours 72`).
```bash
docker compose exec share-edge share-edge invite johndoe
```
It prints two versions of the sign-in command for that person, with the code
filled in. Send one privately:
```
Invite for johndoe: works once, until 2026-12-07T10:00:00Z.

On johndoe's computer, with kiri built for this edge:
    kiri share login --dev johndoe:3f1c0a9b7d2e46c81a5b9e07

With stock kiri (once; it remembers the edge only if you add "server" to ~/.kiri/share.json):
    KIRI_SHARE_SERVER=tunnel.example.com kiri share login --dev johndoe:3f1c0a9b7d2e46c81a5b9e07
```
The first line is for a Kiri built in Part 6; the second for the official
Kiri, which Part 5 then makes permanent.

**Step 4.2 [VPS] — List accounts.**
Purpose: who has signed in, how, on how many devices, this month's traffic,
and their reserved names.
```bash
docker compose exec share-edge share-edge users
```

**Step 4.3 [VPS] — List live tunnels.**
Purpose: every share open right now, whose it is, and what it points at.
```bash
docker compose exec share-edge share-edge tunnels
```

**Step 4.4 [VPS] — Remove someone's access.**
Purpose: signs the account out on every device and stops its live shares at
once (they see "signed out by this edge's admin"). Their reserved names stay
theirs; a new invite lets them back in.
```bash
docker compose exec share-edge share-edge revoke johndoe
```

**Step 4.5 [VPS] — Allow another GitHub user.**
Purpose: GitHub sign-in only admits logins listed in `github_allow`.
1. In `share-edge.toml`, add the login, e.g. `github_allow = ["johndoe", "colleague"]`.
2. Apply it:
```bash
docker compose up -d --force-recreate
```
Live shares reconnect by themselves within seconds.

---

## Part 5 — Point Kiri at your edge (no rebuild)

**Purpose:** use the official Kiri (as installed from runkiri.com or your
package manager) with your edge. Kiri reads the edge address from
`~/.kiri/share.json`; that one setting is used by the `kiri` command, the
background engine and the app window, on macOS, Linux and Windows, and it
survives Kiri updates. This is the most dependable way, even if you also build
your own Kiri (Part 6).
**When:** one time per computer.

**Step 5.1 [Your computer] — Sign in to your edge.**
Purpose: gets a token from your edge. The variable points this one command at
your edge, since Kiri doesn't know about it yet.

macOS / Linux:
```bash
KIRI_SHARE_SERVER=tunnel.example.com kiri share login --dev johndoe:CODE-FROM-STEP-4.1
```
Windows (PowerShell):
```powershell
$env:KIRI_SHARE_SERVER = "tunnel.example.com"
kiri share login --dev johndoe:CODE-FROM-STEP-4.1
Remove-Item Env:KIRI_SHARE_SERVER
```
Expected: `Signed in to Kiri Share as johndoe (development edge).` ("development
edge" is just Kiri's wording for this sign-in method.)

**Step 5.2 [Your computer] — Make the edge permanent.**
Purpose: from now on every part of Kiri uses your edge, with no variable.
Open `~/.kiri/share.json` (Windows: `%USERPROFILE%\.kiri\share.json`). Step 5.1
wrote `token`, `login` and `device` into it. Add the `server` line so the
whole file looks like this — keep your own `token` and `device` values exactly
as they are:
```json
{
  "server": "tunnel.example.com",
  "token": "ks_…your token, unchanged…",
  "login": "johndoe",
  "device": "…your device id, unchanged…"
}
```

**Step 5.3 [Your computer] — Check.**
Purpose: confirms Kiri talks to your edge and is signed in.
```bash
kiri share status
```
Expected: `◆ Kiri Share  tunnel.example.com` and `account  johndoe`.

**Step 5.4 [Your computer] — Sign in with GitHub instead (optional).**
Purpose: for people on `github_allow` (Part 2, Step 4.5), and the only way the
Kiri app window signs in. Use this instead of Step 5.1.
1. Create `~/.kiri/share.json` (Windows: `%USERPROFILE%\.kiri\share.json`)
   with just this content — Kiri adds the rest itself:
```json
{
  "server": "tunnel.example.com"
}
```
2. Sign in, then approve the code GitHub shows:
```bash
kiri share login
```
   Or in the Kiri app: **Share** → **Continue with GitHub**.

---

## Part 6 — Build your own Kiri that uses your edge by default

**Purpose:** a Kiri build whose built-in edge address is yours instead of
`edge.runkiri.com`, so a fresh install needs no `share.json` edit.
**When:** one time, and again for each new Kiri version you want.

**What changes in Kiri — one file only: `crates/kiri/src/share.rs`.**
Windows compiles this same file (the Windows app includes it directly), so the
change covers macOS, Linux and Windows. In that file:

| Line | Upstream | Yours |
|---|---|---|
| `const DEFAULT_SERVER` | `"edge.runkiri.com:443"` | `"tunnel.example.com:443"` |
| help text of `kiri share` | mentions `runkiri.cloud` and Kiri's name review | your domain, names approved at once, `--dev NAME:CODE` |
| top-of-file comment | names edge.runkiri.com | says where the address comes from |

Deliberately **not** changed:
- `download.runkiri.com` (updates, Docker CLI downloads, Kiri Forge) — that is
  Kiri's software delivery, not sharing.
- The words "Kiri Cloud" in the app window — text only, and changing it would
  break its 41 translations.
- The build key and verification code — your edge never asks for it.

The address is a plain constant on purpose: Kiri's Linux build compiles inside
a Docker container that receives no environment variables, so a build-time
variable would silently be lost there.

`kiri-fork/kiri-share-edge.patch` holds the change; `kiri-fork/share.rs` is the
complete changed file, made from Kiri commit `f3dd796` (2026-12-02).

**Step 6.1 [Build machine] — Get Kiri's source and this package.**
Purpose: the code to build, and the patch from this package next to it.
Needs git, Rust (https://rustup.rs) and, for the macOS kernel/disk steps and
the Linux build, Docker.
```bash
cd ~
tar xzf share-edge-0.3.1.tar.gz
git clone https://github.com/libracoder/kiri.git ~/kiri
```

**Step 6.2 [Build machine] — Apply the change.**
Purpose: puts the edited `share.rs` in place. `--check` first confirms the
patch fits this Kiri version without changing anything.
```bash
cd ~/kiri
git apply --check ~/share-edge/kiri-fork/kiri-share-edge.patch
git apply ~/share-edge/kiri-fork/kiri-share-edge.patch
```
If `--check` reports that the patch doesn't apply (Kiri changed those lines
since `f3dd796`), open `crates/kiri/src/share.rs` and change the one line that
matters by hand:
`const DEFAULT_SERVER: &str = "edge.runkiri.com:443";` →
`const DEFAULT_SERVER: &str = "tunnel.example.com:443";`
(Copy `kiri-fork/share.rs` over it only when your checkout is exactly
`f3dd796`; on any other version it would undo Kiri's newer changes.)

**Step 6.3 [Build machine] — Put in your domain.**
Purpose: the patch carries the placeholder `tunnel.example.com`; this replaces
it with your real domain (works on macOS and Linux).
```bash
cd ~/kiri
perl -pi -e 's/tunnel\.example\.com:443/tunnel.yourdomain.com:443/' crates/kiri/src/share.rs
grep -n '^const DEFAULT_SERVER' crates/kiri/src/share.rs
```
Expected: `const DEFAULT_SERVER: &str = "tunnel.yourdomain.com:443";`

**Step 6.4 [Build machine] — Run Kiri's own tests for this file.**
Purpose: confirms the change compiles and Kiri's own sharing tests still
pass.
```bash
cd ~/kiri
cargo test -p kiri --bin kiri share::
```

**Step 6.5 [Build machine] — Build.** Use the commands for your system; they
are Kiri's own build steps (Kiri's `docs/development.md`).

*macOS (Apple silicon).* Purpose: builds the Linux guest Kiri runs containers
in (once), then the app at `target/Kiri.app`. Docker must be running for the
kernel and disk steps.
```bash
cd ~/kiri
cargo xtask kernel
cargo xtask disk
cargo xtask guest
cargo xtask app
```
For an Intel Mac add `--arch x86_64` to the `kernel`, `guest` and `app`
commands (not `disk`); the app is then `target/intel/Kiri.app`.

*Linux (x86-64 PC or server).* Purpose: builds the static `kiri` program (the
command and the background engine). Without `--arch amd64`, Kiri builds for
ARM.
```bash
cd ~/kiri
cargo xtask linux --arch amd64
```
Result: `target/linux-x86_64/release/kiri`. (ARM Linux: `cargo xtask linux`,
result in `target/linux/release/kiri`.)

*Windows.* Purpose: builds the Windows app bundle and its installer. Run in
Kiri's Windows development setup (see Kiri's `docs/development.md`).
```powershell
cargo xtask windows
cargo xtask msi
```

**Step 6.6 [Your computer] — Install your build.**

*macOS.* Purpose: replace the installed app with yours. Quit Kiri first.
```bash
rm -rf /Applications/Kiri.app
cp -R ~/kiri/target/Kiri.app /Applications/
```

*Linux.* Purpose: replace the packaged `kiri` program and restart Kiri's
background service so it runs the new one.
```bash
sudo install -m 755 ~/kiri/target/linux-x86_64/release/kiri /usr/bin/kiri
sudo systemctl restart kiri
```
Kiri's separate Linux app window (`/usr/lib/kiri/kiri-window`) is its own
program and keeps the built-in runkiri address; if you use it, keep the
`"server"` line from Step 5.2.

*Windows.* Purpose: install your build. Run the installer Step 6.5 made,
`Kiri-<version>-x86_64.msi`.

**Step 6.7 [Your computer] — Sign in and check.**
Purpose: your build knows the edge, so no variable is needed.
```bash
kiri share login --dev johndoe:CODE-FROM-STEP-4.1
kiri share status
```
Expected: `◆ Kiri Share  tunnel.yourdomain.com`.

**Important:** Kiri updates itself from runkiri.com. Accepting an update
replaces your build with the official one, whose built-in address is
`edge.runkiri.com` again. The `"server"` line in `~/.kiri/share.json`
(Step 5.2) keeps working through updates, which is why Part 5 is the
dependable setting.

---

## Part 7 — Daily use

**Purpose:** sharing, once Part 5 or Part 6 is done.
**When:** routine.

**Step 7.1 [Your computer] — Share, reserve names, check usage.**
Purpose: the everyday `kiri` commands; each line's comment says what it does.
```bash
kiri 3000                     # share localhost:3000 at https://share-xxxx.tunnel.example.com
kiri 3000 demo                # reserve "demo" (approved at once) → https://demo.tunnel.example.com
kiri share web                # share a container by name
kiri share names              # your reserved names, and which are live
kiri share release demo       # give a reserved name up
kiri share status             # account, limits, this month's traffic
kiri share logout             # sign this computer out
```
- A share without a reserved name keeps its address when it reconnects (while
  the edge stays up). A restart of the edge gives it a new random ending; a
  reserved name never changes.
- Shared addresses are public: anyone with the link can open them.
- With the portal on (Part 9), addresses carry the user's code:
  `https://demo.<code>.tunnel.example.com`. The same commands work; the portal's
  **Apps** page shows the full address of each share.

---

## Part 8 — Update and look after the edge

**Purpose:** keep share-edge current and know where its data lives.
**When:** routine.

**Step 8.1 [VPS] — Update to a new share-edge version.**
Purpose: rebuild with the new source and restart. Live shares reconnect by
themselves; accounts, names and the certificate are kept on the data volume.
Copy the new package over first (as in Steps 3.1–3.2; `.env` and
`share-edge.toml` are not in the package, so yours stay — including the
address choice from Step 3.3), then:
```bash
cd ~/share-edge
docker compose build
docker compose up -d
```

**Step 8.2 [VPS] — Read the log.**
Purpose: see sign-ins, tunnels, DNS changes and certificate renewals.
```bash
cd ~/share-edge
docker compose logs --tail 100 share-edge
```
For more detail, set `RUST_LOG=debug` in `.env`, then
`docker compose up -d --force-recreate`.

**Certificate renewal:** automatic. share-edge checks every 6 hours and
renews 30 days before expiry; the log shows `TLS: certificate is due for
renewal` and then `TLS: new certificate in use`.

**What the data volume holds** (`share-edge-data`, mounted at `/data`):

| File | Contents |
|---|---|
| `state.json` | accounts, sign-in tokens (stored only as hashes), unused invite codes (hashed), reserved names, monthly traffic |
| `certs/fullchain.pem`, `certs/privkey.pem` | the current certificate and its key |
| `certs/issuer.txt` | which ACME server issued it |
| `acme/account.json` | the Let's Encrypt account key |
| `reports.jsonl` | crash/diagnostic reports Kiri sends to its edge (capped at 20 MB) |
| `admin.sock` | how `share-edge invite` and friends talk to the running server |
| `portal.db` (+ `portal.db-wal`) | portal only: accounts, password hashes, computers, apps, usage |
| `certs/users/CODE.pem`, `.key`, `.issuer` | portal only: each user's `*.CODE.domain` certificate |

---

## Part 9 — The portal

**Purpose:** accounts with email and password instead of invite codes or
GitHub, for many people sharing apps from their own computers.
**When:** one time to turn it on. Accounts from before aren't carried over.

With `portal.domain` set, apps are at `<app>.<code>.<domain>`: the 12-character
code is fixed per user, so two users can both have a `myapp`. Each user gets a
Let's Encrypt certificate for `*.<code>.<domain>` (a minute or two after the
account is made) and one permanent DNS record. Two outside limits set how
many people fit:

- *Let's Encrypt* issues about 50 new certificates a week per registered
  domain, so add people a few at a time; share-edge waits an hour and retries
  when it is told `rateLimited`.
- *Cloudflare* caps DNS records per zone: **200 on a Free-plan zone created
  since 2024-09-01** (1,000 on older Free zones, 3,500 on Pro and Business).
  After the `tunnel`, `portal` and 2 temporary ACME TXT records, and whatever
  else your zone already holds, a new Free zone has room for **roughly 190
  users**. Only the Free plan has been tested.

Codes appear in public certificate logs: they aren't secret, and anyone with
an app's link can open it.

**Step 9.1 [VPS] — Turn it on.** In `share-edge.toml`, choose a `domain` for
apps and a portal name in the same zone but outside it, and test:
```toml
domain = "kiri.example.com"

[portal]
domain = "portal.example.com"
```
share-edge refuses to start unless all of these hold:
- `portal.domain` is in the same Cloudflare zone as `domain`, and not under
  it (`portal.kiri.example.com` is rejected; user codes live there).
- `dns.mode` is `wildcard` (the default).
- `auth.github_client_id` and `GITHUB_CLIENT_ID` in `.env` are empty: the
  portal replaces GitHub and invite codes.
```bash
docker compose run --rm share-edge check
docker compose up -d --force-recreate
```
Expected from `check`, after the Cloudflare lines:
```
dns         will point kiri.example.com at A 203.0.113.20
dns         will point portal.example.com at A 203.0.113.20
dns         will add *.CODE.kiri.example.com for each portal user
tls         certificate for kiri.example.com and portal.example.com, plus *.CODE.kiri.example.com per portal user, from https://acme-v02.api.letsencrypt.org/directory
sign-in     portal at https://portal.example.com
```
The `ready` line in the log ends with `sign-in by the portal`.

**Step 9.2 [VPS] — Make the first admin.** Prints a link to set the password.
The same command lets an admin who forgot it back in.
```bash
docker compose exec share-edge share-edge admin you@example.com you
```
Open the link in a browser (it works once, for `portal.link_hours`, 72 by
default) and choose a password. You are now signed in to
`https://portal.example.com`.

**Step 9.3 [Browser] — Add people.** **Management → New user**: email,
username and, if you like, limits for that person. Copy the setup link it
shows and send it to them privately. They open it and choose a password.

**Step 9.4 [Your computer] — Connect a computer.** Each person does this once
per computer, signed in to the portal, on its **Connect** page. The page shows
these commands with the real names filled in; no invite code, no
`KIRI_SHARE_SERVER`, no Part 5 or Part 6 needed.

macOS / Linux (installs Kiri with Homebrew if it's missing, writes
`~/.kiri/share.json`, keeping any earlier one as `share.json.bak`, then signs
in):
```bash
curl -fsSL https://portal.example.com/connect.sh | sh
```
Windows (PowerShell), after installing Kiri from runkiri.com/releases:
```powershell
New-Item -ItemType Directory -Force "$HOME\.kiri" | Out-Null
Set-Content "$HOME\.kiri\share.json" '{ "server": "kiri.example.com" }'
kiri share login
```
`kiri share login` prints **Sign in to Kiri Share with GitHub** with a code
like `BCDF-GHJK` and opens the portal's **Connect** page. The GitHub wording
is Kiri's own; the portal is what opens. Check the code matches and click
**Approve**. Kiri then says it is signed in, and the computer appears under
**Computers**.

Don't use `kiri share login --dev NAME:CODE` with the portal: the edge
refuses it with `run kiri share login instead: it opens this edge's portal`.

**Step 9.5 [Your computer] — Share an app.** With the app on port 3000:
```bash
kiri 3000 myapp
```
It is online at `https://myapp.<code>.kiri.example.com` while that command
runs, and listed under **Apps**, where the owner can stop, pause or delete
it, and an admin can stop anyone's under **Management → Apps online now**. **Pause**
keeps the name but refuses the share until **Resume**. Disconnecting a
computer under **Computers** signs it out and ends its shares. Suspending a
user under **Management** signs out all their browsers and computers at once.

**Many connections.** Docker's address translation remembers every
connection; Linux's default table holds 65,536, after which new visitors are
silently dropped. Raise it on the VPS (the table uses about 300 bytes per
connection, only while they exist):
```bash
echo nf_conntrack | sudo tee /etc/modules-load.d/share-edge.conf
printf 'net.netfilter.nf_conntrack_max = 1048576\nnet.netfilter.nf_conntrack_buckets = 262144\n' | sudo tee /etc/sysctl.d/90-share-edge.conf
sudo sysctl -p /etc/sysctl.d/90-share-edge.conf
```
The `[limits]` settings `visitor_idle_secs`, `visitors_per_app`,
`visitors_per_ip`, `window_kb` and `buffer_mb` (see share-edge.example.toml)
keep idle or greedy visitors from crowding an app out.

**Backups.** `portal.db` and `certs/` are on the data volume. To copy the
database while it runs, include `portal.db-wal`.

---

## Settings reference

Every setting is in `share-edge.example.toml` with an explanation. The ones
you are most likely to change:

| Setting | Default | Meaning |
|---|---|---|
| `domain` | — | base name: shares are `NAME.domain` |
| `tls.source` | `acme` | `acme` (automatic) or `files` (you supply `cert_file`/`key_file`; re-read every 5 minutes) |
| `acme.directory` | `letsencrypt` | `letsencrypt`, `letsencrypt-staging`, or any ACME server URL |
| `dns.manage` | `true` | `false` if you create the two DNS records yourself |
| `dns.mode` | `wildcard` | `per-tunnel`: one record per live share instead of `*`; a new name can take a minute to reach visitors |
| `dns.ipv4` / `dns.ipv6` | `auto` / `off` | an address, `auto`, or `off`. With two or more addresses on the VPS, set share-edge's address: `auto` finds the outgoing one |
| `auth.github_allow` | `[]` | GitHub logins allowed; `["*"]` for anyone |
| `limits.tunnels_per_account` | `0` | open shares per account (0 = no limit) |
| `limits.reserved_names_per_account` | `0` | reserved names per account |
| `limits.bytes_per_sec` | `0` | speed per share, each direction |
| `limits.monthly_transfer_mb` | `0` | traffic per account per month (UTC) |
| `portal.domain` | `""` | the portal's own name (Part 9); empty: portal off |
| `portal.session_hours` | `168` | how long a browser stays signed in to the portal |
| `portal.link_hours` | `72` | how long setup and password-reset links work |

Environment variables (from `.env`): `CLOUDFLARE_API_TOKEN` and
`GITHUB_CLIENT_ID` override the file; `SHARE_EDGE_IP` is the VPS address
Docker opens ports 80 and 443 on (empty: all addresses); `RUST_LOG` sets log
detail; `SHARE_EDGE_CONFIG` is the config path (the image sets it).

---

## Troubleshooting

| You see | Meaning | Fix |
|---|---|---|
| `Cloudflare rejected the API token` | token wrong, expired or deleted | new token (Step 1.2) into `.env`, then `docker compose up -d --force-recreate` |
| `no Cloudflare zone on this token's account holds …` | `domain` isn't under a zone the token can read | check `domain`; give the token `Zone · Zone · Read` on that zone |
| `Cloudflare: … (403 Forbidden)` on a DNS step | token lacks `Zone · DNS · Edit` | edit the token's permissions in Cloudflare |
| `Cloudflare: … (429 Too Many Requests)` | over 1,200 API requests in 5 minutes on this Cloudflare account, all tools together | wait five minutes; share-edge retries by itself |
| `Cloudflare: …` on creating a record, mentioning the record quota or limit | the zone is full: 200 records on a new Free-plan zone | delete records you don't need, or upgrade the zone's plan; with the portal, this caps how many users fit (Part 9) |
| `could not find this server's public address` | the VPS can't reach Cloudflare's address page | set `ipv4 = "your.public.address"` in `[dns]` |
| `TLS: could not get a certificate: … did not accept the DNS challenge` | Let's Encrypt couldn't see the TXT record yet | raise `acme.dns_wait_secs` to 60; check Step 1.1 (no CNAME at that name) |
| `TLS: could not get a certificate: … rateLimited` | too many attempts on production | wait the time it states; test on `letsencrypt-staging` |
| `listen.https = 0.0.0.0:443: Address already in use` | something else uses port 443 on the VPS | stop it, or change the ports in `docker-compose.yml` |
| `docker compose up`: `Bind for 203.0.113.20:443 failed: port is already allocated` or `address already in use` | another service listens on 443 on every address | make that service listen on its own address only (Step 3.3) |
| `docker compose up`: `cannot assign requested address` | `SHARE_EDGE_IP` isn't an address of this VPS | check it against `ip -4 addr show scope global` (Step 3.3) |
| shares open your other service, or DNS shows the other address | `dns.ipv4` is `auto` or wrong | set `ipv4 = "203.0.113.20"` in `[dns]`, then `docker compose up -d --force-recreate` |
| container `(unhealthy)` soon after the first start | still getting the certificate | normal for up to a few minutes; watch the log |
| `kiri`: `that invite code is wrong, already used, or expired` | as it says; codes work once | new invite (Step 4.1) |
| `kiri`: `this edge signs in with invite codes` | `--dev` was given a name without `:CODE` | use `kiri share login --dev NAME:CODE` |
| `kiri`: `the GitHub account X isn't allowed on this edge` | login not in `github_allow` | Step 4.5 |
| `kiri`: `GitHub sign-in isn't set up on this edge` | no `GITHUB_CLIENT_ID` | Part 2 and Step 3.4, or use an invite |
| `kiri`: `run kiri share login instead: it opens this edge's portal` | `--dev` used on an edge with the portal on | Step 9.4: `kiri share login` without `--dev` |
| `config: portal.domain … must be outside domain` | portal name sits under the app domain | pick a portal name next to it, e.g. `portal.example.com` |
| `config: the portal replaces GitHub sign-in` | `GITHUB_CLIENT_ID` set with the portal on | empty it in `.env` and `share-edge.toml` |
| `portal.domain … is not inside the Cloudflare zone` | portal name is in another zone | use a name in the same zone as `domain` |
| `share-edge invite`: `accounts are managed at https://portal.…` | the portal is on; invite codes are off | make the account in the portal, Step 9.3 |
| visitors get "Nothing is shared at … right now" | no live share at that name | start the share; check `share-edge tunnels` |
