# Publishing the webhook endpoint

Central Hub works **unpublished**: API polling delivers every alert within about two minutes and events within five.
Publish the webhook only if you want alerts in real time.

Central's cloud sends webhooks to `https://<public-host>/webhook/central/<WEBHOOK_PATH_TOKEN>`, so that URL must be
reachable from the internet over **HTTPS with a publicly trusted certificate**. Nothing else needs to be public.

Built-in protection: requests coming from outside `DASHBOARD_ALLOW_CIDRS` (private ranges by default) can only reach
`/webhook/central/<token>` and `/healthz`; the dashboard and `/api/v1` answer 404 to them. This holds for every option
below, but limit the exposed paths at the proxy as well.

## Option A: Cloudflare Tunnel (no inbound ports)

Good when you cannot open ports. The tunnel runs on the Central Hub machine and connects out to Cloudflare.

**Quick test** (random `*.trycloudflare.com` URL that changes on every restart):

```bash
cloudflared tunnel --url http://127.0.0.1:8000
```

Copy the printed `https://….trycloudflare.com` URL and use `https://….trycloudflare.com/webhook/central/<WEBHOOK_PATH_TOKEN>`.

**Production** (stable host name on your Cloudflare-managed domain):

```bash
cloudflared tunnel login
```
```bash
cloudflared tunnel create central-hub
```
```bash
cloudflared tunnel route dns central-hub central-hub.example.com
```

`~/.cloudflared/config.yml`:

```yaml
tunnel: central-hub
credentials-file: /home/<user>/.cloudflared/<tunnel-id>.json
ingress:
  - hostname: central-hub.example.com
    path: ^/(webhook/central/.*|healthz)$
    service: http://127.0.0.1:8000
  - service: http_status:404
```

```bash
cloudflared tunnel run central-hub
```

(or `sudo cloudflared service install` to run it as a service). The `path` rule keeps everything except the webhook
off the internet at Cloudflare's edge.

## Option B: public domain + reverse proxy

Needs a DNS name pointing to your public IP and TCP 80/443 forwarded to the Central Hub machine.

With **Caddy** (automatic Let's Encrypt certificates), adapt `deploy/Caddyfile`:

```
central-hub.example.com {
	@public path /webhook/central/* /healthz
	handle @public {
		reverse_proxy 127.0.0.1:8000
	}
	@internal remote_ip 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
	handle @internal {
		reverse_proxy 127.0.0.1:8000
	}
	handle {
		respond "Not found" 404
	}
}
```

With **nginx**, proxy only `location /webhook/central/` and `location = /healthz` on the public server block, with
`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` and `proxy_set_header X-Forwarded-Proto $scheme;`.

When the dashboard is served through the proxy over HTTPS, set in `.env`:

```
COOKIE_SECURE=1
PUBLIC_BASE_URL=https://central-hub.example.com
```

If the proxy runs on another machine, add its IP to `FORWARDED_ALLOW_IPS` and start the hub with `HOST=0.0.0.0`
(firewall port 8000 to that proxy only).

## Configure the webhook in Central

1. Find the URL: **Settings → Webhook from Central** shows the path; put your public host in front of it.
2. In New Central / HPE GreenLake create a webhook with that URL and a **shared secret** (4–100 characters).
3. Enter the same secret in **Settings → Webhook from Central → Shared secret** and save.
4. Central sends a verification challenge; the hub answers it automatically (see **Webhook log**). The `OPTIONS` rate
   negotiation is answered with `WEBHOOK_ALLOWED_RATE`.
5. Subscribe the alerts you want to this webhook and send a test. Central's test messages and sample alerts are
   recognised and not stored as real alerts.
6. Keep **Signature check** on `log` first. When the *Signature* column of the Webhook log shows `valid`, switch to
   `enforce`.

## Checks

From outside the network (a phone on mobile data):

```bash
curl -s https://central-hub.example.com/healthz
```

must return `{"status":"ok",...}`, and `https://central-hub.example.com/login` must return 404.

If no webhook arrives, see [troubleshooting.md](troubleshooting.md#webhooks).
