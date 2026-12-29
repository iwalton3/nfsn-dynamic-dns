# NearlyFreeSpeech.net Dynamic DNS Script

This is a python script that will automatically update your NearlyFreeSpeech.net domain name (or subdomain) to point to the desired dynamic IP address. This script supports Python 3.7.

Usage:
1. Clone the git repository: `git clone https://github.com/iwalton3/nfsn-dynamic-dns`
2. Install the dependencies: `pip3 install dnspython requests`
3. Generate an API key in the NFSN member interface: Profile tab, Actions, Manage API Key.
4. Configure `upd-nfsn-dns.py` with the domain and user credentials.
5. Configure NTP on the server, as if clock drifts further than 5 seconds the request will fail.
6. Configure a cron job such as `*/5 * * * * /path/to/upd-nfsn-dns.py`.

## Certbot DNS-01 hook

`certbot-nfsn-hook.py` lets certbot renew certificates with DNS records instead of HTTP, so the server does not need to be reachable from the internet. It only makes outbound connections: HTTPS, and DNS over TCP port 53. It is a single file with no dependencies beyond Python 3.

1. Copy it to the server: `sudo install -m 755 certbot-nfsn-hook.py /usr/local/bin/`
2. Create `/etc/letsencrypt/nfsn.ini`, owned by root with mode 600:

   ```ini
   [nfsn]
   login = username
   api_key = API_KEY
   zone = example.com
   # From: dig +short NS example.com
   nameservers = ns.phx3.nearlyfreespeech.net ns.phx6.nearlyfreespeech.net
   ```

3. If the certificate also covers names outside `zone`, add a CNAME for each one at its own DNS host. This includes `www` names. For `other.net` and `www.other.net`:

   ```
   _acme-challenge.other.net.      CNAME  _acme-challenge.example.com.
   _acme-challenge.www.other.net.  CNAME  _acme-challenge.example.com.
   ```

4. Switch the existing certificate over (certbot 2.3 or newer). This does a test renewal and only saves the settings if it works:

   ```
   sudo certbot reconfigure --cert-name example.com \
     --authenticator manual --preferred-challenges dns \
     --manual-auth-hook "/usr/local/bin/certbot-nfsn-hook.py auth" \
     --manual-cleanup-hook "/usr/local/bin/certbot-nfsn-hook.py cleanup"
   ```

After that, plain `certbot renew` uses the hook. The clock must be accurate to within 5 seconds, as above.

Run the tests with `python3 -m unittest`.

Based on:
 - https://www.mitsake.net/2016/04/nfsn-and-ddns-take-2/
 - https://github.com/joshkunz/nfsn.py

