# Handle MCP til ChatGPT

Gatewayen i denne mappe kører uafhængigt af den lokale stdio-server i `src/`.
ChatGPT taler Streamable HTTP med POST og JSON-svar. Notifikationer får 202.
Der er ingen vedvarende MCP-session eller SSE-strøm. Gatewayen starter en
ny stdio-proces pr. kald og initialiserer den med klientens protokolversion.
Det koster lidt opstartstid og holder upstreams globale tilstand adskilt.
Kald fra samme Entra-bruger serialiseres. Højst fire processer arbejder
samtidig, og tidsgrænsen er 85 sekunder pr. MCP-kald og 45 for butikslogin.

## Identitet og installation

1. Opret **DoWEB - Handle MCP** som single tenant, Web i DoWEBs Entra.
   Registrer kun `https://handle.doweb.dk/oauth/entra/callback`. Fjern
   eventuel standardtilladelse til Graph User.Read. Login bruger openid og
   profile, en tenantspecifik issuer, RS256/JWKS, audience, tid, oid,
   nonce, browserbundet engangs-state og S256. Find brugerens Object ID i
   Entra Users eller med `az ad signed-in-user show --query id` efter kontrol
   af den aktive konto. Brug en dedikeret klienthemmelighed.
2. Vælg projekt **Handle MCP**, applikation **handle-mcp**, GitHub
   dennis2848/handle-mcp, branch hosted-oauth, build path /, Dockerfile
   hosted/Dockerfile og context . i Dokploy. Vælg den aftalte node, én
   replica, stop-first og restart ved fejl. Aktivér push-deploy efter
   første verificerede opsætning. Fasthold noden ved lokale volumes.
3. Montér named volume **handle-mcp-data** på /data fra første start.
   En tom Docker-volume arver /data fra imaget. Bekræft 10001:10001 og
   0700, database 0600. Brug privat /dev/shm (tmpfs) og ingen delt IPC.
   Undlad mounts eller miljøvariabler fra en lokal Handle-installation.
4. Kontrollér DNS før oprettelse. Peg det ledige navn handle.doweb.dk på
   den valgte offentlige Traefik-vært. Rout hele / med HTTPS, Let's Encrypt
   og intern port 8000, ingen offentlig portbinding. Deaktivér adgangslogs
   med query, headers eller body på alle lag. Uvicorn access-log er slået fra.
   Der er en fælles grænse på 60 forespørgsler/minut pr. loginrute og metode,
   12 for POST /accounts. Sæt også en IP-grænse ved kanten ved behov.
5. Kontrollér /health (200), begge discovery-dokumenter og 401 med
   WWW-Authenticate på POST /mcp uden token. GET /mcp kan give 405.

## Runtime

Angiv følgende som runtime-konfiguration. Brug aldrig build args til secrets.

```dotenv
PUBLIC_URL=
TENANT_ID=
OWNER_OID=
ALLOWED_OIDS=
ENTRA_CLIENT_ID=
ENTRA_CLIENT_SECRET=
CHATGPT_CLIENT_SECRET=
CHATGPT_REDIRECT_URI=
VAULT_KEY=
ALLOW_CART=
DB_PATH=
BACKUP_DIR=
```

PUBLIC_URL er HTTPS-origin uden sti. OWNER_OID er påkrævet. Start med tom
ALLOWED_OIDS og ALLOW_CART sat til false. Udelad DB_PATH og BACKUP_DIR for
standarderne /data/handle.sqlite3 og /data/snapshots. Brug en Fernet-nøgle
(32 kryptografisk tilfældige bytes URL-safe base64 med padding) og en separat
tilfældig ChatGPT-hemmelighed (32 bytes i hex). Generér kun én gang. Opbevar
produktionsværdier i adskilt adgangsbegrænset password manager og i den
relevante applikations runtime. Undgå terminaludskrift og shellhistorik.

## Tilslutning

Åbn /accounts med Microsoft. Tilslut hver butik separat. Kun den enkelte
bruger indtaster sine butiksoplysninger. Vælg REMA-butikker i prioriteret
rækkefølge med by, navn eller postnummer. Gemt session er ingen garanti for
fortsat gyldighed. Genforbind efter udløb. Fjern sletter den aktive lokale
kopi. Tilbagekald også hos butikken ved mistanke om misbrug. Weblogin varer
30 minutter. Log ud efter brug.

I ChatGPT på web, vælg Plugins → + → Add custom MCP server. Brug navnet
Handle MCP og https://handle.doweb.dk/mcp. Vælg OAuth med foruddefineret
klient, ID `handle`, CHATGPT_CLIENT_SECRET og scopes `handle:access offline_access`
hvis feltet vises. Kontrollér advarslen, vælg Create as a plugin og log ind
med Microsoft. Kontrollér de ti læseværktøjer. I den ældre brugerflade
bruges Settings → Apps → Create → Scan Tools. Hver bruger forbinder selv.

Gatewayen annoncerer og returnerer iss (RFC 9207). Brug den præcise
redirect fra ChatGPT, normalt https://chatgpt.com/connector_platform_oauth_redirect.
En eventuel specifik https://chatgpt.com/connector/oauth/{callback_id} skal
konfigureres ordret. Ingen wildcards. Den faste klient med S256 og Basic
eller client_secret_post gør offentlig DCR og ekstern CIMD-opslag overflødige
for denne ene integration. Se [OpenAI OAuth](https://developers.openai.com/plugins/build/auth)
og [tilslutning](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt).

## Drift og gendannelse

SQLite passer til få brugere på én vært. Brug ikke delt netværksdisk eller
flere workers. Alle payloads er Fernet-krypterede. Indekser er hashes,
udløbstider er synlige. Adgangstokens varer en time og roterende refresh
tokens 30 dage. Grants er afgrænset af tenant, klient og public origin.

- Tilføj kommaadskilte bruger-OID'er i ALLOWED_OIDS og redeploy. Fjern og
  redeploy for at afvise en bruger ved næste kald. Fjernelse sletter ikke
  gemte data. Tidligere grants kan være gyldige ved hurtig gentilføjelse.
- Hver time kontrolleres dagens UTC-snapshot. SQLite backup-API og
  integrity_check køres før atomisk publicering, syv daglige kopier beholdes.
  Første kopi kan være fra før dagens login. Overvåg snapshot-alder og
  "SQLite snapshot failed". Replikér snapshots krypteret til en separat
  backupdestination med begrænset adgang. Lokale kopier alene beskytter
  ikke mod tab af værten. Opbevar VAULT_KEY separat.
- Restore i et nyt volume med stoppet applikation. Kopiér den kontrollerede
  snapshotfil som handle.sqlite3, ret ejer og rettigheder, gendan samme
  nøgle, tenant, origin og klient-id. Start én instans. Kontrollér health,
  login og læsekald inden skift. Behold oprindeligt volume til rollback.
  Tidligere grants kan genopstå ved restore. Ved kompromittering skal man
  invalidere grants og genforbinde konti fra en ren database.
- Rotér Entra-secret ved at oprette en ny, opdatere runtime og afprøve
  login før den gamle tilbagekaldes. Rotér ChatGPT-secret koordineret i
  klient og server. En ny VAULT_KEY kræver offline genkryptering af alle
  poster eller en ny database med nyt login. Overskriv aldrig nøglen ved deploy.
- Ved 403 kontrollér tenant, bruger-OID, cookies, nonce og Origin. Ved 401
  kontrollér klient, token og metadata. Ved 429 vent mindst et minut. Ved
  502/503 kontrollér butik, tidsgrænser, volumen, nøgle og kapacitet.
  Del ikke callback-URL'er, HTTP-headere eller databaseindhold.

## Test og upstream

Kør fra repository-roden på en isoleret testmaskine.

```sh
uv run --frozen --python 3.12 pytest -q
docker build -f hosted/Dockerfile -t handle-mcp:review .
docker run --rm handle-mcp:review /usr/local/bin/python test_server.py
```

Testprogrammet bruger simulerede identiteter og en midlertidig database.
Kontrollér også med en rigtig MCP-klient efter deploy. Kør initialize,
notifications/initialized, tools/list, search_products, list_offers,
compare_basket, list_recipes og get_recipe med returneret id, samt get_cart.
Gentag med samme token efter restart, rotér token, redeploy og kontrollér
igen med det nye token og samme butiksforbindelser. Undlad skrivekald.

Hent NJohansen/handle-mcp som upstream, fetch upstream main og flet
upstream/main på en testgren. Kontrollér CLI --from-env, sessionsformat,
REMA _all_stores/label, mcp-version, protokolversioner og allowlisten.
Gentag ovenstående tests før merge til hosted-oauth.
