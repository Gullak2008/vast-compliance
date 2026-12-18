# VaST Compliance — One-Command Deploy Pack

## Chalana (PC ya VPS, Docker chahiye)
```bash
unzip vast-deploy.zip && cd vast-deploy
./deploy.sh
```
Phir browser mein: http://localhost:8080

Windows par: Docker Desktop install karo, phir PowerShell mein
`docker compose up -d --build` (pehle `.env` mein VAST_JWT_SECRET set karo).

## Public testing link
Server/PC par cloudflared install karke:
```bash
cloudflared tunnel --url http://localhost:8080
```
Jo `https://....trycloudflare.com` link mile, wahi public test link hai.
Dhyaan: tunnel chalte rehne tak hi link chalega; mock data hai, real client
data mat dalo, link sirf apni team ko do.

## Permanent hosting (VPS / AWS Mumbai)
1. VPS par Docker install, pack copy, `./deploy.sh`
2. Domain ko server IP par point karo
3. HTTPS ke liye Caddy ya nginx + Let's Encrypt lagao
   (api/deploy/PRODUCTION-RUNBOOK.md mein poori checklist hai)

## Login
- Har tenant: `admin@tenant01.example` … `admin@tenant49.example`
- Super Admin: `super@vast.example` (MFA enroll karo pehle login ke baad)
- Dev password sabka: `VaST-Dev-Passphrase-2026!` — production se pehle badlo

## Band / update
```bash
docker compose down          # band (data volume mein safe)
docker compose up -d --build # update ke baad dobara chalana
```
