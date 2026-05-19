# SecureScan — Security Audit Tool

Kostenloses Security-Audit-Tool mit OWASP-Top-10-Detection, statischer Code-Analyse und API-Endpoint-Scanning.

## Features
- **URL-Scan**: 10 OWASP-Detection-Tests (SQL-Injection, XSS, CSRF, Security Headers, SSL/TLS u.v.m.)
- **Code-Analyse**: Statische Analyse fuer Node.js, Python & PHP
- **API-Scan**: REST-API-Endpoint-Scanning mit OpenAPI-Import
- **Reports**: Dashboard, HTML/PDF-Export, CSV-Historie, Diff-Vergleich
- **Auth**: E-Mail/Passwort + Google SSO
- **DSGVO**: Cookie-Banner, Impressum, Datenschutz
- **Theme**: Hell/Dunkel/Auto (Tageszeit)

## Setup
1. `.env.example` → `.env` kopieren, Werte eintragen
2. `yarn install`
3. `yarn prisma db push`
4. `yarn dev`

## Live Demo
- [securescan.abacusai.app](https://securescan.abacusai.app)
- [scan.sellerfun.eu](https://scan.sellerfun.eu)
