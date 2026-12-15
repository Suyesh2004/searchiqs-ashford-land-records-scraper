# SearchIQS Ashford, CT Land Records Scraper

A pure-HTTP Python scraper for the [SearchIQS Ashford, CT](https://www.searchiqs.com/CTASH/) public records portal, built without browser automation (`Selenium`, `Playwright`, or `Puppeteer`).

## Overview

The script automates the full ASP.NET WebForms session flow via raw HTTP requests (`curl_cffi` + `BeautifulSoup`):
1. Connects to `https://www.searchiqs.com/CTASH/` and activates **Search Records as Guest**.
2. Selects **Land Records** under **Document Group** (handling ASP.NET `AutoPostBack` and `__VIEWSTATE` / `__EVENTVALIDATION` tokens).
3. Dynamically computes the 80-day search window in US Eastern time (`America/New_York`, formatted as `MM/DD/YYYY`):
   - **From Date:** Current date minus 80 days
   - **To Date:** Current date
4. Iterates through all paginated result pages and extracts:
   - `Party 1`
   - `Party 2`
   - `Type`
   - `Book-Page`
   - `Date`
   - `Description`
   - `Additional Description`
   - `Related`
5. Saves a local UTF-8 CSV (`ashford_land_records.csv`) and exports all records to a **Google Sheet with public read access**.

---

## Project Structure

```text
.
├── scraper.py          # Main pure-HTTP ASP.NET WebForms scraper & Google Sheets exporter
├── requirements.txt    # Python dependencies (no browser-automation libraries)
├── .env.example        # Environment variable template
├── .gitignore          # Excludes .venv, .env, service_account.json, CSVs, and debug HTML
└── README.md           # Setup and execution guide
```

---

## Prerequisites

1. **Python 3.10+** installed on your machine.
2. **A US-based VPN** (mandatory: SearchIQS is protected by Cloudflare and blocks non-US / cloud datacenter IPs).
3. **A Google Cloud Service Account JSON key** (for exporting directly to Google Sheets).

---

## Step-by-Step Setup

### 1. Clone the Repository & Create a Virtual Environment

```bash
git clone <YOUR_GITHUB_REPO_URL>
cd <YOUR_REPO_FOLDER>

python -m venv .venv
```

Activate the virtual environment:
- **Windows (PowerShell):**
  ```powershell
  .venv\Scripts\Activate.ps1
  ```
- **macOS / Linux:**
  ```bash
  source .venv/bin/activate
  ```

Install dependencies:
```bash
pip install -r requirements.txt
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env`:
- **Windows (PowerShell):**
  ```powershell
  Copy-Item .env.example .env
  ```
- **macOS / Linux:**
  ```bash
  cp .env.example .env
  ```

### 3. Set Up Google Sheets Export

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Go to **APIs & Services → Library** and enable both:
   - **Google Sheets API**
   - **Google Drive API**
3. Go to **APIs & Services → Credentials → Create Credentials → Service Account**, create a service account, open its **Keys** tab, click **Add Key → Create new key → JSON**, and save the downloaded file as `service_account.json` in the project root.
4. *(Recommended to avoid Service Account Drive quota limits)*:
   - Create a blank spreadsheet at [sheets.google.com](https://sheets.google.com/).
   - Open `service_account.json`, copy the `client_email` value, click **Share** on your Google Sheet, and add that `client_email` as **Editor**.
   - Under **General access**, set **Anyone with the link** to **Viewer**.
   - Copy the Sheet ID from the URL (`https://docs.google.com/spreadsheets/d/<SHEET_ID>/edit`) and set `GOOGLE_SHEET_ID=<SHEET_ID>` in `.env`.

---

## Running the Scraper

### Standard Run (US VPN Connected)

1. Connect your **US-based VPN**.
2. Run:
   ```bash
   python scraper.py --force-ipv4
   ```
   *(Using `--force-ipv4` prevents IPv6 traffic from bypassing an IPv4-only VPN on Windows.)*

### If Your US VPN IP Triggers a Cloudflare `403` Challenge

Shared VPN IPs sometimes receive a Cloudflare JS Managed Challenge. Because browser automation is disallowed, you can pass the `cf_clearance` cookie from a normal browser visit on the same US VPN:

1. While connected to your **US VPN**, open `https://www.searchiqs.com/CTASH/` in Chrome and wait for the page to load.
2. Press `F12` → **Network** tab → press `F5` to reload → click the first `CTASH/` or `LogIn.aspx` request.
3. Under **Request Headers**, copy the **`Cookie`** and **`User-Agent`** values.
4. Run:
   ```bash
   python scraper.py --force-ipv4 --cookie "PASTE_COOKIE_HERE" --user-agent "PASTE_USER_AGENT_HERE"
   ```
   IF it didn't work use:
   ```bash
   python scraper.py --force-ipv4 
   --cf-clearance  "PASTE_COOKIE_VALUE_HERE" --user-agent "PASTE_USER_AGENT_HERE"
   ```
   *(Or set `CF_COOKIE` and `CF_USER_AGENT` in `.env`.)*

### Useful CLI Options

```bash
# Scrape and save only the local CSV (skip Google Sheets export)
python scraper.py --force-ipv4 --csv-only

# Upload an already-scraped CSV directly to an existing Google Sheet
python scraper.py --from-csv ashford_land_records.csv --sheet-id "<SHEET_ID>"

# Inspect discovered ASP.NET form controls after Guest login
python scraper.py --force-ipv4 --inspect

# Save raw HTML responses to ./debug_html/ for troubleshooting
python scraper.py --force-ipv4 --debug-html
```

---

## Expected Output

- Console logs showing the dynamic 80-day date range and per-page row counts across all pages.
- Local backup file: `ashford_land_records.csv`
- Shareable **Google Sheet URL** printed at completion with public read-only access (`Anyone with the link can view`).
