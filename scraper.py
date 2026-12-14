from __future__ import annotations

import argparse
import csv
import hashlib
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from bs4 import BeautifulSoup, Tag
from curl_cffi import requests as cf_requests
from dotenv import load_dotenv

try:
    import gspread
    from google.oauth2.service_account import Credentials
except ImportError:  # Allow --csv-only usage even before Google deps are configured
    gspread = None
    Credentials = None


BASE_URL = "https://www.searchiqs.com/CTASH/"
try:
    EASTERN_TZ = ZoneInfo("America/New_York")
except ZoneInfoNotFoundError:
    EASTERN_TZ = timezone(timedelta(hours=-5))

EXPECTED_COLUMNS = [
    "Party 1",
    "Party 2",
    "Type",
    "Book-Page",
    "Date",
    "Description",
    "Additional Description",
    "Related",
]

SCOPES = [
    "https://www.googleapis.com/auth/spreadsheets",
    "https://www.googleapis.com/auth/drive",
]


def get_dynamic_date_range(days_back: int = 80) -> Tuple[str, str]:
    """Return (from_date, to_date) formatted as MM/DD/YYYY in US Eastern time."""
    now_et = datetime.now(EASTERN_TZ).date()
    from_dt = now_et - timedelta(days=days_back)
    return from_dt.strftime("%m/%d/%Y"), now_et.strftime("%m/%d/%Y")


def _apply_cookie_header(session: cf_requests.Session, cookie_header: str) -> None:
    """Parse a raw Cookie header string (e.g., from Chrome DevTools) into the session."""
    for part in cookie_header.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not k:
            continue
        session.cookies.set(k, v, domain="www.searchiqs.com", path="/")
        session.cookies.set(k, v, domain=".searchiqs.com", path="/")


def _sync_chrome_client_hints(session: cf_requests.Session, user_agent: str) -> None:
    """Align Sec-CH-UA headers with the provided Chrome User-Agent major version."""
    m = re.search(r"Chrome/(\d+)\.", user_agent)
    if m:
        major = m.group(1)
        session.headers["Sec-CH-UA"] = (
            f'"Google Chrome";v="{major}", "Chromium";v="{major}", "Not_A Brand";v="24"'
        )
        session.headers["Sec-CH-UA-Mobile"] = "?0"
        if "Windows" in user_agent:
            session.headers["Sec-CH-UA-Platform"] = '"Windows"'
        elif "Macintosh" in user_agent or "Mac OS" in user_agent:
            session.headers["Sec-CH-UA-Platform"] = '"macOS"'
        elif "Linux" in user_agent:
            session.headers["Sec-CH-UA-Platform"] = '"Linux"'


def build_session(
    proxy_url: Optional[str] = None,
    impersonate: str = "chrome",
    cf_clearance: Optional[str] = None,
    user_agent: Optional[str] = None,
    cookie_header: Optional[str] = None,
    force_ipv4: bool = False,
) -> cf_requests.Session:
    """Create a pure-HTTP session with Chrome TLS/HTTP2 fingerprint impersonation."""
    curl_options = {}
    if force_ipv4:
        try:
            from curl_cffi import CurlOpt

            curl_options[CurlOpt.IPRESOLVE] = 1  # CURL_IPRESOLVE_V4
        except Exception:
            pass

    session = cf_requests.Session(impersonate=impersonate, curl_options=curl_options or None)
    session.headers.update({"Accept-Language": "en-US,en;q=0.9"})

    if user_agent:
        session.headers["User-Agent"] = user_agent
        _sync_chrome_client_hints(session, user_agent)
    if cookie_header:
        _apply_cookie_header(session, cookie_header)
    if cf_clearance:
        session.cookies.set("cf_clearance", cf_clearance, domain="www.searchiqs.com", path="/")
        session.cookies.set("cf_clearance", cf_clearance, domain=".searchiqs.com", path="/")
    if proxy_url:
        session.proxies = {"http": proxy_url, "https": proxy_url}
    return session


def get_egress_ip_info(proxy_url: Optional[str] = None) -> str:
    """Detect exact IP and country seen by SearchIQS's Cloudflare edge."""
    try:
        probe = cf_requests.Session(impersonate="chrome")
        if proxy_url:
            probe.proxies = {"http": proxy_url, "https": proxy_url}
        r = probe.get("https://www.searchiqs.com/cdn-cgi/trace", timeout=5)
        if r.status_code == 200 and "ip=" in r.text:
            kv = dict(
                line.split("=", 1)
                for line in r.text.strip().splitlines()
                if "=" in line
            )
            ip = kv.get("ip", "unknown")
            loc = kv.get("loc", "??")
            colo = kv.get("colo", "??")
            note = " [IPv6 - try --force-ipv4 if your VPN only tunnels IPv4]" if ":" in ip else ""
            return f"Cloudflare sees IP={ip}, country={loc}, edge={colo}{note}"
    except Exception:
        pass
    try:
        probe = cf_requests.Session()
        if proxy_url:
            probe.proxies = {"http": proxy_url, "https": proxy_url}
        r = probe.get("https://api.ipify.org?format=json", timeout=4)
        if r.status_code == 200:
            return f"Detected public IP={r.json().get('ip', 'unknown')}"
    except Exception:
        pass
    return "Could not reach IP trace endpoint."


def check_cloudflare_block(
    response_text: str,
    status_code: int,
    proxy_url: Optional[str] = None,
) -> None:
    """Raise a clear error with US-VPN and cf_clearance guidance if Cloudflare blocks."""
    lower = response_text.lower()
    if status_code == 403 or "cf-mitigated" in lower or "just a moment..." in lower or "_cf_chl_opt" in lower:
        ip_diag = get_egress_ip_info(proxy_url)
        raise RuntimeError(
            "Received a Cloudflare challenge (HTTP 403).\n"
            f"  {ip_diag}\n"
            "  1. Confirm country=US above. If country is not US (or IP is IPv6), connect your US VPN or retry with --force-ipv4.\n"
            "  2. If country=US still returns 403, open https://www.searchiqs.com/CTASH/ in Chrome on that same US VPN,\n"
            "     open DevTools -> Network -> click CTASH/ -> copy Cookie & User-Agent, and run:\n"
            "     python scraper.py --cf-clearance \"<cf_clearance>\" --user-agent \"<User-Agent>\""
        )


def extract_aspnet_form_state(soup: BeautifulSoup) -> Tuple[Optional[str], Dict[str, str]]:
    """
    Extract form action URL and all default/hidden input values from the primary ASP.NET <form>.
    Preserves __VIEWSTATE, __VIEWSTATEGENERATOR, __EVENTVALIDATION, etc.
    """
    form = soup.find("form", attrs={"method": re.compile(r"post", re.I)}) or soup.find("form")
    if not form:
        return None, {}

    action = form.get("action") or ""
    payload: Dict[str, str] = {}

    for inp in form.find_all("input"):
        name = inp.get("name")
        if not name:
            continue
        inp_type = (inp.get("type") or "text").lower()
        if inp_type in {"submit", "button", "image", "reset"}:
            continue
        if inp_type in {"checkbox", "radio"}:
            if inp.has_attr("checked"):
                payload[name] = inp.get("value", "on")
            continue
        payload[name] = inp.get("value", "")

    for select in form.find_all("select"):
        name = select.get("name")
        if not name:
            continue
        selected = select.find("option", selected=True) or select.find("option")
        if selected is not None:
            payload[name] = selected.get("value", selected.get_text(strip=True))

    for textarea in form.find_all("textarea"):
        name = textarea.get("name")
        if name:
            payload[name] = textarea.get_text()

    payload.setdefault("__EVENTTARGET", "")
    payload.setdefault("__EVENTARGUMENT", "")
    return action, payload


def _apply_control_action(
    payload: Dict[str, str], mode: str, target: str, arg: Optional[str]
) -> None:
    """Populate ASP.NET POST payload for submit, image (.x/.y), or __doPostBack controls."""
    if mode == "postback":
        payload["__EVENTTARGET"] = target
        payload["__EVENTARGUMENT"] = arg or ""
    elif mode == "image":
        payload[f"{target}.x"] = "10"
        payload[f"{target}.y"] = "10"
    else:
        payload[target] = arg or ""


def find_guest_login_control(soup: BeautifulSoup) -> Tuple[str, str, Optional[str]]:
    """
    Locate the 'Search Records as Guest' submit button or postback link.
    Returns (mode, target_name_or_event_target, value_or_event_arg).
    """
    # 1. Check <input type="submit|button|image">
    for inp in soup.find_all("input"):
        inp_type = (inp.get("type") or "").lower()
        if inp_type not in {"submit", "button", "image"}:
            continue
        val = (inp.get("value") or "").strip()
        alt = (inp.get("alt") or "").strip()
        ident = (inp.get("id") or "") + " " + (inp.get("name") or "")
        if "guest" in val.lower() or "guest" in alt.lower() or "guest" in ident.lower():
            onclick = inp.get("onclick") or ""
            m = re.search(r"__doPostBack\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)", onclick)
            if m:
                return "postback", m.group(1), m.group(2)
            mode = "image" if inp_type == "image" else "submit"
            return mode, inp.get("name") or inp.get("id"), val or "Search Records as Guest"

    # 2. Check <button>
    for btn in soup.find_all("button"):
        text = btn.get_text(" ", strip=True)
        ident = (btn.get("id") or "") + " " + (btn.get("name") or "")
        if "guest" in text.lower() or "guest" in ident.lower():
            onclick = btn.get("onclick") or ""
            m = re.search(r"__doPostBack\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)", onclick)
            if m:
                return "postback", m.group(1), m.group(2)
            if btn.get("name"):
                return "submit", btn["name"], btn.get("value") or text

    # 3. Check <a> with __doPostBack or href
    for link in soup.find_all("a"):
        text = link.get_text(" ", strip=True)
        ident = (link.get("id") or "") + " " + text
        if "guest" in ident.lower():
            href = link.get("href") or ""
            onclick = link.get("onclick") or ""
            for attr in (href, onclick):
                m = re.search(r"__doPostBack\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)", attr)
                if m:
                    return "postback", m.group(1), m.group(2)
            if href and not href.startswith("#") and not href.lower().startswith("javascript"):
                return "href", href, None

    raise RuntimeError("Could not locate the 'Search Records as Guest' control on the landing page.")


def enter_guest_session(
    session: cf_requests.Session, debug_dir: Optional[Path] = None
) -> Tuple[str, BeautifulSoup]:
    """Open CTASH landing page and activate the Guest search session."""
    resp = session.get(BASE_URL, timeout=30, allow_redirects=True)
    check_cloudflare_block(resp.text, resp.status_code)
    resp.raise_for_status()

    if debug_dir:
        (debug_dir / "01_landing.html").write_text(resp.text, encoding="utf-8")

    current_url = str(resp.url)
    soup = BeautifulSoup(resp.text, "lxml")

    # If already on the search form (no guest button present), return immediately
    if soup.find("select") and any("land records" in o.get_text(" ", strip=True).lower() for o in soup.find_all("option")):
        return current_url, soup

    mode, target, arg = find_guest_login_control(soup)
    if mode == "href":
        next_url = urljoin(current_url, target)
        r2 = session.get(next_url, timeout=30, allow_redirects=True)
        check_cloudflare_block(r2.text, r2.status_code)
        r2.raise_for_status()
        if debug_dir:
            (debug_dir / "02_search_page.html").write_text(r2.text, encoding="utf-8")
        return str(r2.url), BeautifulSoup(r2.text, "lxml")

    action, payload = extract_aspnet_form_state(soup)
    post_url = urljoin(current_url, action or "")
    _apply_control_action(payload, mode, target, arg)

    r2 = session.post(
        post_url,
        data=payload,
        headers={"Referer": current_url, "Origin": "https://www.searchiqs.com"},
        timeout=30,
        allow_redirects=True,
    )
    check_cloudflare_block(r2.text, r2.status_code)
    r2.raise_for_status()

    if debug_dir:
        (debug_dir / "02_search_page.html").write_text(r2.text, encoding="utf-8")

    return str(r2.url), BeautifulSoup(r2.text, "lxml")


def find_doc_group_select(soup: BeautifulSoup) -> Tuple[str, str, bool]:
    """
    Find the Document Group <select> and the option value for 'Land Records'.
    Returns (select_name, option_value, triggers_autopostback).
    """
    for select in soup.find_all("select"):
        name = select.get("name") or ""
        select_id = select.get("id") or ""
        onchange = select.get("onchange") or ""
        for opt in select.find_all("option"):
            label = opt.get_text(" ", strip=True)
            if "land records" in label.lower():
                return name, opt.get("value", label), ("__dopostback" in onchange.lower())
        if "docgroup" in (name + select_id).lower():
            for opt in select.find_all("option"):
                if "land" in opt.get_text(" ", strip=True).lower():
                    return name, opt.get("value", ""), ("__dopostback" in onchange.lower())

    raise RuntimeError("Could not find 'Land Records' option under Document Group.")


def find_date_inputs(soup: BeautifulSoup) -> Tuple[str, str]:
    """
    Identify the From Date and To Date <input> field names dynamically.
    Checks id/name patterns as well as associated <label> or nearby table cell text.
    """
    from_name: Optional[str] = None
    to_name: Optional[str] = None

    # Build map of label[for] -> label text
    label_map: Dict[str, str] = {}
    for lbl in soup.find_all("label"):
        for_id = lbl.get("for")
        if for_id:
            label_map[for_id] = lbl.get_text(" ", strip=True).lower()

    for inp in soup.find_all("input"):
        inp_type = (inp.get("type") or "text").lower()
        if inp_type not in {"text", "date", "search"}:
            continue
        name = inp.get("name") or ""
        inp_id = inp.get("id") or ""
        if not name:
            continue

        hints = " ".join(
            [
                name.lower(),
                inp_id.lower(),
                (inp.get("placeholder") or "").lower(),
                (inp.get("aria-label") or "").lower(),
                label_map.get(inp_id, ""),
            ]
        )

        # Fallback: inspect surrounding td/div text if hints are ambiguous
        if not any(k in hints for k in ("from", "thru", "through", "to date", "todate")):
            parent_td = inp.find_parent(["td", "div", "li"])
            if parent_td:
                prev_td = parent_td.find_previous_sibling(["td", "th", "label"])
                if prev_td:
                    hints += " " + prev_td.get_text(" ", strip=True).lower()

        if any(k in hints for k in ("fromdate", "from_date", "from date", "datefrom", "txtfrom", "startdate")):
            from_name = name
        elif any(k in hints for k in ("thrudate", "thru_date", "todate", "to_date", "to date", "datethru", "dateto", "txtthru", "txtto", "enddate")):
            to_name = name

    if not from_name or not to_name:
        raise RuntimeError(
            f"Could not locate From Date / To Date input fields (found from={from_name!r}, to={to_name!r}). "
            "Run with --inspect to print all discovered form fields."
        )
    return from_name, to_name


def find_search_submit_control(soup: BeautifulSoup) -> Tuple[str, str, str]:
    """Locate the main Search submit button on the advanced search form."""
    candidates: List[Tuple[int, str, str, str]] = []
    for inp in soup.find_all(["input", "button"]):
        tag_name = inp.name.lower()
        inp_type = (inp.get("type") or ("submit" if tag_name == "button" else "")).lower()
        if inp_type not in {"submit", "button", "image"}:
            continue
        name = inp.get("name") or ""
        val = (inp.get("value") or inp.get("alt") or inp.get_text(" ", strip=True) or "").strip()
        ident = (name + " " + (inp.get("id") or "") + " " + val).lower()
        if any(skip in ident for skip in ("clear", "reset", "cancel", "back", "help", "logout", "login")):
            continue
        if "search" in ident:
            onclick = inp.get("onclick") or ""
            m = re.search(r"__doPostBack\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)", onclick)
            score = 3 if val.lower() == "search" else (2 if "btnsearch" in ident or "cmdsearch" in ident else 1)
            if m:
                candidates.append((score, "postback", m.group(1), m.group(2)))
            elif name:
                mode = "image" if inp_type == "image" else "submit"
                candidates.append((score, mode, name, val or "Search"))

    if candidates:
        candidates.sort(key=lambda x: x[0], reverse=True)
        _, mode, name, val = candidates[0]
        return mode, name, val

    # Check __doPostBack anchor button if Search is an <a>
    for link in soup.find_all("a"):
        text = link.get_text(" ", strip=True)
        ident = ((link.get("id") or "") + " " + text).lower()
        if "search" in ident and "guest" not in ident and "help" not in ident:
            for attr in (link.get("href") or "", link.get("onclick") or ""):
                m = re.search(r"__doPostBack\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)", attr)
                if m:
                    return "postback", m.group(1), m.group(2)

    raise RuntimeError("Could not locate the Search submit button on the search form.")


def _follow_client_redirect_if_present(
    session: cf_requests.Session, current_url: str, html: str, soup: BeautifulSoup
) -> Tuple[str, str, BeautifulSoup]:
    """Follow ASP.NET <meta refresh> or simple window.location redirects if present."""
    meta = soup.find("meta", attrs={"http-equiv": re.compile(r"refresh", re.I)})
    if meta and meta.get("content"):
        m = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)", meta["content"], re.I)
        if m:
            nxt = urljoin(current_url, m.group(1))
            r = session.get(nxt, timeout=45, allow_redirects=True)
            check_cloudflare_block(r.text, r.status_code)
            r.raise_for_status()
            return str(r.url), r.text, BeautifulSoup(r.text, "lxml")

    for script in soup.find_all("script"):
        body = script.string or ""
        if "searchresults" in body.lower():
            m = re.search(r"(?:window\.)?location(?:\.href)?\s*=\s*['\"]([^'\"]+)['\"]", body, re.I)
            if m:
                nxt = urljoin(current_url, m.group(1))
                r = session.get(nxt, timeout=45, allow_redirects=True)
                check_cloudflare_block(r.text, r.status_code)
                r.raise_for_status()
                return str(r.url), r.text, BeautifulSoup(r.text, "lxml")

    return current_url, html, soup


def submit_land_records_search(
    session: cf_requests.Session,
    search_url: str,
    soup: BeautifulSoup,
    from_date: str,
    to_date: str,
    debug_dir: Optional[Path] = None,
) -> Tuple[str, BeautifulSoup]:
    """Select Land Records, apply dynamic dates, and submit the search POST."""
    doc_select_name, doc_value, has_autopostback = find_doc_group_select(soup)

    # If changing Document Group triggers an ASP.NET AutoPostBack, perform it first
    if has_autopostback:
        action, payload = extract_aspnet_form_state(soup)
        payload[doc_select_name] = doc_value
        payload["__EVENTTARGET"] = doc_select_name
        payload["__EVENTARGUMENT"] = ""
        post_url = urljoin(search_url, action or "")
        r_grp = session.post(
            post_url,
            data=payload,
            headers={"Referer": search_url, "Origin": "https://www.searchiqs.com"},
            timeout=30,
            allow_redirects=True,
        )
        check_cloudflare_block(r_grp.text, r_grp.status_code)
        r_grp.raise_for_status()
        search_url = str(r_grp.url)
        soup = BeautifulSoup(r_grp.text, "lxml")

    from_field, to_field = find_date_inputs(soup)
    mode, search_target, search_val = find_search_submit_control(soup)
    action, payload = extract_aspnet_form_state(soup)

    payload[doc_select_name] = doc_value
    payload[from_field] = from_date
    payload[to_field] = to_date
    _apply_control_action(payload, mode, search_target, search_val)

    post_url = urljoin(search_url, action or "")
    resp = session.post(
        post_url,
        data=payload,
        headers={"Referer": search_url, "Origin": "https://www.searchiqs.com"},
        timeout=45,
        allow_redirects=True,
    )
    check_cloudflare_block(resp.text, resp.status_code)
    resp.raise_for_status()

    res_url, res_html, res_soup = _follow_client_redirect_if_present(
        session, str(resp.url), resp.text, BeautifulSoup(resp.text, "lxml")
    )

    if debug_dir:
        (debug_dir / "03_results_page_1.html").write_text(res_html, encoding="utf-8")

    return res_url, res_soup


def normalize_header(text: str) -> str:
    """Normalize table header strings for reliable column mapping."""
    cleaned = re.sub(r"\s+", " ", text.replace("\xa0", " ")).strip().lower()
    cleaned = cleaned.replace("▲", "").replace("▼", "").strip()
    return cleaned


def map_header_to_target(header_text: str) -> Optional[str]:
    """Map SearchIQS result table header labels to the 8 required output fields."""
    h = normalize_header(header_text)
    if not h:
        return None
    if h in {"party 1", "party1", "grantor", "party 1 / grantor"} or h.startswith("party 1"):
        return "Party 1"
    if h in {"party 2", "party2", "grantee", "party 2 / grantee"} or h.startswith("party 2"):
        return "Party 2"
    if h in {"type", "doc type", "document type", "inst type", "record type"}:
        return "Type"
    if "book" in h and "page" in h:
        return "Book-Page"
    if h in {"date", "rec date", "recorded date", "record date", "file date", "recorded"}:
        return "Date"
    if h == "additional description" or ("additional" in h and "desc" in h):
        return "Additional Description"
    if h in {"description", "desc", "legal description"}:
        return "Description"
    if "related" in h:
        return "Related"
    return None


def _direct_table_rows(table: Tag) -> List[Tag]:
    """Return direct <tr> rows belonging to a <table> (inside table, thead, or tbody)."""
    rows: List[Tag] = []
    for child in table.children:
        if not isinstance(child, Tag):
            continue
        if child.name == "tr":
            rows.append(child)
        elif child.name in {"thead", "tbody"}:
            rows.extend(child.find_all("tr", recursive=False))
    return rows


def find_results_table(soup: BeautifulSoup) -> Optional[Tag]:
    """Locate the main ASP.NET GridView/DataGrid results table (supports <th> or <td> headers)."""
    best_table: Optional[Tag] = None
    best_score = 0

    for table in soup.find_all("table"):
        trs = _direct_table_rows(table)
        for tr in trs[:6]:
            if tr.find("table") and not tr.find("th"):
                continue
            cells = tr.find_all(["th", "td"], recursive=False)
            if len(cells) < 4:
                continue
            headers = [c.get_text(" ", strip=True) for c in cells]
            mapped = [map_header_to_target(h) for h in headers]
            score = sum(1 for m in mapped if m is not None)
            if score > best_score:
                best_score = score
                best_table = table

    return best_table if best_score >= 3 else None


def extract_rows_from_table(table: Tag) -> List[Dict[str, str]]:
    """Extract all record rows from the results table, skipping header and pager rows."""
    rows_out: List[Dict[str, str]] = []
    all_trs = _direct_table_rows(table)

    header_map: Dict[int, str] = {}
    for tr in all_trs:
        # Skip nested pager table rows once header is known
        if header_map and tr.find("table") and not tr.find("th"):
            continue

        cells = tr.find_all(["th", "td"], recursive=False)
        if not cells:
            continue

        if not header_map:
            candidate_map: Dict[int, str] = {}
            for idx, cell in enumerate(cells):
                target = map_header_to_target(cell.get_text(" ", strip=True))
                if target:
                    candidate_map[idx] = target
            if len(candidate_map) >= 3:
                header_map = candidate_map
            continue

        if len(cells) < 3:
            continue

        record = {col: "" for col in EXPECTED_COLUMNS}
        for idx, cell in enumerate(cells):
            target = header_map.get(idx)
            if not target:
                continue
            text = re.sub(r"\s+", " ", cell.get_text(" ", strip=True).replace("\xa0", " ")).strip()
            record[target] = text

        if any(record.values()):
            rows_out.append(record)

    return rows_out


def find_next_page_action(
    soup: BeautifulSoup, results_table: Optional[Tag], current_page: int
) -> Optional[Tuple[str, str, str]]:
    """
    Determine the next pagination action for ASP.NET GridView / SearchIQS pagers.
    Returns (mode, target, arg) where mode is 'postback', 'submit', 'image', or 'href', or None if last page.
    """
    next_page = current_page + 1

    # Search inside results table pager rows first, then fallback to whole page
    search_containers: List[Tag] = []
    if results_table:
        search_containers.append(results_table)
        parent = results_table.parent
        if parent:
            search_containers.append(parent)
    search_containers.append(soup)

    for container in search_containers:
        # 1. Explicit numeric page link (e.g., Page$2 or text == "2")
        for a in container.find_all("a"):
            text = a.get_text(" ", strip=True)
            href = a.get("href") or ""
            onclick = a.get("onclick") or ""

            if text == str(next_page):
                for attr in (href, onclick):
                    m = re.search(r"__doPostBack\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)", attr)
                    if m:
                        return "postback", m.group(1), m.group(2)
                if href and not href.startswith("#") and not href.lower().startswith("javascript"):
                    return "href", href, ""

        # 2. Explicit Next button / link / ellipsis ("..." to expand pager window)
        for el in container.find_all(["a", "input", "button"]):
            if el.has_attr("disabled"):
                continue
            tag = el.name.lower()
            text = (
                el.get("value") or el.get("alt") or el.get("title") or el.get_text(" ", strip=True) or ""
            ).strip()
            ident = ((el.get("id") or "") + " " + (el.get("name") or "") + " " + text).lower()

            is_next = (
                text in {">", ">>", "Next", "Next >", "..."}
                or "btnnext" in ident
                or "lnknext" in ident
                or "pager$next" in ident
                or ("next" in text.lower() and len(text) <= 15)
            )
            if not is_next:
                continue

            if tag in {"input", "button"} and (el.get("name") or ""):
                inp_type = (el.get("type") or "").lower()
                mode = "image" if inp_type == "image" else "submit"
                return mode, el["name"], el.get("value") or text

            href = el.get("href") or ""
            onclick = el.get("onclick") or ""
            for attr in (href, onclick):
                m = re.search(r"__doPostBack\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)", attr)
                if m:
                    return "postback", m.group(1), m.group(2)

    return None


def _summarize_unexpected_page(url: str, soup: BeautifulSoup) -> str:
    """Build a concise diagnostic summary when the results table is not found."""
    title = soup.title.get_text(" ", strip=True) if soup.title else "(no title)"
    msgs: List[str] = []
    for el in soup.find_all(["span", "div", "p", "td"]):
        el_id = (el.get("id") or "").lower()
        el_cls = " ".join(el.get("class") or []).lower()
        if any(k in el_id or k in el_cls for k in ("err", "msg", "alert", "warn", "status", "count", "summary")):
            txt = re.sub(r"\s+", " ", el.get_text(" ", strip=True))
            if txt and len(txt) < 220 and txt not in msgs:
                msgs.append(txt)

    table_previews: List[str] = []
    for idx, t in enumerate(soup.find_all("table")[:6], start=1):
        trs = _direct_table_rows(t)
        if not trs:
            continue
        first_row = [c.get_text(" ", strip=True) for c in trs[0].find_all(["th", "td"], recursive=False)]
        if first_row:
            table_previews.append(f"Table {idx}: {first_row[:10]}")

    parts = [f"Landed URL: {url}", f"Page Title: {title}"]
    if msgs:
        parts.append("Messages: " + " | ".join(msgs[:5]))
    if table_previews:
        parts.append("Tables found:\n    " + "\n    ".join(table_previews))
    else:
        snippet = re.sub(r"\s+", " ", soup.get_text(" ", strip=True))[:400]
        parts.append(f"Text snippet: {snippet}")
    return "\n  ".join(parts)


def scrape_all_pages(
    session: cf_requests.Session,
    first_page_url: str,
    first_soup: BeautifulSoup,
    max_pages: Optional[int] = None,
    delay_seconds: float = 0.8,
    debug_dir: Optional[Path] = None,
) -> List[Dict[str, str]]:
    """Iterate across all paginated results and return deduplicated record dicts."""
    all_records: List[Dict[str, str]] = []
    seen_page_hashes = set()

    current_url = first_page_url
    current_soup = first_soup
    page_num = 1

    while True:
        table = find_results_table(current_soup)
        if not table:
            page_text = current_soup.get_text(" ", strip=True).lower()
            if any(k in page_text for k in ("no records", "no results", "0 records", "no matching records")):
                print(f"[Page {page_num}] No records returned for this date range.")
                break
            if page_num == 1:
                dump_dir = debug_dir or Path("debug_html")
                dump_dir.mkdir(parents=True, exist_ok=True)
                (dump_dir / "03_results_page_1.html").write_text(str(current_soup), encoding="utf-8")
                diag = _summarize_unexpected_page(current_url, current_soup)
                raise RuntimeError(
                    "Search results table could not be located on the response page.\n"
                    f"  {diag}\n"
                    f"  Saved HTML snapshot to {dump_dir / '03_results_page_1.html'}."
                )
            break

        page_rows = extract_rows_from_table(table)
        page_sig = hashlib.sha256(repr(page_rows).encode("utf-8")).hexdigest()
        if page_sig in seen_page_hashes:
            print(f"[Page {page_num}] Duplicate page detected; stopping pagination.")
            break
        seen_page_hashes.add(page_sig)

        all_records.extend(page_rows)
        print(f"[Page {page_num}] Extracted {len(page_rows)} rows (total: {len(all_records)}).")

        if max_pages and page_num >= max_pages:
            print(f"Reached --max-pages={max_pages}; stopping.")
            break

        next_action = find_next_page_action(current_soup, table, page_num)
        if not next_action:
            print("Reached final page of results.")
            break

        mode, target, arg = next_action
        time.sleep(delay_seconds)

        if mode == "href":
            next_url = urljoin(current_url, target)
            resp = session.get(next_url, timeout=45, allow_redirects=True)
        else:
            action, payload = extract_aspnet_form_state(current_soup)
            _apply_control_action(payload, mode, target, arg)
            post_url = urljoin(current_url, action or "")
            resp = session.post(
                post_url,
                data=payload,
                headers={"Referer": current_url, "Origin": "https://www.searchiqs.com"},
                timeout=45,
                allow_redirects=True,
            )

        check_cloudflare_block(resp.text, resp.status_code)
        resp.raise_for_status()

        page_num += 1
        current_url = str(resp.url)
        current_soup = BeautifulSoup(resp.text, "lxml")

        if debug_dir:
            (debug_dir / f"03_results_page_{page_num}.html").write_text(
                resp.text, encoding="utf-8"
            )

    return all_records


def write_csv(records: List[Dict[str, str]], output_path: Path) -> None:
    """Save scraped records to a UTF-8 CSV file."""
    with output_path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=EXPECTED_COLUMNS)
        writer.writeheader()
        for row in records:
            writer.writerow({col: row.get(col, "") for col in EXPECTED_COLUMNS})


def export_to_google_sheet(
    records: List[Dict[str, str]],
    credentials_file: str,
    sheet_name: str,
    sheet_id: Optional[str] = None,
) -> str:
    """
    Export all scraped records to Google Sheets and grant public read access.
    Returns the shareable Google Sheet URL.
    """
    if gspread is None or Credentials is None:
        raise RuntimeError(
            "gspread and google-auth are required for Google Sheets export. "
            "Install them with: pip install -r requirements.txt"
        )

    cred_path = Path(credentials_file)
    if not cred_path.exists():
        raise FileNotFoundError(
            f"Google service account JSON not found at '{credentials_file}'. "
            "Download a service account key JSON from Google Cloud Console and set "
            "GOOGLE_SERVICE_ACCOUNT_FILE in .env or pass --credentials."
        )

    creds = Credentials.from_service_account_file(str(cred_path), scopes=SCOPES)
    client = gspread.authorize(creds)

    if sheet_id:
        spreadsheet = client.open_by_key(sheet_id)
    else:
        spreadsheet = client.create(sheet_name)

    worksheet = spreadsheet.sheet1
    worksheet.clear()

    values = [EXPECTED_COLUMNS] + [
        [row.get(col, "") for col in EXPECTED_COLUMNS] for row in records
    ]
    worksheet.update(range_name="A1", values=values)
    worksheet.freeze(rows=1)

    # Grant public read access ("Anyone with the link can view")
    spreadsheet.share(None, perm_type="anyone", role="reader")
    return spreadsheet.url


def inspect_portal_forms(session: cf_requests.Session, debug_dir: Optional[Path]) -> None:
    """Diagnostic helper: print discovered ASP.NET form inputs and select options."""
    url, soup = enter_guest_session(session, debug_dir=debug_dir)
    print(f"Search page URL: {url}")
    print("\n--- Discovered <select> controls ---")
    for s in soup.find_all("select"):
        opts = [f"{o.get_text(strip=True)}={o.get('value', '')}" for o in s.find_all("option")]
        print(f"  name={s.get('name')!r} id={s.get('id')!r} onchange={s.get('onchange')!r}")
        print(f"    options: {opts[:10]}")

    print("\n--- Discovered visible <input> controls ---")
    for inp in soup.find_all("input"):
        t = (inp.get("type") or "text").lower()
        if t == "hidden":
            continue
        print(
            f"  type={t!r} name={inp.get('name')!r} id={inp.get('id')!r} value={inp.get('value')!r}"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scrape Ashford, CT Land Records from SearchIQS without browser automation."
    )
    parser.add_argument(
        "--days",
        type=int,
        default=80,
        help="Number of days before today for the dynamic From Date (default: 80).",
    )
    parser.add_argument(
        "--csv-out",
        type=Path,
        default=Path("ashford_land_records.csv"),
        help="Local CSV backup path (default: ashford_land_records.csv).",
    )
    parser.add_argument(
        "--csv-only",
        action="store_true",
        help="Skip Google Sheets export and only write the local CSV file.",
    )
    parser.add_argument(
        "--credentials",
        default=os.getenv("GOOGLE_SERVICE_ACCOUNT_FILE", "service-account.json"),
        help="Path to Google Service Account JSON file.",
    )
    parser.add_argument(
        "--sheet-name",
        default=os.getenv("GOOGLE_SHEET_NAME", "Ashford CT Land Records"),
        help="Title for newly created Google Sheet.",
    )
    parser.add_argument(
        "--sheet-id",
        default=os.getenv("GOOGLE_SHEET_ID", "").strip() or None,
        help="Existing Google Sheet ID to overwrite instead of creating a new sheet.",
    )
    parser.add_argument(
        "--proxy",
        default=os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or None,
        help="Optional US HTTP/SOCKS5 proxy URL (if not using system-wide US VPN).",
    )
    parser.add_argument(
        "--cf-clearance",
        default=os.getenv("CF_CLEARANCE", "").strip() or None,
        help="Optional Cloudflare cf_clearance cookie from your US VPN browser session.",
    )
    parser.add_argument(
        "--cookie",
        default=os.getenv("CF_COOKIE", "").strip() or None,
        help="Optional full Cookie header string copied from Chrome DevTools.",
    )
    parser.add_argument(
        "--user-agent",
        default=os.getenv("CF_USER_AGENT", "").strip() or None,
        help="Optional User-Agent string matching the browser used for --cf-clearance.",
    )
    parser.add_argument(
        "--force-ipv4",
        action="store_true",
        help="Force IPv4 connections (prevents IPv6 bypassing an IPv4-only US VPN).",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=None,
        help="Optional page limit for testing.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.8,
        help="Delay in seconds between pagination requests (default: 0.8).",
    )
    parser.add_argument(
        "--inspect",
        action="store_true",
        help="Inspect and print live form controls after Guest login, then exit.",
    )
    parser.add_argument(
        "--debug-html",
        action="store_true",
        help="Save raw HTML responses to ./debug_html/ for troubleshooting.",
    )
    return parser.parse_args()


def main() -> int:
    load_dotenv()
    args = parse_args()

    debug_dir: Optional[Path] = None
    if args.debug_html:
        debug_dir = Path("debug_html")
        debug_dir.mkdir(parents=True, exist_ok=True)

    from_date, to_date = get_dynamic_date_range(days_back=args.days)
    print(f"Dynamic date window ({args.days} days): {from_date} -> {to_date}")

    session = build_session(
        proxy_url=args.proxy,
        cf_clearance=args.cf_clearance,
        user_agent=args.user_agent,
        cookie_header=args.cookie,
        force_ipv4=args.force_ipv4,
    )

    if args.inspect:
        inspect_portal_forms(session, debug_dir=debug_dir)
        return 0

    print("1/4 Opening SearchIQS Ashford, CT and entering Guest session...")
    search_url, search_soup = enter_guest_session(session, debug_dir=debug_dir)

    print("2/4 Selecting 'Land Records' and submitting dynamic date search...")
    results_url, results_soup = submit_land_records_search(
        session=session,
        search_url=search_url,
        soup=search_soup,
        from_date=from_date,
        to_date=to_date,
        debug_dir=debug_dir,
    )

    print("3/4 Scraping all paginated result pages...")
    records = scrape_all_pages(
        session=session,
        first_page_url=results_url,
        first_soup=results_soup,
        max_pages=args.max_pages,
        delay_seconds=args.delay,
        debug_dir=debug_dir,
    )

    write_csv(records, args.csv_out)
    print(f"Saved {len(records)} records to {args.csv_out}")

    if args.csv_only:
        print("4/4 Skipping Google Sheets export (--csv-only enabled).")
        return 0

    print("4/4 Exporting records to Google Sheets with public read access...")
    sheet_url = export_to_google_sheet(
        records=records,
        credentials_file=args.credentials,
        sheet_name=f"{args.sheet_name} ({from_date} - {to_date})",
        sheet_id=args.sheet_id,
    )
    print(f"\nSuccess! Google Sheet URL (read access enabled):\n{sheet_url}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"\nError: {exc}", file=sys.stderr)
        sys.exit(1)
