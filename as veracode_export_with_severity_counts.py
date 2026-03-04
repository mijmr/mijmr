#!/usr/bin/env python3
"""
Veracode portfolio export:
- Counts per application: Very High (5), High (4), Medium (3)   [OPEN by default]
- Adds Policy Evaluation (Pass / Conditional Pass / Did Not Pass) and Static Scan Score
- Adds UI deep links if present in Applications payload (results_url/app_profile_url)
- Writes TWO CSVs:
    1) veracode_app_summary.csv     (one row per application)
    2) veracode_findings_detail.csv (row-level for drill-down)

Requires:
  pip install requests veracode-api-signing
  export VERACODE_API_KEY_ID=... ; export VERACODE_API_KEY_SECRET=...
"""

import csv
import time
import requests
from collections import defaultdict
from veracode_api_signing.plugin_requests import RequestsAuthPluginVeracodeHMAC

BASE = "https://api.veracode.com"
HEADERS = {"Content-Type": "application/json"}

# Endpoints
APPLICATIONS_API = f"{BASE}/appsec/v1/applications"
FINDINGS_API     = f"{BASE}/appsec/v2/applications/{{app_guid}}/findings"
SUMMARY_API      = f"{BASE}/appsec/v1/applications/{{app_guid}}/summary_report"

# Config
INCLUDE_ONLY_OPEN = True
SCAN_TYPES = None
PAGE_SIZE = 200
SLEEP = 0.15

session = requests.Session()
session.auth = RequestsAuthPluginVeracodeHMAC()

def get_all_apps():
    apps = []
    url = APPLICATIONS_API
    while url:
        r = session.get(url, headers=HEADERS, timeout=60)
        r.raise_for_status()
        data = r.json()
        apps.extend(data.get("_embedded", {}).get("applications", []))
        nxt = data.get("_links", {}).get("next", {}).get("href")
        url = BASE + nxt if nxt else None
        time.sleep(SLEEP)
    return apps

def get_summary(app_guid):
    static_score = None
    policy_status = None
    r = session.get(SUMMARY_API.format(app_guid=app_guid), headers=HEADERS, timeout=60)
    if r.status_code != 200:
        return static_score, policy_status
    data = r.json() or {}
    static_score = (
        data.get("static_analysis_score")
        or (data.get("static_analysis") or {}).get("score")
    )
    policy_status = (
        data.get("policy_compliance_status")
        or (data.get("policy") or {}).get("policy_compliance_status")
    )
    return static_score, policy_status

def iter_findings(app_guid):
    url = FINDINGS_API.format(app_guid=app_guid)
    params = {
        "size": PAGE_SIZE,
        "include_annot": "TRUE",
        "severity_gte": 3
    }
    if INCLUDE_ONLY_OPEN:
        params["status"] = "OPEN"
    if SCAN_TYPES:
        params["scan_type"] = SCAN_TYPES
    while url:
        r = session.get(url, params=params if "?" not in url else None, headers=HEADERS, timeout=90)
        r.raise_for_status()
        data = r.json()
        for f in data.get("_embedded", {}).get("findings", []):
            yield f
        nxt = data.get("_links", {}).get("next", {}).get("href")
        url = BASE + nxt if nxt else None
        params = None
        time.sleep(SLEEP)

def main():
    apps = get_all_apps()
    print(f"[INFO] Applications found: {len(apps)}")
    SUMMARY_OUT = "veracode_app_summary.csv"
    DETAIL_OUT  = "veracode_findings_detail.csv"
    summary_cols = [
        "application_name","application_guid","business_unit","teams",
        "static_scan_score","policy_compliance_status",
        "total_vhigh","total_high","total_medium",
        "results_url","app_profile_url"
    ]
    detail_cols = [
        "application_name","application_guid","business_unit","teams",
        "severity","status","scan_type","cwe_id","cwe_name","issue_id",
        "first_found_date","last_found_date","mitigation_status","policy_rule_passed",
        "results_url","app_profile_url","policy_compliance_status"
    ]
    with open(SUMMARY_OUT, "w", newline="", encoding="utf-8") as sf, \n         open(DETAIL_OUT, "w", newline="", encoding="utf-8") as df:
        sw = csv.DictWriter(sf, fieldnames=summary_cols)
        dw = csv.DictWriter(df, fieldnames=detail_cols)
        sw.writeheader()
        dw.writeheader()
        for app in apps:
            profile = app.get("profile") or {}
            app_name = profile.get("name")
            app_guid = app.get("guid")
            bu = profile.get("business_unit")
            teams = ",".join(t.get("name") for t in (app.get("teams") or []))
            results_url = app.get("results_url") or None
            app_profile_url = app.get("app_profile_url") or None
            static_score, policy_status = get_summary(app_guid)
            counts = defaultdict(int)
            for f in iter_findings(app_guid):
                sev = f.get("severity")
                if sev in (3,4,5):
                    counts[sev] += 1
                issue_details = f.get("issue_details") or {}
                dw.writerow({
                    "application_name": app_name,
                    "application_guid": app_guid,
                    "business_unit": bu,
                    "teams": teams,
                    "severity": f.get("severity"),
                    "status": f.get("status"),
                    "scan_type": f.get("scan_type"),
                    "cwe_id": (issue_details.get("cwe") or {}).get("id"),
                    "cwe_name": (issue_details.get("cwe") or {}).get("name"),
                    "issue_id": f.get("issue_id"),
                    "first_found_date": f.get("first_found_date"),
                    "last_found_date": f.get("last_found_date"),
                    "mitigation_status": (f.get("annotations") or {}).get("mitigation_status"),
                    "policy_rule_passed": f.get("policy_rule_passed"),
                    "results_url": results_url,
                    "app_profile_url": app_profile_url,
                    "policy_compliance_status": policy_status
                })
            sw.writerow({
                "application_name": app_name,
                "application_guid": app_guid,
                "business_unit": bu,
                "teams": teams,
                "static_scan_score": static_score,
                "policy_compliance_status": policy_status,
                "total_vhigh": counts[5],
                "total_high": counts[4],
                "total_medium": counts[3],
                "results_url": results_url,
                "app_profile_url": app_profile_url
            })
    print("[OK] Wrote veracode_app_summary.csv and veracode_findings_detail.csv")

if __name__ == "__main__":
    main()

