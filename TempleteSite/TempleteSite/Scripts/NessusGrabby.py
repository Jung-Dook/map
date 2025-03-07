import json
import os
import re
import sqlite3
from datetime import datetime, timedelta
import requests
from dotenv import load_dotenv

#authenticate session

load_dotenv()

folder_grab_url = f"https://transcribe.ship.edu:8834/folders"
key = os.getenv("NESSUS_KEY")
secret = os.getenv("NESSUS_SECRET")
formatted_vulns = list()

headers = {
    "X-ApiKeys": f"accessKey={key};secretKey={secret};"
}

response = requests.get(folder_grab_url, headers=headers, verify=False)

if response.status_code == 200:
    folders_data = response.json()

    for folder in folders_data['folders']:
        if folder['name'] == "Weekly Scans":
            folder_id = folder['id']
            print(f"Found 'Weekly Scans' folder with ID: {folder_id}")
    else:
        print("Folder 'Weekly Scans' not found.")
else:
    print("Authentication failed:", response.status_code, response.text)
    
scan_grab_url = f"https://transcribe.ship.edu:8834/scans?folder_id={folder_id}"
#DO NOT LEAVE HERE, IMPLEMENT GRABBING SCAN IDS WITHIN WEEKLY SCANS FOLDER
folder_output = requests.get(scan_grab_url, headers=headers, verify=False)
#print(folder_output.json())
folder_output_json = folder_output.json()
scan_info = dict()
email_dict = {
    '.128' : "mfcubb@sufoundation.org",
    '.36' : "tcboyum@ship.edu",
    '.64' : "mfluther@ship.edu",
    '.28' : "cwkegerreis@ship.edu",
    '.32' : "whp@ship.edu",
    'KLN' : "whp@ship.edu",
    'vpn1 and firewall' : "whp@ship.edu"
}
severdict = {
    '1' : "Low",
    '2' : "Medium",
    '3' : "High",
    '4' : "Critical",
    'unknown' : "unknown"
}
if 'scans' in folder_output_json:
    for scan in folder_output_json['scans']:
        scan_info.update({scan['id']: scan['name']})  
    #print(f"Scan IDs in 'Weekly Scans': {scan_info}")
# else:
#     print("mmmmmm")
for scan_id in scan_info:
    scan_results_url = f"https://transcribe.ship.edu:8834/scans/{scan_id}"
    scan_results = requests.get(scan_results_url, headers=headers, verify=False)

    if scan_results.status_code == 200:
        scan_data = scan_results.json()
        vulnerabilities = scan_data.get("vulnerabilities", [])
        for vuln in vulnerabilities:
            print(json.dumps(vuln, indent=4))
            cve = vuln.get("cve", "no_cve")
            cvss = str(vuln.get("score", "no score found"))
            severity = severdict.get(str(vuln.get("severity", "unknown")))
            description = vuln.get("plugin_name", "No Description Available")
        for host in scan_data.get("hosts", []):
            formatted_vulns.append({
                "CVE": re.findall(r"CVE-\d{4}-\d+", description) or "Could Not Find",
                "Host": host.get("hostname", host.get("ip", "Unknown")),
                "CVSS": cvss,
                "Severity": severity,
                "Subnet": scan_info.get(scan_id),  
                "OwnerEmail": email_dict.get(scan_info.get(scan_id)),  
                "Description": description,
                "Shelved": "False",  
                "Deadline": (datetime.utcnow() + timedelta(days=30)).isoformat()
            })
            # if formatted_vulns:
            #     print(formatted_vulns)
    else:
        print(f"Failed to fetch scan {scan_id}: {scan_results.status_code}")

conn = sqlite3.connect("vuln_data.db")
cursor = conn.cursor()

for vuln in formatted_vulns:
    #print(vuln)
    try:
        cursor.execute('''
            INSERT INTO Vulnerability (CVE, Host, CVSS_Score, Severity, Subnet, OwnerEmail, Description, Shelved, Deadline)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            vuln["CVE"],
            vuln["Host"],
            vuln["CVSS"],
            vuln["Severity"],
            vuln["Subnet"],
            vuln["OwnerEmail"],
            vuln["Description"],
            vuln["Shelved"],
            vuln["Deadline"]
        ))
    except sqlite3.IntegrityError as e:
        continue

conn.commit()
conn.close()