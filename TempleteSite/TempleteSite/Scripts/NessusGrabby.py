import requests # Used for HTTP Requests.
import urllib3 # Used to Disable browser-based functionality
#import hidecreds  # my real creds are hidden in this python file. Not a best practice!
import json #Used to process JSON Data
import pandas as pd # Used to simplify JSON Data
from pandas import json_normalize # Used to simplify JSON Data
import pprint  # Used to simplify JSON Data
import os # Used to create or check for the existence of a folder.
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
import sqlite3

#authenticate session

# load_dotenv()
# urllib3.disable_warnings()
# payload = {
#     "format": "csv",
#     "reportContents": {
#         "csvColumns": {
#             "id": True,
#             "cve": True,
#             "cvss": True,
#             "risk": True,
#             "hostname": True,
#             "protocol": True,
#             "port": True,
#             "plugin_name": True,
#             "synopsis": False,
#             "description": True,
#             "solution": False,
#             "see_also": False,
#             "plugin_output": False,
#             "stig_severity": True,
#             "cvss3_base_score": False,
#             "cvss_temporal_score": False,
#             "cvss3_temporal_score": False,
#             "risk_factor": False,
#             "references": False,
#             "plugin_information": False,
#             "exploitable_with": False
#         }
#     },
#     "extraFilters": {
#         "host_ids": [],
#         "plugin_ids": []
#     }
# }
# 
# nessus_url = f"https://transcribe.ship.edu:8834/"
# key = os.getenv("NESSUS_KEY")
# secret = os.getenv("NESSUS_SECRET")
# formatted_vulns = list()
# 
# headers = {'Content-type': 'application/json', 'X-ApiKeys': f'accessKey={key}; secretKey={secret}'}
# 
# sleepPeriod = 5
# 
# # Create a session, this allows you to conduct multiple operation without authenticating repeatedly.
# session = requests.session()
# session.headers.update(headers)
# 
# # Connect and Authenticate
# request = session.get(nessus_url + '/scans', verify=False)
# 
# # Print the Status Code, we are looking for a 200 OK
# print(request.status_code)
# 
# # Print the data returned from the request
# #pprint.pprint(request.json())
# 
# folders = json.loads(request.text)['folders']
# scans = json.loads(request.text)['scans']
# 
# folders_df = json_normalize(folders)
# 
# list_of_folders = folders_df.id.to_list()
# for item in list_of_folders:
#     print(item)
# 
# scans_df = json_normalize(scans)
# 
# needed_scan_ids = [25, 23, 505, 9, 19, 1601, 14]
# scans_dictionary = pd.Series(scans_df.name.values, index=scans_df.id).to_dict()
# filtered_scans = {scan_id: name for scan_id, name in scans_dictionary.items() if scan_id in needed_scan_ids}
# for scan_id, name in filtered_scans.items():
#     print(f'{scan_id}:{name}')
# 
# if not os.path.exists(os.getcwd()):
#     print("lalalalalala")
#     #this should never happen
# else:
#     print('Folder Exists!')
# 
# # Using the existing session, from our list of scans (id), we will download each scan to a CSV.
# print(filtered_scans.items())
# for scan_id, name in filtered_scans.items():
#     scan_url = f'{nessus_url}/scans/{scan_id}/export'
#     # get the file id
#     scan_request = session.get(url=scan_url, headers=headers, verify=False)
#     jsonPayload = json.dumps(payload)
#     r = requests.post(url=scan_url, headers=headers, data=jsonPayload, verify=False)
#     jsonData = r.json()
#     scanFile = str(jsonData['file'])
#     scanToken = str(jsonData['token'])
#     status = "loading"
#     # Use the file just received and check to see if it's 'ready', otherwise sleep for sleepPeriod seconds and try again
#     while status != 'ready':
#         URL = nessus_url + "/scans/" + str(scan_id) + "/export/" + scanFile + "/status"
#         t = requests.get(url=URL, headers=headers, verify=False)
#         data = t.json()
#         if data['status'] == 'ready':
#             status = 'ready'
#         else:
#             time.sleep(sleepPeriod)
#     # Now that the report is ready, download
#     URL = nessus_url + "/scans/" + str(scan_id) + "/export/" + scanFile + "/download"
#     d = requests.get(url=URL, headers=headers, verify=False)
#     dataBack = d.text
#     # Clean up the CSV data
#     csvData = dataBack.split('\r\n', -1)
#     NAMECLEAN = name.replace('/', '-', -1)
#     print("-----------------------------------------------")
#     print("Starting Download " + NAMECLEAN)
#     output_file = f'{os.getcwd()}/{NAMECLEAN}.csv'
#     with open(output_file,'w') as csvfile:
#         for line in csvData:
#             csvfile.writelines(line+'\n')
# print('===================================')
# print("All Tasks Completed!")

scans = {".28.csv", ".32.csv", ".36.csv", ".64.csv", ".128.csv", "KLN.csv", "vpn1 and firewall.csv"}

email_dict = {
    '.128' : "mfcubb@sufoundation.org",
    '.36' : "tcboyum@ship.edu",
    '.64' : "mfluther@ship.edu",
    '.28' : "cwkegerreis@ship.edu",
    '.32' : "whp@ship.edu",
    'KLN' : "whp@ship.edu",
    'vpn1 and firewall' : "whp@ship.edu"
}

formatted_vulns = list()
for csv in scans:
    print(os.path.join(os.getcwd(), csv))
    currentScan = pd.read_csv(os.path.join(os.getcwd(), csv), encoding='unicode_escape')
    currentScan = currentScan[currentScan['Risk'].notnull()]
    print(currentScan)
    for index, row in currentScan.iterrows():
         formatted_vulns.append({
             "CVE": row['CVE'],
             "Host": row['Host'],
             "CVSS": row['CVSS v2.0 Base Score'],
             "Severity": row['Risk'],
             "Port": row['Port'],
             "Subnet": csv[:-4],
             "OwnerEmail": email_dict.get(csv[:-4]),
             "Description": row['Name'],
             "Shelved": False,
             "Deadline": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
             "Resolved": 0,
             "Resolved_By": "N/A"
         })
conn = sqlite3.connect("vuln_data.db")
cursor = conn.cursor()

for vuln in formatted_vulns:
    try:
        cursor.execute('''
            INSERT INTO Vulnerability (CVE, Host, CVSS_Score, Severity, Subnet, OwnerEmail, Description, Shelved, Deadline, Port, Resolved, Resolved_By)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            vuln["CVE"],
            vuln["Host"],
            vuln["CVSS"],
            vuln["Severity"],
            vuln["Subnet"],
            vuln["OwnerEmail"],
            vuln["Description"],
            vuln["Shelved"],
            vuln["Deadline"],
            vuln["Port"],
            vuln["Resolved"],
            vuln["Resolved_By"]
        ))
    except sqlite3.IntegrityError as e:
        continue

conn.commit()
conn.close()

# response = requests.get(folder_grab_url, headers=headers, verify=False)
# 
# if response.status_code == 200:
#     folders_data = response.json()
# 
#     for folder in folders_data['folders']:
#         if folder['name'] == "Weekly Scans":
#             folder_id = folder['id']
#             print(f"Found 'Weekly Scans' folder with ID: {folder_id}")
#     else:
#         print("Folder 'Weekly Scans' not found.")
# else:
#     print("Authentication failed:", response.status_code, response.text)
#     
# scan_grab_url = f"https://transcribe.ship.edu:8834/scans?folder_id={folder_id}"
# #DO NOT LEAVE HERE, IMPLEMENT GRABBING SCAN IDS WITHIN WEEKLY SCANS FOLDER
# folder_output = requests.get(scan_grab_url, headers=headers, verify=False)
# #print(folder_output.json())
# folder_output_json = folder_output.json()
# scan_info = dict()
# email_dict = {
#     '.128' : "mfcubb@sufoundation.org",
#     '.36' : "tcboyum@ship.edu",
#     '.64' : "mfluther@ship.edu",
#     '.28' : "cwkegerreis@ship.edu",
#     '.32' : "whp@ship.edu",
#     'KLN' : "whp@ship.edu",
#     'vpn1 and firewall' : "whp@ship.edu"
# }
# severdict = {
#     '1' : "Low",
#     '2' : "Medium",
#     '3' : "High",
#     '4' : "Critical",
#     'unknown' : "unknown"
# }
# if 'scans' in folder_output_json:
#     for scan in folder_output_json['scans']:
#         scan_info.update({scan['id']: scan['name']})  
#     #print(f"Scan IDs in 'Weekly Scans': {scan_info}")
# # else:
# #     print("mmmmmm")
# for scan_id in scan_info:
#     scan_results_url = f"https://transcribe.ship.edu:8834/scans/{scan_id}"
#     scan_results = requests.get(scan_results_url, headers=headers, verify=False)
# 
#     if scan_results.status_code == 200:
#         scan_data = scan_results.json()
#         vulnerabilities = scan_data.get("vulnerabilities", [])
#         for vuln in vulnerabilities:
#             #print(json.dumps(vuln, indent=4))
#             cve = vuln.get("cve", "no_cve")
#             cvss = str(vuln.get("score", "no score found"))
#             severity = severdict.get(str(vuln.get("severity", "unknown")))
#             description = vuln.get("plugin_name", "No Description Available")
#             formatted_vulns.append({
#                 "CVE": re.findall(r"CVE-\d{4}-\d+", description) or "Could Not Find",
#                 "Host": "cannot grab host from vuln endpoint",
#                 "CVSS": cvss,
#                 "Severity": severity,
#                 "Subnet": scan_info.get(scan_id),  
#                 "OwnerEmail": email_dict.get(scan_info.get(scan_id)),  
#                 "Description": description,
#                 "Shelved": "False",  
#                 "Deadline": (datetime.utcnow() + timedelta(days=30)).isoformat()
#             });
#         for vuln in formatted_vulns:
#             print(vuln)
#     else:
#         print(f"Failed to fetch scan {scan_id}: {scan_results.status_code}")
# 
# conn = sqlite3.connect("vuln_data.db")
# cursor = conn.cursor()
# 
# for vuln in formatted_vulns:
#     #print(vuln)
#     try:
#         cursor.execute('''
#             INSERT INTO Vulnerability (CVE, Host, CVSS_Score, Severity, Subnet, OwnerEmail, Description, Shelved, Deadline)
#             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
#         ''', (
#             vuln["CVE"],
#             vuln["Host"],
#             vuln["CVSS"],
#             vuln["Severity"],
#             vuln["Subnet"],
#             vuln["OwnerEmail"],
#             vuln["Description"],
#             vuln["Shelved"],
#             vuln["Deadline"]
#         ))
#     except sqlite3.IntegrityError as e:
#         continue
# 
# conn.commit()
# conn.close()