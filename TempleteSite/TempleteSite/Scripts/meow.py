import sqlite3

# Connect to your existing database file
conn = sqlite3.connect("vuln_data.db")
cursor = conn.cursor()

# Create a table
cursor.execute("""
    CREATE TABLE IF NOT EXISTS Vulnerability (
    CVE varchar(15),
    Host TEXT,
    CVSS_Score double,
    Subnet varchar(15),
    Port integer,
    OwnerEmail varchar(30),
    Shelved integer,
    Description TEXT,
    Severity varchar(10),
    Deadline varchar(10),
    Resolved integer,
    Resolved_By TEXT,
    PRIMARY KEY (Description, Host)
);
""")



conn.commit()
conn.close()
