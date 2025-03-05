import sqlite3

# Connect to your existing database file
conn = sqlite3.connect("vuln_data.db")
cursor = conn.cursor()

# Create a table
cursor.execute("""
    CREATE TABLE IF NOT EXISTS Vulnerability (
    CVE varchar(15) PRIMARY KEY,
    CVSS_Score double,
    Subnet varchar(15),
    OwnerEmail varchar(30),
    Shelved integer,
    Description varchar(150),
    Severity varchar(10),
    Deadline varchar(10)
);
""")

cursor.execute("""
    INSERT INTO Vulnerability (
    CVE, CVSS_Score, Subnet, OwnerEmail, Shelved, Description, Severity, Deadline)
    VALUES ("Joe", 4.2, "Boug Bim", "josephmeowsman@army.mil", 0, "uhhhhhhhhhhh", "Critcal", "LOL NAH")""")

# Commit changes and close the connection
conn.commit()
conn.close()

print("Table created successfully!")