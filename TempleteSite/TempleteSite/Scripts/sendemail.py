import smtplib
from email.message import EmailMessage

def sendEmail(email, description):
    msg = EmailMessage()
    msg['To'] = email
    msg['From'] = "Vulnerabilities@heel.ship.edu"
    msg['Subject'] = "New Critical Vuln From Heel"
    body = description
    msg.set_content(body)
    
    with smtplib.SMTP('smtp.ship.edu', 25) as smtp:
        smtp.send_message(msg)