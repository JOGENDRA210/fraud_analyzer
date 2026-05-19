# Cyber Crime Fraud Complaint Analyzer

Local, office-device-only cyber fraud complaint analyzer.

This version does not require Streamlit or any hosted web UI. It runs as a local console/background monitor, stores complaint data in the encrypted local database, remembers the last processed IMAP UID, and refreshes the Excel workbook only when new email arrives.

## Install

```powershell
pip install -r fraud_analyzer\requirements.txt
```

## 1. Register Officer

```powershell
python fraud_analyzer\local_monitor.py setup-officer --officer-id OFF001 --full-name "Officer Name" --rank "Inspector" --station "Cyber Crime Cell" --email officer@example.com
```

You will enter the officer master password locally. The password is bcrypt-hashed and is also used to derive the encrypted database key.

## 2. Configure Inbox Monitoring

Use an email app password, not the officer's main email password.

```powershell
python fraud_analyzer\local_monitor.py setup-inbox --officer-id OFF001 --email officer@example.com --provider Gmail --poll-seconds 60 --from-now
```

`--from-now` starts after the newest current email. Remove it if you want the first monitor run to import existing inbox messages.

## 3. Run Once

```powershell
python fraud_analyzer\local_monitor.py run-once --officer-id OFF001
```

## 4. Run Continuously

```powershell
python fraud_analyzer\local_monitor.py run --officer-id OFF001
```

Keep this process running on the office device. It polls INBOX over SSL/TLS, processes only emails with UID greater than the saved cursor, stores complaint details in the local encrypted database, and refreshes:

```text
fraud_analyzer\outputs\LiveFraudComplaints_OFF001.xlsx
```

## Optional Claude API Key

```powershell
python fraud_analyzer\config\encrypt_env.py
```

If no Claude API key is configured, classification uses local keyword matching only.

## Security Notes

- No public hosting is required.
- IMAP uses SSL/TLS port 993.
- Email app password is stored encrypted locally for unattended monitoring.
- Raw email bodies are not stored; only SHA-256 hashes are stored.
- The monitor stores and uses the last processed IMAP UID, so it does not scan the full inbox every time.
- Sensitive database columns are Fernet-encrypted in addition to the SQLCipher database layer when available.

