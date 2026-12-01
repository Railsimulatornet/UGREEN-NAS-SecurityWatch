## Deutsch

Dieses Update sichert den Mailversand mit STARTTLS ab.

### Änderungen

- SecurityWatch prüft das Zertifikat und den Hostnamen des Mailservers. Bei einem ungültigen oder nicht vertrauenswürdigen Zertifikat wird der Versand abgebrochen.

### Hinweis

Beim Update die eigene `.env` beibehalten.

---

## English

This update secures email delivery over STARTTLS.

### Changes

- SecurityWatch verifies the mail server certificate and hostname. Sending stops if the certificate is invalid or untrusted.

### Note

Keep your existing `.env` when updating.
