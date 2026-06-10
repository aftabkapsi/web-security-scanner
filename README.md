# Web Security Scanner

A small Flask app that runs Nmap, Nikto, and OWASP ZAP checks against a target and shows the raw scanner output in the browser.

## Requirements

- Python 3.10+
- Nmap installed and available on `PATH`
- Nikto installed and available on `PATH`
- Optional: `zap-cli` installed and available on `PATH`

If a scanner is missing, the app will show a clear message for that scanner instead of crashing.

Windows install commands:

```powershell
winget install --id Insecure.Nmap --source winget --accept-source-agreements --accept-package-agreements
winget install --id ZAP.ZAP --source winget --accept-source-agreements --accept-package-agreements
winget install --id StrawberryPerl.StrawberryPerl --source winget --accept-source-agreements --accept-package-agreements
git clone https://github.com/sullo/nikto.git C:\tmp\nikto
```

Windows Defender may block `C:\tmp\nikto\program\nikto.pl` as potentially unwanted software. If that happens, Nikto cannot run until Defender allows the file or you use a trusted Nikto install path.

On Windows, the app also checks common Nmap install locations. If a tool is installed but still not found, point the app at it with one of these environment variables before starting Flask:

```powershell
$env:NMAP_CMD = "C:\Program Files (x86)\Nmap\nmap.exe"
$env:NIKTO_CMD = "perl C:\Nikto\program\nikto.pl"
$env:ZAP_CMD = "C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"
$env:ZAP_CLI_CMD = "zap-cli"
```

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```powershell
python backend\app.py
```

Open `http://127.0.0.1:5000` in your browser.

Only scan systems you own or have explicit permission to test.

Localhost and private-network targets are allowed by default so you can test your own development apps. To block local and private-network targets, set this before starting Flask:

```powershell
$env:BLOCK_PRIVATE_TARGETS = "true"
python backend\app.py
```
