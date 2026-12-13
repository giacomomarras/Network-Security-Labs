@echo off
setlocal

set "CERT_DIR=%~dp0certificates"

if not exist "%CERT_DIR%" mkdir "%CERT_DIR%"

where openssl >nul 2>&1
if errorlevel 1 (
    echo ERROR: OpenSSL not found. Install OpenSSL and add it to PATH.
    pause
    exit /b 1
)

echo Generating self-signed certificate...

openssl req -x509 -newkey rsa:2048 -nodes ^
  -keyout "%CERT_DIR%\server.key" ^
  -out "%CERT_DIR%\server.crt" ^
  -days 365 ^
  -subj "/CN=server.netsec.lab" ^
  -addext "subjectAltName=DNS:server.netsec.lab"

if errorlevel 1 (
    echo ERROR: Certificate generation failed.
    pause
    exit /b 1
)

echo.
echo Certificate and key generated successfully.
echo Certificate: %CERT_DIR%\server.crt
echo Private key: %CERT_DIR%\server.key
echo.

openssl x509 -in "%CERT_DIR%\server.crt" -noout -dates -ext subjectAltName

pause