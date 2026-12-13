@echo off
setlocal

REM Find OpenSSL in PATH or in the default installation folder
set "OPENSSL=openssl"

where openssl >nul 2>&1
if errorlevel 1 (
    if exist "C:\Program Files\OpenSSL-Win64\bin\openssl.exe" (
        set "OPENSSL=C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
    ) else if exist "C:\Program Files\OpenSSL-Win32\bin\openssl.exe" (
        set "OPENSSL=C:\Program Files\OpenSSL-Win32\bin\openssl.exe"
    ) else (
        echo ERROR: OpenSSL not found.
        echo Check your installation or configure the PATH.
        pause
        exit /b 1
    )
)

echo Generating self-signed certificate...
echo.

"%OPENSSL%" req -x509 -newkey rsa:2048 -nodes ^
  -keyout self_signed.key ^
  -out self_signed.crt ^
  -days 365 ^
  -subj "/CN=server.netsec.lab" ^
  -addext "subjectAltName=DNS:server.netsec.lab"

if errorlevel 1 (
    echo.
    echo ERROR: Certificate generation failed.
    pause
    exit /b 1
)

echo.
echo Certificate and private key generated successfully:
echo   self_signed.key
echo   self_signed.crt
echo.
echo Output directory: %CD%
pause
endlocal



















