@echo off
rem GameBoost one-click build script (Windows, requires Rust toolchain: https://rustup.rs)
cd /d "%~dp0"
echo Building release...
cargo build --release
if errorlevel 1 (
  echo.
  echo Build failed. Make sure Rust toolchain is installed and cargo is in PATH.
  pause
  exit /b 1
)
copy /y "target\release\gameboost.exe" "GameBoost.exe" >nul
echo.
echo Done: %cd%\GameBoost.exe
pause
