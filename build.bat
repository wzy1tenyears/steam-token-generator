@echo off
setlocal

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo Error: vswhere.exe was not found.
    exit /b 1
)

set "VS_INSTALL="
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    set "VS_INSTALL=%%I"
)

if not defined VS_INSTALL (
    echo Error: Visual Studio C++ Build Tools were not found.
    exit /b 1
)

call "%VS_INSTALL%\Common7\Tools\VsDevCmd.bat" >nul
if errorlevel 1 (
    echo Error: failed to initialize the Visual Studio build environment.
    exit /b 1
)

if not exist "dist" mkdir "dist"

cl /nologo /std:c++20 /O2 /EHsc /MT /Fo:dist\ /Fe:dist\SteamTokenGenerator.exe src\SteamTokenGenerator.cpp
if errorlevel 1 (
    exit /b 1
)

echo Built dist\SteamTokenGenerator.exe
