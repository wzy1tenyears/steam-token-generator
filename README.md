# Steam Token Generator

A small C++ tool that generates a Steam Guard token from a `.mafile`.

## Project Layout

- `src/SteamTokenGenerator.cpp`: main source file
- `build.bat`: local Windows build script
- `examples/steam_account.example.mafile`: sanitized format example
- `dist/`: local build output directory, kept out of version control

## Build

This project is built with Visual Studio 2022 C++ Build Tools and `cl.exe`.

```powershell
.\build.bat
```

Successful builds create:

```text
dist\SteamTokenGenerator.exe
```

## Run

Place your own `.mafile` next to the executable, then run:

```powershell
.\dist\SteamTokenGenerator.exe
```

You can also pass an explicit `.mafile` path:

```powershell
.\dist\SteamTokenGenerator.exe path\to\your\steam_account.mafile
```

For deterministic verification, you can provide a fixed timestamp:

```powershell
.\dist\SteamTokenGenerator.exe path\to\your\steam_account.mafile --timestamp 1769772709
```

## Security

Do not upload real `.mafile` files to GitHub. They contain secrets such as
`shared_secret` and `identity_secret`.

`examples/steam_account.example.mafile` is only a format reference and is not
usable as a real account file.
