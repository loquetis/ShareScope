# Contributing to ShareScope

Thanks for helping improve ShareScope. By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report bugs and suggest features

- **Bugs:** open a [bug report](https://github.com/loquetis/ShareScope/issues/new?template=bug_report.yml). Include the ShareScope version, Windows version, steps to reproduce, expected and actual behavior, and logs or screenshots if you have them.
- **Features:** open a [feature request](https://github.com/loquetis/ShareScope/issues/new?template=feature_request.yml) and describe the problem and the change you want.
- **Security issues:** do not open a public issue. Follow [SECURITY.md](SECURITY.md).

Search existing issues before filing a new one.

## Development workflow

1. Fork [loquetis/ShareScope](https://github.com/loquetis/ShareScope).
2. Create a branch from `main` for your change.
3. Make focused commits with a clear message.
4. Open a pull request against `main` and fill in the pull request template.

Keep pull requests small when you can. Explain what changed and how you tested it.

## Build, run, and test

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). The app targets `net8.0-windows`. Tests target `net8.0` and run on Linux.

```bash
dotnet build ShareScope.sln -c Release
dotnet test -c Release
```

Publish a self-contained 64-bit Windows executable (Windows targeting enabled, including on Linux or macOS):

```bash
dotnet publish src/ShareScope.App/ShareScope.App.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableWindowsTargeting=true
```

The executable is `src/ShareScope.App/bin/Release/net8.0-windows/win-x64/publish/ShareScope.exe`.

On Windows you can also run the desktop app from source:

```bash
dotnet run --project src/ShareScope.App/ShareScope.App.csproj
```

`ShareScope.exe --demo` loads the fictional Contoso dataset and does not contact servers. Command-line usage is documented in the [README](README.md).

ShareScope is read-only. Contributions must not add behavior that changes share permissions, NTFS permissions, ownership, or files.

## Coding style

Match the existing C# in this repository:

- File-scoped namespaces, nullable reference types, and implicit usings
- Keep Windows share, WMI, NTFS, and Active Directory access behind the existing interfaces so tests can use fakes
- Prefer the same naming and layout as nearby files

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). Report unacceptable behavior as described there.
