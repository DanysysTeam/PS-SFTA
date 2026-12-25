# PowerShell SFTA

[![Latest Version](https://img.shields.io/badge/Latest-v1.2.0-green.svg)]()
[![MIT License](https://img.shields.io/github/license/mashape/apistatus.svg)]()
[![Made with Love](https://img.shields.io/badge/Made%20with-%E2%9D%A4-red.svg?colorB=11a9f7)]()


PowerShell Set File/Protocol Type Association Default Application Windows 10/11


## Features
* Set File Type Association.
* Set Protocol Association.
* Get File Type Association.
* List File Type Association.
* Get Protocol Type Association.
* List Protocol Type Association.
* Register Application.
* Unregister Application.

## Usage
##### Type Get-Help command for information
```powershell
Get-Help .\SFTA.ps1 -full
```

## Basic Usage

##### Set Acrobat Reader DC as Default .pdf reader:
```powershell
Set-FTA AcroExch.Document.DC .pdf

```

##### Set Sumatra PDF as Default .pdf reader:
```powershell
Set-FTA Applications\SumatraPDF.exe .pdf

```


##### Set Google Chrome as Default for http Protocol:
```powershell
Set-PTA ChromeHTML http

```

##### Register Application and Set as Default for .pdf reader:
```powershell
Register-FTA "C:\SumatraPDF.exe" .pdf -Icon "shell32.dll,100"

```

## Additional Instructions

##### Set Microsoft Edge as Default .pdf reader from Windows Command Processor (cmd.exe):
```powershell
powershell -ExecutionPolicy Bypass -command "& { . .\SFTA.ps1; Set-FTA 'MSEdgePDF' '.pdf' }"

```

##### Set Sumatra PDF as Default .pdf reader from Windows Command Processor (cmd.exe):
```powershell
powershell -ExecutionPolicy Bypass -command "& { . .\SFTA.ps1; Set-FTA 'Applications\SumatraPDF.exe' '.pdf' }"

```

##### Set Sumatra PDF as Default .pdf reader from Windows Command Processor (cmd.exe) (Load Script From GitHub Raw URL):
```powershell
powershell -ExecutionPolicy Bypass -command "& { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12;Invoke-Expression ((New-Object System.Net.WebClient).DownloadString('https://raw.githubusercontent.com/DanysysTeam/PS-SFTA/master/SFTA.ps1'));Set-FTA 'Applications\SumatraPDF.exe' '.pdf' }"

```

### Windows 11 24H2 / 26H2 (`UserChoiceLatest` Fallback)

On Windows 11 builds where `UserChoiceLatest` overrides legacy `UserChoice`, existing commands automatically detect and handle it:

- `Get-FTA` and `Get-PTA` read `UserChoiceLatest\ProgId` first and fall back to legacy `UserChoice`.
- `Set-FTA` and `Set-PTA` write missing `ApplicationAssociationToasts` entries (preventing the **Select an app** popup from newly registered handlers), apply the `HKCU\Software\Classes\<LockedProgId>\shell\open\command` fallback when `UserChoiceLatest` locks the target to another `ProgId`, preserve `REG_EXPAND_SZ` command values, remove `DelegateExecute` on the override key, and notify the shell via `SHChangeNotify`.
- Setting the association back to the locked `ProgId` removes the override automatically.

```powershell
. .\SFTA.ps1
Set-PTA ChromeHTML http
Set-PTA ChromeHTML https
Set-FTA ChromeHTML .htm
Set-FTA ChromeHTML .html
Set-FTA ChromeHTML .mhtml
```

To use the fallback directly or revert a redirect:

```powershell
Set-ClassesFallback -ProgId ChromeHTML -Target .mhtml
Reset-ClassesFallback -LockedProgId MSEdgeMHT
```

> **Note:** The `HKCU\Software\Classes` fallback redirects the launch command (`shell\open\command`) so opening files and links launches the target app directly without disabling `UCPD` or forging a `UserChoiceLatest` hash. Windows UI metadata (Default Apps / Open With labels and icons) continues to show the locked `ProgId` from `UserChoiceLatest`.



## Release History
See [CHANGELOG.md](CHANGELOG.md)


<!-- ## Acknowledgments & Credits -->


## License

Usage is provided under the [MIT](https://choosealicense.com/licenses/mit/) License.

Copyright © 2022, [Danysys.](https://www.danysys.com)