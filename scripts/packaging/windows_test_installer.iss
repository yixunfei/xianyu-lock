#ifndef AppVersion
  #error AppVersion is required
#endif
#ifndef PackageVersion
  #error PackageVersion is required
#endif
#ifndef SourceDir
  #error SourceDir is required
#endif
#ifndef OutputDir
  #error OutputDir is required
#endif
#ifndef TestInstance
  #error TestInstance is required
#endif

[Setup]
AppId=CipherVaultToolbox-Test-{#TestInstance}
AppName=Cipher Vault Toolbox (Test {#TestInstance})
AppVersion={#AppVersion}
AppPublisher=Cipher Vault Toolbox
DefaultDirName={localappdata}\Programs\CipherVaultToolbox-Test-{#TestInstance}
DefaultGroupName=Cipher Vault Toolbox (Test {#TestInstance})
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
OutputDir={#OutputDir}
OutputBaseFilename=cipher_vault_toolbox_{#PackageVersion}_windows_x64_setup
SetupIconFile=..\..\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\cipher_vault_toolbox.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
DisableProgramGroupPage=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Cipher Vault Toolbox (Test {#TestInstance})"; Filename: "{app}\cipher_vault_toolbox.exe"
Name: "{autodesktop}\Cipher Vault Toolbox (Test {#TestInstance})"; Filename: "{app}\cipher_vault_toolbox.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\cipher_vault_toolbox.exe"; Description: "Launch Cipher Vault Toolbox"; Flags: nowait postinstall skipifsilent
