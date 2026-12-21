; Inno Setup script for Zdgate. Build with:  iscc installer.iss /DMyAppVersion=1.0.0
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

[Setup]
AppId={{2C7A91D4-6B1E-4F83-9E05-A3D8C47B1F62}
AppName=Zdgate
AppVersion={#MyAppVersion}
AppPublisher=Zdgate
DefaultDirName={autopf}\Zdgate
DefaultGroupName=Zdgate
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=Zdgate-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UninstallDisplayIcon={app}\Zdgate.exe
SetupIconFile=zvpn.ico

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"
Name: "startup"; Description: "Start Zdgate when Windows starts"; GroupDescription: "Additional options:"; Flags: unchecked

[Files]
Source: "dist\Zdgate.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "core\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Zdgate"; Filename: "{app}\Zdgate.exe"
Name: "{group}\Uninstall Zdgate"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Zdgate"; Filename: "{app}\Zdgate.exe"; Tasks: desktopicon
Name: "{userstartup}\Zdgate"; Filename: "{app}\Zdgate.exe"; Tasks: startup

[InstallDelete]
Type: files; Name: "{app}\ZGate.exe"

[Run]
Filename: "{app}\Zdgate.exe"; Description: "Launch Zdgate"; Flags: nowait postinstall skipifsilent
