; Güvenli Arşiv Analizcisi - Inno Setup Kurulum Betiği
#define MyAppName "Güvenli Arşiv Analizcisi"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Güvenli Arşiv Analizcisi Ekibi"
#define MyAppExeName "GuvenliArsivAnalizcisi.exe"
#define PublishDir "GuvenliArsivGUI\publish"

[Setup]
; Uygulamaya özel benzersiz kimlik (güncellemelerde üzerine kurulum için sabit kalmalıdır)
AppId={{8F4C2E91-3B7D-4A1E-9C52-7D8E1A4B6C90}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\GuvenliArsivAnalizcisi
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
SetupIconFile=GuvenliArsivGUI\app.ico
; Çıktı kurulum dosyasının kaydedileceği klasör ve ad
OutputDir=installer_output
OutputBaseFilename=GuvenliArsivAnalizcisi-Setup-v{#MyAppVersion}
; Sıkıştırma ayarları (LZMA2 hem hızlı açılır hem boyutu ciddi oranda küçültür)
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
; Yönetici izni gerektirmeden kullanıcı bazlı veya yönetici olarak kurulum esnekliği
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Kaldırma (Uninstall) bilgileri
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Ana WPF çalıştırılabilir dosyası
Source: "{#PublishDir}\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
; Paketlenmiş Python + YARA analiz motoru ve tüm alt dosyaları
Source: "{#PublishDir}\engine\*"; DestDir: "{app}\engine"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Kaldırma sırasında uygulamanın oluşturabileceği geçici kalıntıları temizle
Type: filesandordirs; Name: "{app}\engine"