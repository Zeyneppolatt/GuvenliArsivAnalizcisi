using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace GuvenliArsivGUI.Services
{
    public class AppSettings
    {
        public string? CustomEnginePath { get; set; }

        /// <summary>Seçim anındaki motor dosyasının SHA-256'sı; değişmişse motor çalıştırılmaz.</summary>
        public string? CustomEngineSha256 { get; set; }

        public bool SafeMode { get; set; } = true;

        /// <summary>Windows DPAPI (CurrentUser) ile şifrelenmiş VT anahtarı (Base64).</summary>
        public string? VtApiKeyProtected { get; set; }

        /// <summary>Eski sürümlerdeki düz metin alan: yalnızca okunur, migrasyondan sonra null yazılır.</summary>
        [JsonPropertyName("VtApiKey")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? LegacyVtApiKey { get; set; }

        /// <summary>Bellekteki düz metin anahtar (diske yazılmaz).</summary>
        [JsonIgnore]
        public string? VtApiKeyPlain { get; set; }
    }

    public class AppSettingsService
    {
        private readonly string _settingsFilePath;

        public AppSettingsService()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string appDir = Path.Combine(appData, "GuvenliArsivAnalizcisi");
            Directory.CreateDirectory(appDir);
            _settingsFilePath = Path.Combine(appDir, "settings.json");
        }

        public AppSettings Load()
        {
            AppSettings settings = new();
            try
            {
                if (File.Exists(_settingsFilePath))
                {
                    string json = File.ReadAllText(_settingsFilePath);
                    settings = JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
                }
            }
            catch
            {
                return new AppSettings(); // Bozuk ayar dosyasında varsayılanlarla devam et
            }

            if (!string.IsNullOrEmpty(settings.VtApiKeyProtected))
            {
                settings.VtApiKeyPlain = Unprotect(settings.VtApiKeyProtected);
            }
            else if (!string.IsNullOrWhiteSpace(settings.LegacyVtApiKey))
            {
                // Eski düz metin anahtarı şifreli biçime taşı
                settings.VtApiKeyPlain = settings.LegacyVtApiKey;
                Save(settings);
            }

            settings.LegacyVtApiKey = null;
            return settings;
        }

        public void Save(AppSettings settings)
        {
            try
            {
                var toWrite = new AppSettings
                {
                    CustomEnginePath = settings.CustomEnginePath,
                    CustomEngineSha256 = settings.CustomEngineSha256,
                    SafeMode = settings.SafeMode,
                    VtApiKeyProtected = Protect(settings.VtApiKeyPlain),
                    LegacyVtApiKey = null
                };

                string json = JsonSerializer.Serialize(toWrite, new JsonSerializerOptions { WriteIndented = true });

                // Atomik yazma: yarım kalan yazma ayar dosyasını bozmasın
                string tmp = _settingsFilePath + ".tmp";
                File.WriteAllText(tmp, json, Encoding.UTF8);
                File.Move(tmp, _settingsFilePath, overwrite: true);
            }
            catch
            {
                // Yazma izni yoksa sessizce geç
            }
        }

        private static string? Protect(string? plain)
        {
            if (string.IsNullOrWhiteSpace(plain)) return null;
            byte[] encrypted = ProtectedData.Protect(
                Encoding.UTF8.GetBytes(plain.Trim()), null, DataProtectionScope.CurrentUser);
            return Convert.ToBase64String(encrypted);
        }

        private static string? Unprotect(string? base64)
        {
            if (string.IsNullOrWhiteSpace(base64)) return null;
            try
            {
                byte[] plain = ProtectedData.Unprotect(
                    Convert.FromBase64String(base64), null, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(plain);
            }
            catch
            {
                return null; // Farklı kullanıcı/makine veya bozuk veri
            }
        }
    }
}
