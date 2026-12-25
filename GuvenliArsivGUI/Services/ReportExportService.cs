using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using GuvenliArsivGUI.Models;

namespace GuvenliArsivGUI.Services
{
    public class ReportExportService
    {
        private static readonly JsonSerializerOptions ExportJsonOptions = new()
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            NumberHandling = JsonNumberHandling.AllowNamedFloatingPointLiterals
        };

        public async Task ExportToJsonAsync(string filePath, IEnumerable<ArchiveReport> reports)
        {
            string json = JsonSerializer.Serialize(reports, ExportJsonOptions);
            await File.WriteAllTextAsync(filePath, json, Encoding.UTF8);
        }

        public async Task ExportToCsvAsync(string filePath, IEnumerable<ArchiveReport> reports)
        {
            var sb = new StringBuilder();
            sb.AppendLine("Dosya Adı;Tam Yol;Durum;Risk Seviyesi;Risk Skoru;Toplam Dosya;Sıkıştırılmış (Bayt);Açılmış (Bayt);Sıkıştırma Oranı;Süre (ms);Uyarı Sayısı;YARA Eşleşme;YARA Kuralları;Arşiv SHA-256;Hata");

            foreach (var r in reports)
            {
                string score = r.IsAnalyzed ? r.RiskScore.ToString() : "";
                string sha256 = r.ThreatIntel?.ArchiveSha256 ?? "";
                int yaraCount = r.ThreatIntel?.YaraMatchCount ?? 0;
                string yaraRules = r.ThreatIntel?.YaraScan?.Matches is { Count: > 0 } matches
                    ? string.Join(", ", matches.Select(m => m.Rule).Distinct())
                    : "";

                sb.AppendLine(string.Join(";",
                    Csv(r.FileName),
                    Csv(r.FullPath),
                    Csv(r.Status),
                    Csv(r.RiskLevelTr),
                    score,
                    r.TotalFiles,
                    r.CompressedSize,
                    r.UncompressedSize,
                    Csv(r.CompressionRatioDisplay),
                    r.AnalysisTimeMs.ToString("F1", System.Globalization.CultureInfo.InvariantCulture),
                    r.Warnings.Count,
                    yaraCount,
                    Csv(yaraRules),
                    Csv(sha256),
                    Csv(r.Error)));
            }

            // Excel'de Türkçe karakterlerin bozulmaması için UTF-8 BOM ile yazılır
            await File.WriteAllTextAsync(filePath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        }

        /// <summary>
        /// Arşiv/dosya adları saldırgan kontrollüdür:
        ///  - = + - @ ile başlayan hücreler Excel'de formül olarak çalışabilir (CSV injection) → ' ile etkisizleştirilir.
        ///  - Satır sonu / kontrol / bidi karakterleri CSV yapısını bozmasın diye görünür kaçışa çevrilir.
        /// </summary>
        private static string Csv(string? value)
        {
            string s = TextSanitizer.Sanitize(value);
            if (s.Length == 0) return "";

            if ("=+-@".IndexOf(s[0]) >= 0)
                s = "'" + s;

            if (s.Contains(';') || s.Contains('"'))
                s = $"\"{s.Replace("\"", "\"\"")}\"";

            return s;
        }
    }
}