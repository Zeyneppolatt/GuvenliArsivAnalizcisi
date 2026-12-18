using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using GuvenliArsivGUI.Models;
using GuvenliArsivGUI.Services;
using Xunit;

namespace GuvenliArsivGUI.Tests
{
    public class SecurityTests
    {
        [Fact]
        public void TextSanitizer_Escapes_RLO_And_Control_Characters()
        {
            string malicious = "fatura\u202Efdp.exe\n";
            string sanitized = TextSanitizer.Sanitize(malicious);

            Assert.Contains("\\u202E", sanitized);
            Assert.Contains("\\u000A", sanitized);
        }

        [Fact]
        public void ArchiveReport_Unanalyzed_Shows_Dash_And_Okunamadi()
        {
            var report = new ArchiveReport
            {
                FileName = "bozuk.zip",
                Status = "ERROR",
                RiskLevel = "UNKNOWN",
                RiskScore = 0
            };

            Assert.False(report.IsAnalyzed);
            Assert.Equal("—", report.RiskScoreDisplay);
            Assert.Equal("OKUNAMADI", report.RiskLevelTr);
        }

        [Fact]
        public async Task ReportExportService_Prevents_Csv_Formula_Injection()
        {
            var exporter = new ReportExportService();
            string tempCsv = Path.Combine(Path.GetTempPath(), $"test_{System.Guid.NewGuid()}.csv");

            try
            {
                var reports = new List<ArchiveReport>
                {
                    new()
                    {
                        FileName = "=cmd|'/C calc'!A0",
                        Status = "OK",
                        RiskLevel = "HIGH",
                        RiskScore = 90
                    }
                };

                await exporter.ExportToCsvAsync(tempCsv, reports);
                string content = await File.ReadAllTextAsync(tempCsv);

                // Excel'in formül olarak çalıştırmaması için başında ' olmalı
                Assert.Contains("'=cmd|'/C calc'!A0", content);
            }
            finally
            {
                if (File.Exists(tempCsv)) File.Delete(tempCsv);
            }
        }

        [Fact]
        public void DetectFormat_Identifies_Zip_Header_Even_With_Wrong_Extension()
        {
            string tempFile = Path.Combine(Path.GetTempPath(), $"sahte_{System.Guid.NewGuid()}.jpg");

            try
            {
                // Geçerli ZIP local file header imzası (PK\x03\x04)
                File.WriteAllBytes(tempFile, new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00 });

                string? format = ZipAnalyzerService.DetectFormat(tempFile);
                Assert.Equal("zip", format);
            }
            finally
            {
                if (File.Exists(tempFile)) File.Delete(tempFile);
            }
        }
    }
}