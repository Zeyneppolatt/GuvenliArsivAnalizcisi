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

        [Theory]
        [InlineData("Critical", "CRITICAL", "KRİTİK")]
        [InlineData("High", "HIGH", "YÜKSEK")]
        [InlineData("Medium", "MEDIUM", "ORTA")]
        [InlineData("Low", "LOW", "DÜŞÜK")]
        [InlineData("Other", "UNKNOWN", "BİLİNMİYOR")]
        public void YaraMatchInfo_Normalizes_And_Translates_Severity(
            string rawSeverity, string expectedNormalized, string expectedTr)
        {
            var match = new YaraMatchInfo
            {
                Rule = "Gizli_Linux_Calistirilabilir_ELF",
                FileName = "gizli_linux.txt",
                Severity = rawSeverity,
                Description = "ELF header tespit edildi"
            };

            Assert.Equal(expectedNormalized, match.SeverityNormalized);
            Assert.Equal(expectedTr, match.SeverityTr);
        }

        [Fact]
        public async Task ReportExportService_Exports_Yara_Count_And_Rules()
        {
            var exporter = new ReportExportService();
            string tempCsv = Path.Combine(Path.GetTempPath(), $"yara_test_{System.Guid.NewGuid()}.csv");

            try
            {
                var reports = new List<ArchiveReport>
                {
                    new()
                    {
                        FileName = "supheli.zip",
                        Status = "OK",
                        RiskLevel = "HIGH",
                        RiskScore = 85,
                        ThreatIntel = new ThreatIntelInfo
                        {
                            YaraMatchCount = 2,
                            YaraScan = new YaraScanResult
                            {
                                Status = "OK",
                                Matches = new List<YaraMatchInfo>
                                {
                                    new()
                                    {
                                        Rule = "Supheli_Office_Makrosu",
                                        FileName = "makro.txt",
                                        Severity = "High"
                                    },
                                    new()
                                    {
                                        Rule = "Supheli_IP_URL_Baglantisi",
                                        FileName = "baglanti.txt",
                                        Severity = "Medium"
                                    }
                                }
                            }
                        }
                    }
                };

                await exporter.ExportToCsvAsync(tempCsv, reports);
                string content = await File.ReadAllTextAsync(tempCsv);

                Assert.Contains("YARA Eşleşme;YARA Kuralları", content);
                Assert.Contains(";2;", content);
                Assert.Contains("Supheli_Office_Makrosu, Supheli_IP_URL_Baglantisi", content);
            }
            finally
            {
                if (File.Exists(tempCsv)) File.Delete(tempCsv);
            }
        }
    }
}