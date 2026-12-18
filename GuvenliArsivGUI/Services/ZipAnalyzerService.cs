using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using GuvenliArsivGUI.Models;

namespace GuvenliArsivGUI.Services
{
    public sealed record TargetExpansion(List<string> Files, List<string> Unsupported, bool Truncated);

    public class ZipAnalyzerService
    {
        public const int MaxFilesPerScan = 5000;
        private const int AnalysisTimeoutSeconds = 300;                       // arşiv başına duvar saati sınırı
        private const long EngineMemoryLimitBytes = 2L * 1024 * 1024 * 1024;  // motor süreci için 2 GB

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNameCaseInsensitive = true,
            NumberHandling = JsonNumberHandling.AllowNamedFloatingPointLiterals
        };

        private string? _resolvedEnginePath;
        private bool _isPackagedExe;

        public string? CustomEnginePath { get; private set; }
        public string? CustomEngineSha256 { get; private set; }
        public string? EngineWarning { get; private set; }

        public bool IsEngineAvailable => !string.IsNullOrWhiteSpace(_resolvedEnginePath) && File.Exists(_resolvedEnginePath);

        public string ActiveEngineDescription
        {
            get
            {
                if (!IsEngineAvailable) return "Motor bulunamadı";
                string fileName = Path.GetFileName(_resolvedEnginePath!);
                return _isPackagedExe ? $"Paket Motor ({fileName})" : $"Python ({fileName})";
            }
        }

        public ZipAnalyzerService(string? customEnginePath = null, string? customEngineSha256 = null)
        {
            if (!string.IsNullOrWhiteSpace(customEnginePath))
            {
                if (!File.Exists(customEnginePath))
                {
                    EngineWarning = "Kayıtlı özel motor dosyası bulunamadı; yok sayıldı.";
                }
                else if (string.IsNullOrWhiteSpace(customEngineSha256) ||
                         !string.Equals(ComputeSha256(customEnginePath), customEngineSha256, StringComparison.OrdinalIgnoreCase))
                {
                    // settings.json başka bir program tarafından değiştirilmiş veya motor dosyası değişmiş olabilir.
                    EngineWarning = "Kayıtlı özel motor dosyası değişmiş veya doğrulanamadı; güvenlik nedeniyle çalıştırılmadı. Lütfen '⚙ Motor Seç' ile yeniden seçin.";
                }
                else
                {
                    CustomEnginePath = Path.GetFullPath(customEnginePath);
                    CustomEngineSha256 = customEngineSha256;
                }
            }

            ResolveEngine();
        }

        /// <summary>Kullanıcının onayladığı özel motoru kaydeder (SHA-256 ile mühürler).</summary>
        public bool SetCustomEngine(string path)
        {
            string ext = Path.GetExtension(path).ToLowerInvariant();
            if (!File.Exists(path) || (ext != ".py" && ext != ".exe"))
            {
                EngineWarning = "Motor olarak yalnızca mevcut bir .py veya .exe dosyası seçilebilir.";
                return false;
            }

            CustomEnginePath = Path.GetFullPath(path);
            CustomEngineSha256 = ComputeSha256(CustomEnginePath);
            EngineWarning = null;
            ResolveEngine();
            return true;
        }

        private void ResolveEngine()
        {
            _resolvedEnginePath = null;
            _isPackagedExe = false;

            if (!string.IsNullOrWhiteSpace(CustomEnginePath) && File.Exists(CustomEnginePath))
            {
                _resolvedEnginePath = CustomEnginePath;
                _isPackagedExe = CustomEnginePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
                return;
            }

            string baseDir = AppContext.BaseDirectory;
            string bundledExe = Path.Combine(baseDir, "engine", "zipanalyzer.exe");
            if (File.Exists(bundledExe))
            {
                _resolvedEnginePath = bundledExe;
                _isPackagedExe = true;
                return;
            }

#if DEBUG
            // Yalnızca geliştirme: üst dizinlerde main.py ara. Release'te kapalıdır; aksi halde
            // kullanıcı yazılabilir bir üst dizine bırakılan sahte main.py çalıştırılabilir (search-order hijack).
            var dir = new DirectoryInfo(baseDir);
            while (dir != null)
            {
                string candidateMain = Path.Combine(dir.FullName, "main.py");
                if (File.Exists(candidateMain))
                {
                    _resolvedEnginePath = candidateMain;
                    _isPackagedExe = false;
                    return;
                }
                dir = dir.Parent;
            }
#endif
        }

        /// <summary>Venv'i yalnızca motorun kendi klasöründe/bir üstünde arar; PATH'ten mutlak yol çözer.</summary>
        private static string? ResolvePythonInterpreter(string engineDirectory)
        {
            var dirs = new List<string> { engineDirectory };
            string? parent = Directory.GetParent(engineDirectory)?.FullName;
            if (parent != null) dirs.Add(parent);

            foreach (var d in dirs)
            {
                foreach (var venv in new[] { ".venv", "venv" })
                {
                    string candidate = Path.Combine(d, venv, "Scripts", "python.exe");
                    if (File.Exists(candidate)) return candidate;
                }
            }

            return FindOnPath("python.exe");
        }

        /// <summary>CreateProcess'in "uygulama/çalışma dizini önce" arama sırasını kullanmadan, yalnızca mutlak PATH girdilerine bakar.</summary>
        private static string? FindOnPath(string fileName)
        {
            string? path = Environment.GetEnvironmentVariable("PATH");
            if (string.IsNullOrEmpty(path)) return null;

            foreach (var raw in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                try
                {
                    if (!Path.IsPathRooted(raw)) continue;
                    string candidate = Path.Combine(raw, fileName);
                    if (File.Exists(candidate)) return candidate;
                }
                catch { /* geçersiz PATH girdisi */ }
            }
            return null;
        }

        public static string ComputeSha256(string path)
        {
            using var fs = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }

        /// <summary>Dosyanın ilk baytlarından gerçek türü: "zip", "7z" veya null.</summary>
        public static string? DetectFormat(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                Span<byte> b = stackalloc byte[6];
                int n = fs.Read(b);

                if (n >= 4 && b[0] == (byte)'P' && b[1] == (byte)'K' &&
                    ((b[2] == 3 && b[3] == 4) || (b[2] == 5 && b[3] == 6) || (b[2] == 7 && b[3] == 8)))
                    return "zip";

                if (n >= 6 && b[0] == (byte)'7' && b[1] == (byte)'z' &&
                    b[2] == 0xBC && b[3] == 0xAF && b[4] == 0x27 && b[5] == 0x1C)
                    return "7z";
            }
            catch { /* okunamıyorsa null */ }

            return null;
        }

        private static bool IsSupportedExtension(string path)
        {
            string ext = Path.GetExtension(path);
            return ext.Equals(".zip", StringComparison.OrdinalIgnoreCase) ||
                   ext.Equals(".7z", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Klasörleri alt klasörler dahil gezer (motor klasörde özyineleme yapmadığı için bu iş GUI'de yapılır).
        /// Desteklenmeyen öğeler sessizce yutulmaz, ayrıca döndürülür.
        /// </summary>
        public TargetExpansion ExpandTargets(IEnumerable<string> paths)
        {
            var files = new List<string>();
            var unsupported = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool truncated = false;

            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System // bağlantı döngüleri/yönlendirmeler
            };

            void Add(string file)
            {
                string full = Path.GetFullPath(file);
                if (seen.Contains(full)) return;
                if (files.Count >= MaxFilesPerScan) { truncated = true; return; }
                seen.Add(full);
                files.Add(full);
            }

            foreach (var raw in paths.Where(p => !string.IsNullOrWhiteSpace(p)))
            {
                if (Directory.Exists(raw))
                {
                    try
                    {
                        foreach (var f in Directory.EnumerateFiles(raw, "*", options))
                        {
                            if (IsSupportedExtension(f)) Add(f);
                            if (truncated) break;
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        unsupported.Add(raw);
                    }
                }
                else if (File.Exists(raw))
                {
                    // Uzantısı farklı olsa bile içeriği ZIP olan dosya motora gönderilir (uzantı sahteciliği).
                    if (IsSupportedExtension(raw) || DetectFormat(raw) == "zip") Add(raw);
                    else unsupported.Add(raw);
                }
                else
                {
                    unsupported.Add(raw);
                }
            }

            files.Sort(StringComparer.OrdinalIgnoreCase);
            return new TargetExpansion(files, unsupported, truncated);
        }

        /// <summary>
        /// Her arşiv ayrı süreçte analiz edilir; tek bir hatalı arşiv tüm taramayı düşürmez.
        /// Sonuçlar geldikçe onReport ile (UI iş parçacığında) bildirilir; iptalde o ana kadarki sonuçlar korunur.
        /// </summary>
        public async Task AnalyzeAsync(
            IReadOnlyList<string> files,
            bool safeMode,
            string? vtApiKey,
            Action<ArchiveReport> onReport,
            IProgress<string>? progress,
            CancellationToken cancellationToken)
        {
            if (!IsEngineAvailable)
                throw new FileNotFoundException("Analiz motoru (main.py veya zipanalyzer.exe) bulunamadı.");

            for (int i = 0; i < files.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                string path = files[i];
                progress?.Report($"Analiz ediliyor ({i + 1}/{files.Count}): {TextSanitizer.Sanitize(Path.GetFileName(path))}");

                List<ArchiveReport> batch;
                try
                {
                    batch = await AnalyzeSingleTargetAsync(path, safeMode, vtApiKey, cancellationToken);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    // Fail-closed: analiz edilemeyen arşiv listede "OKUNAMADI" olarak görünür, kaybolmaz.
                    batch = new List<ArchiveReport> { CreateFailureReport(path, ex.Message) };
                }

                string? detected = DetectFormat(path);
                foreach (var report in batch)
                {
                    report.FullPath = path;
                    AddIntegrityWarnings(report, path, detected);
                    onReport(report);
                }
            }
        }

        private static ArchiveReport CreateFailureReport(string path, string error) => new()
        {
            FileName = Path.GetFileName(path),
            FullPath = path,
            Status = "ERROR",
            RiskLevel = "UNKNOWN",
            Error = error,
            Warnings = { "Arşiv analiz edilemedi; bu sonuç 'temiz' anlamına gelmez." }
        };

        private static void AddIntegrityWarnings(ArchiveReport report, string path, string? detected)
        {
            string ext = Path.GetExtension(path).ToLowerInvariant();

            if (detected == null)
            {
                report.Warnings.Add("Dosya başlığı ZIP/7z imzasıyla başlamıyor (SFX, polyglot veya bozuk dosya olabilir).");
            }
            else if (ext != "." + detected)
            {
                report.Warnings.Add($"Dosya uzantısı ({(ext.Length == 0 ? "yok" : ext)}) ile gerçek içerik türü (.{detected}) uyuşmuyor.");
            }
        }

        private static ProcessJob? TryCreateJob()
        {
            try { return new ProcessJob(EngineMemoryLimitBytes); }
            catch { return null; }
        }

        private async Task<List<ArchiveReport>> AnalyzeSingleTargetAsync(
            string targetPath,
            bool safeMode,
            string? vtApiKey,
            CancellationToken userToken)
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(userToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(AnalysisTimeoutSeconds));
            CancellationToken token = timeoutCts.Token;

            string engineDir = Path.GetDirectoryName(_resolvedEnginePath!)!;
            var psi = new ProcessStartInfo
            {
                WorkingDirectory = engineDir,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            if (_isPackagedExe)
            {
                psi.FileName = _resolvedEnginePath!;
            }
            else
            {
                psi.FileName = ResolvePythonInterpreter(engineDir)
                    ?? throw new FileNotFoundException("Python yorumlayıcısı bulunamadı (PATH'te mutlak yol veya .venv gerekli).");
                psi.ArgumentList.Add(_resolvedEnginePath!);
            }

            // Python çıktısının Windows'ta CP1254 yerine UTF-8 olmasını sağla
            psi.Environment["PYTHONIOENCODING"] = "utf-8";
            psi.Environment["PYTHONUTF8"] = "1";

            if (!safeMode)
                psi.ArgumentList.Add("--unsafe-mode");

            if (!string.IsNullOrWhiteSpace(vtApiKey))
                psi.Environment["VT_API_KEY"] = vtApiKey.Trim();

            // Tam (mutlak) yol olduğu için '-' ile başlayıp argüman gibi yorumlanamaz
            psi.ArgumentList.Add(Path.GetFullPath(targetPath));

            using var job = TryCreateJob();
            using var process = new Process { StartInfo = psi };

            try
            {
                process.Start();
                job?.TryAssign(process);

                using var registration = token.Register(() =>
                {
                    try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
                    catch { }
                });

                Task<string> stdOutTask = process.StandardOutput.ReadToEndAsync(token);
                Task<string> stdErrTask = process.StandardError.ReadToEndAsync(token);

                await process.WaitForExitAsync(token);

                string stdOut = await stdOutTask;
                string stdErr = await stdErrTask;

                return ParseReports(stdOut, stdErr, process.ExitCode);
            }
            catch (OperationCanceledException) when (!userToken.IsCancellationRequested)
            {
                throw new TimeoutException($"Analiz {AnalysisTimeoutSeconds} sn içinde bitmedi ve sonlandırıldı (zip bombası / aşırı kaynak kullanımı olabilir).");
            }
        }

        private static List<ArchiveReport> ParseReports(string stdOut, string stdErr, int exitCode)
        {
            int start = string.IsNullOrWhiteSpace(stdOut) ? -1 : stdOut.IndexOfAny(new[] { '{', '[' });
            if (start < 0)
            {
                throw new InvalidOperationException(
                    $"Analiz motorundan geçerli çıktı alınamadı (Çıkış Kodu: {exitCode}). {Truncate(stdErr, 800)}");
            }

            string json = stdOut.Substring(start).Trim();
            List<ArchiveReport>? reports;

            try
            {
                reports = json.StartsWith('[')
                    ? JsonSerializer.Deserialize<List<ArchiveReport>>(json, JsonOptions)
                    : JsonSerializer.Deserialize<ArchiveReport>(json, JsonOptions) is { } single
                        ? new List<ArchiveReport> { single }
                        : null;
            }
            catch (JsonException ex)
            {
                throw new InvalidOperationException($"Motor çıktısı JSON olarak ayrıştırılamadı: {ex.Message}");
            }

            if (reports == null || reports.Count == 0)
                throw new InvalidOperationException("Analiz motoru boş rapor döndürdü.");

            return reports;
        }

        private static string Truncate(string text, int max)
        {
            string s = TextSanitizer.Sanitize(text).Trim();
            return s.Length <= max ? s : s.Substring(0, max) + "…";
        }
    }
}
