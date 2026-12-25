using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using GuvenliArsivGUI.Models;
using GuvenliArsivGUI.Services;

namespace GuvenliArsivGUI.ViewModels
{
    public class MainViewModel : ViewModelBase
    {
        private readonly ZipAnalyzerService _analyzerService;
        private readonly AppSettingsService _settingsService;
        private readonly IDialogService _dialogs;
        private readonly ReportExportService _exporter;
        private CancellationTokenSource? _cts;

        private bool _isBusy;
        private bool _safeMode = true;
        private string _vtApiKey = string.Empty;
        private string _statusMessage = "Analiz için arşiv veya klasör seçin ya da pencereye sürükleyip bırakın.";
        private ArchiveReport? _selectedReport;

        public ObservableCollection<ArchiveReport> Reports { get; } = new();

        public RelayCommand SelectFilesCommand { get; }
        public RelayCommand SelectFolderCommand { get; }
        public RelayCommand SelectEngineCommand { get; }
        public RelayCommand CancelAnalysisCommand { get; }
        public RelayCommand ExportJsonCommand { get; }
        public RelayCommand ExportCsvCommand { get; }
        public RelayCommand ClearReportsCommand { get; }

        public MainViewModel() : this(new WpfDialogService(), new ReportExportService()) { }

        public MainViewModel(IDialogService dialogs, ReportExportService exporter)
        {
            _dialogs = dialogs;
            _exporter = exporter;
            _settingsService = new AppSettingsService();
            var settings = _settingsService.Load();

            _analyzerService = new ZipAnalyzerService(settings.CustomEnginePath, settings.CustomEngineSha256);
            _safeMode = settings.SafeMode;
            _vtApiKey = settings.VtApiKeyPlain ?? string.Empty;

            SelectFilesCommand = new RelayCommand(_ => SelectFiles(), _ => !IsBusy);
            SelectFolderCommand = new RelayCommand(_ => SelectFolder(), _ => !IsBusy);
            SelectEngineCommand = new RelayCommand(_ => SelectEngine(), _ => !IsBusy);
            CancelAnalysisCommand = new RelayCommand(_ => CancelAnalysis(), _ => IsBusy);
            ExportJsonCommand = new RelayCommand(_ => ExportJson(), _ => !IsBusy && Reports.Count > 0);
            ExportCsvCommand = new RelayCommand(_ => ExportCsv(), _ => !IsBusy && Reports.Count > 0);
            ClearReportsCommand = new RelayCommand(_ => ClearReports(), _ => !IsBusy && Reports.Count > 0);

            if (!_analyzerService.IsEngineAvailable)
            {
                StatusMessage = "Uyarı: Analiz motoru bulunamadı. Üst çubuktan '⚙ Motor Seç' ile main.py veya zipanalyzer.exe seçin."
                    + (_analyzerService.EngineWarning != null ? " " + _analyzerService.EngineWarning : "");
            }
            else if (_analyzerService.EngineWarning != null)
            {
                StatusMessage = _analyzerService.EngineWarning;
            }
        }

        public bool IsBusy
        {
            get => _isBusy;
            set
            {
                if (SetProperty(ref _isBusy, value))
                {
                    OnPropertyChanged(nameof(IsNotBusy));
                    RefreshCommands();
                }
            }
        }

        /// <summary>CheckBox/PasswordBox IsEnabled için gerçek bool (önceden Visibility dönüştürücüsüne bağlıydı).</summary>
        public bool IsNotBusy => !IsBusy;

        public bool SafeMode
        {
            get => _safeMode;
            set
            {
                if (SetProperty(ref _safeMode, value))
                    SaveCurrentSettings();
            }
        }

        /// <summary>Her tuş vuruşunda diske yazılmaz; analiz başında ve kapanışta DPAPI ile şifreli kaydedilir.</summary>
        public string VtApiKey
        {
            get => _vtApiKey;
            set => SetProperty(ref _vtApiKey, value);
        }

        public string ActiveEngineText => _analyzerService.ActiveEngineDescription;

        public string StatusMessage
        {
            get => _statusMessage;
            set => SetProperty(ref _statusMessage, value);
        }

        public ArchiveReport? SelectedReport
        {
            get => _selectedReport;
            set
            {
                if (SetProperty(ref _selectedReport, value))
                {
                    OnPropertyChanged(nameof(HasSelectedReport));
                    OnPropertyChanged(nameof(DetailHeader));
                    OnPropertyChanged(nameof(DetailStats));
                    OnPropertyChanged(nameof(DetailPath));
                    OnPropertyChanged(nameof(SelectedScoreCard));
                    OnPropertyChanged(nameof(SelectedTimeCard));
                    OnPropertyChanged(nameof(SelectedRatioCard));
                    OnPropertyChanged(nameof(SelectedFilesCard));
                    OnPropertyChanged(nameof(SelectedWarnings));
                    OnPropertyChanged(nameof(SelectedCoverageNotes));
                    OnPropertyChanged(nameof(HasCoverageNotes));
                    OnPropertyChanged(nameof(SelectedYaraMatches));
                    OnPropertyChanged(nameof(HasYaraMatches));
                    OnPropertyChanged(nameof(TechnicalFindingsText));
                }
            }
        }

        public bool HasSelectedReport => SelectedReport != null;

        public string DetailHeader => SelectedReport == null
            ? string.Empty
            : $"{SelectedReport.DisplayName}  [{SelectedReport.RiskLevelTr}]";

        public string DetailPath => SelectedReport?.DisplayPath ?? string.Empty;

        public string DetailStats => SelectedReport == null
            ? string.Empty
            : $"Sıkıştırılmış: {FormatBytes(SelectedReport.CompressedSize)}  |  Açılmış: {FormatBytes(SelectedReport.UncompressedSize)}  |  Durum: {SelectedReport.Status}";

        // Analiz edilemeyen arşivde "0 / 100" güvenli görünmesin diye skor gösterilmez.
        public string SelectedScoreCard => SelectedReport == null ? "-"
            : SelectedReport.IsAnalyzed ? $"{SelectedReport.RiskScore} / 100" : "—";
        public string SelectedTimeCard => SelectedReport == null ? "-" : $"{SelectedReport.AnalysisTimeMs:F1} ms";
        public string SelectedRatioCard => SelectedReport == null ? "-" : SelectedReport.CompressionRatioDisplay;
        public string SelectedFilesCard => SelectedReport == null ? "-" : $"{SelectedReport.TotalFiles} öğe";

        public IEnumerable<string> SelectedWarnings
        {
            get
            {
                if (SelectedReport == null) return Enumerable.Empty<string>();
                return SelectedReport.Warnings.Count > 0
                    ? SelectedReport.Warnings.Select(TextSanitizer.Sanitize).ToList()
                    : new[] { "Motor herhangi bir uyarı üretmedi." };
            }
        }

        public IEnumerable<string> SelectedCoverageNotes => BuildCoverageNotes(SelectedReport);

        public bool HasCoverageNotes => BuildCoverageNotes(SelectedReport).Count > 0;
        public IEnumerable<YaraMatchInfo> SelectedYaraMatches =>
        SelectedReport?.ThreatIntel?.YaraScan?.Matches ?? Enumerable.Empty<YaraMatchInfo>();

        public bool HasYaraMatches => SelectedYaraMatches.Any();

        /// <summary>
        /// "Temiz" görünümü yanıltıcı olabilecek durumlar: taranmayan, atlanan, okunamayan veya
        /// çalışmayan katmanlar açıkça listelenir.
        /// </summary>
        private static List<string> BuildCoverageNotes(ArchiveReport? r)
        {
            var notes = new List<string>();
            if (r == null) return notes;

            if (!r.IsAnalyzed)
            {
                notes.Add("Arşiv analiz edilemedi. Bu sonucu 'temiz' olarak yorumlamayın; dosyayı şüpheli kabul edip izole ortamda inceleyin.");
            }
            else
            {
                var ti = r.ThreatIntel;
                if (ti == null)
                {
                    notes.Add("Bu arşivde YARA, VirusTotal ve içerik hash katmanları çalışmadı (ör. 7z biçimi). Sonuç yalnızca başlık (metadata) kontrollerine dayanır.");
                }
                else
                {
                    var yara = ti.YaraScan;
                    if (yara == null || yara.Status != "OK")
                        notes.Add($"YARA taraması yapılamadı ({yara?.Status ?? "YOK"}): {TextSanitizer.Sanitize(yara?.Error)}".TrimEnd(' ', ':'));

                    if (yara != null && yara.SkippedSafeMode.Count > 0)
                        notes.Add($"{yara.SkippedSafeMode.Count} dosya YARA taramasının dışında kaldı (boyut sınırı veya şüpheli sıkıştırma); içerikleri taranmadı.");

                    var vt = ti.ArchiveVt;
                    if (vt == null || vt.Status == "SKIPPED")
                        notes.Add("VirusTotal sorgulanmadı (API anahtarı girilmedi).");
                    else if (vt.Status == "ERROR")
                        notes.Add("VirusTotal sorgusu başarısız: " + vt.Summary);
                    else if (vt.Status == "NOT_FOUND")
                        notes.Add("Arşiv VirusTotal'da kayıtlı değil; bu 'temiz' anlamına gelmez.");

                    int unhashed = r.TotalFiles - r.FileHashes.Count;
                    if (unhashed > 0)
                        notes.Add($"{unhashed} dosyanın içerik özeti hesaplanmadı (yüksek oranlı, şifreli, çok büyük veya okunamayan).");
                }

                if (r.EncryptedFiles.Count > 0)
                    notes.Add("Şifreli girişlerin içeriği okunamadı; içerik taranmadı.");
            }

            AddNestedNotes(notes, r.NestedArchiveReports);
            return notes;
        }

        private static void AddNestedNotes(List<string> notes, IEnumerable<ArchiveReport> nested)
        {
            foreach (var n in nested)
            {
                if (!string.Equals(n.Status, "OK", StringComparison.OrdinalIgnoreCase))
                    notes.Add($"İç arşiv analiz edilemedi/atlandı: {n.DisplayName} ({n.Status}) {TextSanitizer.Sanitize(n.Error)}".TrimEnd());
                AddNestedNotes(notes, n.NestedArchiveReports);
            }
        }

        public string TechnicalFindingsText
        {
            get
            {
                if (SelectedReport == null) return string.Empty;
                var r = SelectedReport;
                var sb = new StringBuilder();

                if (!string.IsNullOrWhiteSpace(r.Error))
                    sb.AppendLine($"[HATA] {TextSanitizer.Sanitize(r.Error)}\n");

                if (r.ThreatIntel != null)
                {
                    var ti = r.ThreatIntel;
                    sb.AppendLine($"• Güvenli Mod: {(ti.SafeMode ? "Aktif" : "Kapalı")}");
                    if (!string.IsNullOrWhiteSpace(ti.ArchiveSha256))
                        sb.AppendLine($"• Arşiv SHA-256: {ti.ArchiveSha256}");

                    if (ti.YaraScan != null)
                    {
                        sb.AppendLine($"• YARA Taraması ({ti.YaraScan.Status}): {ti.YaraMatchCount} eşleşme");
                        foreach (var m in ti.YaraScan.Matches)
                            sb.AppendLine($"   - [{TextSanitizer.Sanitize(m.Severity)}] {TextSanitizer.Sanitize(m.Rule)} -> {TextSanitizer.Sanitize(m.FileName)} ({TextSanitizer.Sanitize(m.Description)})");
                        if (ti.YaraScan.SkippedSafeMode.Count > 0)
                            AppendList(sb, "YARA'dan Muaf Tutulan (Taranmayan) Dosyalar", ti.YaraScan.SkippedSafeMode);
                    }

                    if (ti.ArchiveVt != null)
                        sb.AppendLine($"• VirusTotal (arşiv): {ti.ArchiveVt.Summary}");

                    foreach (var inner in ti.InnerVtResults)
                        sb.AppendLine($"   - VT iç dosya {TextSanitizer.Sanitize(inner.FileName)}: {inner.VtResult?.Summary ?? "-"}");

                    sb.AppendLine();
                }

                if (r.FileTypes.Count > 0)
                    sb.AppendLine("• Dosya Türleri: " + string.Join(", ", r.FileTypes.Select(kv => $"{TextSanitizer.Sanitize(kv.Key)} ({kv.Value})")));

                AppendList(sb, "Şüpheli Yollar (Zip Slip)", r.SuspiciousPaths);
                AppendList(sb, "Çift Uzantılı Dosyalar", r.DoubleExtensionFiles);
                AppendList(sb, "Şüpheli Uzantılı Dosyalar", r.SuspiciousFiles);
                AppendList(sb, "Uzantısı Gizlenmiş Dosyalar", r.DisguisedFiles);
                AppendList(sb, "Yüksek Sıkıştırma Oranlı Dosyalar", r.HighRatioFiles);
                AppendList(sb, "Çakışan Kayıtlar (Overlap Bomb)", r.OverlappingEntries);
                AppendList(sb, "Şifreli Dosyalar", r.EncryptedFiles);
                AppendList(sb, "Sembolik Bağlantılar", r.SymlinkFiles);
                AppendList(sb, "İç İçe Arşivler", r.NestedArchives);

                if (r.NestedArchiveReports.Count > 0)
                {
                    sb.AppendLine("• İç Arşiv Analizleri:");
                    AppendNested(sb, r.NestedArchiveReports, 1);
                }

                if (r.FileHashes.Count > 0)
                {
                    sb.AppendLine("• İçerik SHA-256 Özetleri:");
                    foreach (var fh in r.FileHashes)
                        sb.AppendLine($"  - {TextSanitizer.Sanitize(fh.Name)} ({FormatBytes(fh.Size)}): {fh.Sha256}");
                }

                return sb.Length > 0 ? sb.ToString().TrimEnd() : "Ek teknik bulgu tespit edilmedi.";
            }
        }

        private static void AppendList(StringBuilder sb, string title, IEnumerable<string> items)
        {
            var list = items.Select(TextSanitizer.Sanitize).ToList();
            if (list.Count == 0) return;
            sb.AppendLine($"• {title}:");
            foreach (var item in list) sb.AppendLine($"  - {item}");
        }

        private static void AppendNested(StringBuilder sb, IEnumerable<ArchiveReport> reports, int depth)
        {
            string indent = new string(' ', depth * 2);
            foreach (var n in reports)
            {
                string detail = string.IsNullOrWhiteSpace(n.Error) ? "" : $" — {TextSanitizer.Sanitize(n.Error)}";
                sb.AppendLine($"{indent}- {n.DisplayName}: {n.Status} / {n.RiskLevel}{detail}");
                foreach (var w in n.Warnings)
                    sb.AppendLine($"{indent}    · {TextSanitizer.Sanitize(w)}");
                AppendNested(sb, n.NestedArchiveReports, depth + 1);
            }
        }

        private void SelectEngine()
        {
            string? file = _dialogs.OpenEngineFile();
            if (file == null) return;

            // Seçilen dosya bu uygulama tarafından çalıştırılacağı için açık kullanıcı onayı istenir.
            bool ok = _dialogs.Confirm(
                "Analiz Motorunu Onayla",
                "Seçilen dosya, arşivleri analiz etmek için bu uygulama tarafından ÇALIŞTIRILACAK:\n\n" +
                file +
                "\n\nYalnızca güvendiğiniz bir motor dosyasını seçin. Dosya içeriği değişirse bir sonraki açılışta yeniden onay istenir.\n\nDevam edilsin mi?");
            if (!ok) return;

            if (_analyzerService.SetCustomEngine(file))
            {
                OnPropertyChanged(nameof(ActiveEngineText));
                SaveCurrentSettings();
                StatusMessage = $"Motor güncellendi: {ActiveEngineText}";
            }
            else
            {
                _dialogs.ShowError("Geçersiz Motor", _analyzerService.EngineWarning ?? "Motor ayarlanamadı.");
            }
        }

        private async void SelectFiles()
        {
            var files = _dialogs.OpenArchiveFiles();
            if (files is { Length: > 0 })
                await RunAnalysisAsync(files);
        }

        private async void SelectFolder()
        {
            string? folder = _dialogs.OpenFolder();
            if (!string.IsNullOrWhiteSpace(folder))
                await RunAnalysisAsync(new[] { folder });
        }

        public async Task HandleDroppedPathsAsync(string[] droppedPaths)
        {
            if (droppedPaths == null || droppedPaths.Length == 0) return;

            if (IsBusy)
            {
                StatusMessage = "Analiz sürüyor; bırakılan öğeler yok sayıldı.";
                return;
            }

            await RunAnalysisAsync(droppedPaths);
        }

        private void CancelAnalysis()
        {
            if (_cts != null && !_cts.IsCancellationRequested)
            {
                StatusMessage = "Analiz iptal ediliyor...";
                _cts.Cancel();
            }
        }

        private async Task RunAnalysisAsync(IEnumerable<string> targetPaths)
        {
            if (!_analyzerService.IsEngineAvailable)
            {
                _dialogs.ShowWarning(
                    "Motor Bulunamadı",
                    "Analiz motoru (main.py veya zipanalyzer.exe) bulunamadı.\nÜst çubuktaki '⚙ Motor Seç' ile motor konumunu seçin.");
                return;
            }

            IsBusy = true;
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            TargetExpansion? expansion = null;

            try
            {
                SaveCurrentSettings(); // VT anahtarı burada (DPAPI ile) kaydedilir
                StatusMessage = "Hedefler hazırlanıyor...";

                var pathList = targetPaths.ToList();
                expansion = await Task.Run(() => _analyzerService.ExpandTargets(pathList), token);

                if (expansion.Files.Count == 0)
                {
                    StatusMessage = expansion.Unsupported.Count > 0
                        ? $"Analiz edilecek ZIP/7z bulunamadı ({expansion.Unsupported.Count} öğe desteklenmiyor)."
                        : "Seçilen konumda analiz edilecek ZIP/7z bulunamadı.";
                    return;
                }

                var progress = new Progress<string>(message => StatusMessage = message);

                await _analyzerService.AnalyzeAsync(
                    expansion.Files,
                    SafeMode,
                    VtApiKey,
                    MergeReport,   // sonuçlar geldikçe listeye eklenir; iptalde kısmi sonuçlar kaybolmaz
                    progress,
                    token);

                StatusMessage = BuildSummaryMessage(expansion);
            }
            catch (OperationCanceledException)
            {
                StatusMessage = $"Analiz kullanıcı tarafından iptal edildi. Şu ana kadar {Reports.Count} arşiv listeleniyor.";
            }
            catch (Exception ex)
            {
                StatusMessage = "Analiz sırasında hata oluştu.";
                _dialogs.ShowError("Analiz Hatası", TextSanitizer.Sanitize(ex.Message));
            }
            finally
            {
                _cts?.Dispose();
                _cts = null;
                IsBusy = false;
            }
        }

        /// <summary>Rapor kimliği dosya adı değil tam yoldur; farklı klasörlerdeki aynı adlı arşivler ezilmez.</summary>
        private void MergeReport(ArchiveReport report)
        {
            string key = report.FullPath ?? report.FileName;
            var existing = Reports.FirstOrDefault(r =>
                string.Equals(r.FullPath ?? r.FileName, key, StringComparison.OrdinalIgnoreCase));

            bool wasSelected = existing != null && ReferenceEquals(existing, SelectedReport);
            if (existing != null) Reports.Remove(existing);

            Reports.Add(report);

            if (wasSelected || SelectedReport == null)
                SelectedReport = report;

            RefreshCommands();
        }

        private string BuildSummaryMessage(TargetExpansion expansion)
        {
            int high = Reports.Count(r => r.RiskLevel == "HIGH");
            int failed = Reports.Count(r => !r.IsAnalyzed);
            var msg = new StringBuilder($"Analiz tamamlandı. {Reports.Count} arşiv listeleniyor ({high} yüksek riskli, {failed} analiz edilemedi).");

            if (expansion.Unsupported.Count > 0)
                msg.Append($" {expansion.Unsupported.Count} öğe desteklenmediği için atlandı.");
            if (expansion.Truncated)
                msg.Append($" Üst sınır ({ZipAnalyzerService.MaxFilesPerScan}) nedeniyle klasör taraması kısaltıldı.");

            return msg.ToString();
        }

        private void ClearReports()
        {
            Reports.Clear();
            SelectedReport = null;
            StatusMessage = "Liste temizlendi.";
            RefreshCommands();
        }

        private async void ExportJson()
        {
            string? file = _dialogs.SaveReportFile(
                $"arsiv_analiz_raporu_{DateTime.Now:yyyyMMdd_HHmm}.json",
                "JSON Dosyası (*.json)|*.json");
            if (file == null) return;

            try
            {
                await _exporter.ExportToJsonAsync(file, Reports.ToList());
                StatusMessage = $"JSON raporu kaydedildi: {Path.GetFileName(file)}";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _dialogs.ShowError("Dışa Aktarma Hatası", ex.Message);
            }
        }

        private async void ExportCsv()
        {
            string? file = _dialogs.SaveReportFile(
                $"arsiv_analiz_raporu_{DateTime.Now:yyyyMMdd_HHmm}.csv",
                "CSV Dosyası (*.csv)|*.csv");
            if (file == null) return;

            try
            {
                await _exporter.ExportToCsvAsync(file, Reports.ToList());
                StatusMessage = $"CSV raporu kaydedildi: {Path.GetFileName(file)}";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _dialogs.ShowError("Dışa Aktarma Hatası", ex.Message);
            }
        }

        /// <summary>Pencere kapanırken: çalışan analizi (ve motor sürecini) sonlandır, ayarları kaydet.</summary>
        public void Shutdown()
        {
            try { _cts?.Cancel(); } catch { }
            SaveCurrentSettings();
        }

        private void SaveCurrentSettings()
        {
            _settingsService.Save(new AppSettings
            {
                CustomEnginePath = _analyzerService.CustomEnginePath,
                CustomEngineSha256 = _analyzerService.CustomEngineSha256,
                SafeMode = _safeMode,
                VtApiKeyPlain = _vtApiKey
            });
        }

        private void RefreshCommands()
        {
            SelectFilesCommand.RaiseCanExecuteChanged();
            SelectFolderCommand.RaiseCanExecuteChanged();
            SelectEngineCommand.RaiseCanExecuteChanged();
            CancelAnalysisCommand.RaiseCanExecuteChanged();
            ExportJsonCommand.RaiseCanExecuteChanged();
            ExportCsvCommand.RaiseCanExecuteChanged();
            ClearReportsCommand.RaiseCanExecuteChanged();
        }

        private static string FormatBytes(long bytes)
        {
            if (bytes <= 0) return "0 B";
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            int order = 0;
            double len = bytes;
            while (len >= 1024 && order < units.Length - 1)
            {
                order++;
                len /= 1024;
            }
            return $"{len:0.##} {units[order]}";
        }
    }
}
