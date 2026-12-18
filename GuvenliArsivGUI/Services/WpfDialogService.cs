using System.Windows;
using Microsoft.Win32;

namespace GuvenliArsivGUI.Services
{
    public class WpfDialogService : IDialogService
    {
        public string[]? OpenArchiveFiles()
        {
            var dialog = new OpenFileDialog
            {
                // Motor yalnızca ZIP ve 7z destekler; desteklenmeyen türler artık süzgeçte sunulmuyor.
                Filter = "Desteklenen Arşivler (*.zip;*.7z)|*.zip;*.7z|Tüm Dosyalar (*.*)|*.*",
                Title = "Analiz Edilecek Arşiv Dosyalarını Seçin",
                Multiselect = true
            };
            return dialog.ShowDialog() == true ? dialog.FileNames : null;
        }

        public string? OpenFolder()
        {
            var dialog = new OpenFolderDialog
            {
                Title = "Taranacak Klasörü Seçin (alt klasörler dahil)"
            };
            return dialog.ShowDialog() == true ? dialog.FolderName : null;
        }

        public string? SaveReportFile(string defaultFileName, string filter)
        {
            var dialog = new SaveFileDialog
            {
                FileName = defaultFileName,
                Filter = filter,
                Title = "Analiz Raporunu Kaydet"
            };
            return dialog.ShowDialog() == true ? dialog.FileName : null;
        }

        public string? OpenEngineFile()
        {
            var dialog = new OpenFileDialog
            {
                Filter = "Analiz Motoru (main.py; *.exe)|main.py;*.exe|Python Betiği (*.py)|*.py|Çalıştırılabilir Dosya (*.exe)|*.exe",
                Title = "Analiz Motorunu Seçin (main.py veya zipanalyzer.exe)"
            };
            return dialog.ShowDialog() == true ? dialog.FileName : null;
        }

        public bool Confirm(string title, string message) =>
            MessageBox.Show(message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
                == MessageBoxResult.Yes;

        public void ShowError(string title, string message) =>
            MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Error);

        public void ShowWarning(string title, string message) =>
            MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Warning);

        public void ShowInfo(string title, string message) =>
            MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Information);
    }
}
