using System;
using System.Windows;

namespace GuvenliArsivGUI
{
    public partial class App : Application
    {
        public App()
        {
            DispatcherUnhandledException += (s, e) =>
            {
                MessageBox.Show($"Başlatma Hatası:\n{e.Exception.Message}\n\nDetay:\n{e.Exception.InnerException?.Message}",
                    "Kritik Hata", MessageBoxButton.OK, MessageBoxImage.Error);
                e.Handled = true;
                Shutdown();
            };

            AppDomain.CurrentDomain.UnhandledException += (s, e) =>
            {
                if (e.ExceptionObject is Exception ex)
                {
                    MessageBox.Show($"Sistem Hatası:\n{ex.Message}\n\nDetay:\n{ex.InnerException?.Message}",
                        "Kritik Hata", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            };
        }
    }
}