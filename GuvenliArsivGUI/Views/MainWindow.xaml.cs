using System.ComponentModel;
using System.Windows;
using GuvenliArsivGUI.ViewModels;

namespace GuvenliArsivGUI.Views
{
    public partial class MainWindow : Window
    {
        private readonly MainViewModel _viewModel;

        public MainWindow()
        {
            InitializeComponent();
            _viewModel = new MainViewModel();
            DataContext = _viewModel;
        }

        private void Window_Loaded(object sender, RoutedEventArgs e)
        {
            // PasswordBox.Password bağlanamaz; başlangıç değeri elle aktarılır.
            VtKeyBox.Password = _viewModel.VtApiKey;
        }

        private void VtKeyBox_PasswordChanged(object sender, RoutedEventArgs e)
        {
            _viewModel.VtApiKey = VtKeyBox.Password;
        }

        private void Window_Closing(object? sender, CancelEventArgs e)
        {
            _viewModel.Shutdown();
        }

        private void Window_DragOver(object sender, DragEventArgs e)
        {
            e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop)
                ? DragDropEffects.Copy
                : DragDropEffects.None;
            e.Handled = true;
        }

        private async void Window_Drop(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop) &&
                e.Data.GetData(DataFormats.FileDrop) is string[] droppedPaths)
            {
                await _viewModel.HandleDroppedPathsAsync(droppedPaths);
            }
        }
    }
}
