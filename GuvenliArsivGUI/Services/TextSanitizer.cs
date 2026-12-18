using System.Globalization;
using System.Text;

namespace GuvenliArsivGUI.Services
{
    /// <summary>
    /// Arşiv içindeki adlar saldırgan kontrollüdür. Kontrol karakterleri ve bidi/sıfır genişlikli
    /// (Unicode "Format") karakterler (ör. U+202E RLO ile "fatura‮fdp.exe" sahteciliği) arayüzde
    /// \uXXXX olarak görünür hale getirilir.
    /// </summary>
    public static class TextSanitizer
    {
        public static string Sanitize(string? value)
        {
            if (string.IsNullOrEmpty(value)) return string.Empty;

            StringBuilder? sb = null;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (IsDangerous(c))
                {
                    sb ??= new StringBuilder(value.Length + 8).Append(value, 0, i);
                    sb.Append("\\u").Append(((int)c).ToString("X4"));
                }
                else
                {
                    sb?.Append(c);
                }
            }
            return sb?.ToString() ?? value;
        }

        private static bool IsDangerous(char c) =>
            char.IsControl(c) ||
            CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format;
    }
}
