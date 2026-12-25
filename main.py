import argparse
import json
import sys
from pathlib import Path

from zip_analyzer.analyzer import analyze_zip
from zip_analyzer.sevenzip import analyze_7z


def print_summary(report):
    print(f"Dosya: {report['file_name']}")
    print(f"Durum: {report['status']}")
    print(f"Risk seviyesi: {report['risk_level']}")
    print(f"Risk skoru: {report.get('risk_score', 0)}/100")
    print(f"Analiz süresi: {report.get('analysis_time_ms', 0)} ms")
    print(f"Dosya sayısı: {report['total_files']}")
    print(f"Açılmış boyut: {report['uncompressed_size']} bayt")
    print(f"Sıkıştırılmış boyut: {report['compressed_size']} bayt")
    print(f"Sıkıştırma oranı: {report['compression_ratio']:.2f}")

    threat = report.get("threat_intel")
    if threat:
        mod_text = "Aktif (Zero-Extraction)" if threat.get("safe_mode") else "Kapalı (Gelişmiş Mod)"
        print(f"\nTehdit İstihbaratı:")
        print(f"  Güvenli Mod: {mod_text}")
        print(f"  Arşiv SHA-256: {threat.get('archive_sha256')}")
        print(f"  YARA Eşleşmesi: {threat.get('yara_match_count', 0)}")
        for match in threat.get("yara_scan", {}).get("matches", []):
            print(
                f"    -> [{match.get('severity', 'MEDIUM')}] "
                f"{match.get('rule', '')} ({match.get('file_name', '')}): "
                f"{match.get('description', '')}"
            )
        vt_status = threat.get("archive_vt", {}).get("status", "SKIPPED")
        print(f"  VirusTotal Durumu: {vt_status} (Zararlı: {threat.get('vt_malicious_count', 0)})")

    print("\nDosya türleri:")
    if report["file_types"]:
        for extension, count in report["file_types"].items():
            print(f"  {extension}: {count}")
    else:
        print("  Dosya türü bulunamadı.")

    print(f"\nİç içe arşiv sayısı: {len(report['nested_archives'])}")
    print(f"Şüpheli yol sayısı: {len(report['suspicious_paths'])}")
    print(f"Şifreli dosya sayısı: {len(report['encrypted_files'])}")
    print(f"Sembolik bağlantı sayısı: {len(report['symlink_files'])}")
    print(f"Şüpheli uzantılı dosya sayısı: {len(report['suspicious_files'])}")
    print(
        "Çift uzantılı dosya sayısı: "
        f"{len(report['double_extension_files'])}"
    )
    print(f"Yüksek oranlı dosya sayısı: {len(report['high_ratio_files'])}")
    print(f"Çakışan giriş sayısı: {len(report['overlapping_entries'])}")
    print(f"Gizlenmiş çalıştırılabilir sayısı: {len(report['disguised_files'])}")
    print(f"Hash'lenen dosya sayısı: {len(report['file_hashes'])}")

    if report["nested_archive_reports"]:
        print("\nİç ZIP analizleri:")
        for nested in report["nested_archive_reports"]:
            print(
                f"  {nested['file_name']}: "
                f"{nested['status']} / {nested['risk_level']}"
            )

            if nested.get("error"):
                print(f"    Hata: {nested['error']}")

    print("\nUyarılar:")
    if report["warnings"]:
        for warning in report["warnings"]:
            print(f"  - {warning}")
    else:
        print("  Uyarı yok.")

    if report["error"]:
        print(f"\nHata: {report['error']}")


def analyze_file(path, safe_mode=True, vt_api_key=None):
    """Uzantıya göre doğru analizciyi seçer."""
    if Path(path).suffix.lower() == ".7z":
        return analyze_7z(path)
    return analyze_zip(path, safe_mode=safe_mode, vt_api_key=vt_api_key)


def analyze_path(target, safe_mode=True, vt_api_key=None):
    """Bir arşiv dosyasını veya klasördeki ZIP/7z dosyalarını analiz eder."""
    path = Path(target)

    if path.is_file():
        return [analyze_file(path, safe_mode=safe_mode, vt_api_key=vt_api_key)]

    if path.is_dir():
        archives = sorted(
            item for item in path.iterdir()
            if item.is_file() and item.suffix.lower() in (".zip", ".7z")
        )
        return [
            analyze_file(item, safe_mode=safe_mode, vt_api_key=vt_api_key)
            for item in archives
        ]

    return [{
        "file_name": path.name,
        "status": "ERROR",
        "risk_level": "UNKNOWN",
        "total_files": 0,
        "compressed_size": 0,
        "uncompressed_size": 0,
        "compression_ratio": 0,
        "file_types": {},
        "nested_archives": [],
        "nested_archive_reports": [],
        "suspicious_paths": [],
        "encrypted_files": [],
        "symlink_files": [],
        "suspicious_files": [],
        "double_extension_files": [],
        "high_ratio_files": [],
        "overlapping_entries": [],
        "disguised_files": [],
        "file_hashes": [],
        "warnings": [],
        "error": "Dosya veya klasör bulunamadı.",
    }]


def main():
    parser = argparse.ArgumentParser(
        description="ZIP ve 7z arşivlerini çıkartmadan analiz eder."
    )

    parser.add_argument(
        "path",
        help="Analiz edilecek arşiv dosyası veya arşivleri içeren klasör",
    )

    parser.add_argument(
        "--output", "-o",
        help="JSON raporunun kaydedileceği dosya",
    )

    parser.add_argument(
        "--pretty",
        action="store_true",
        help="JSON çıktısını okunabilir biçimde göster",
    )

    parser.add_argument(
        "--summary",
        action="store_true",
        help="Kısa analiz özeti göster",
    )

    parser.add_argument(
        "--vt-key",
        default=None,
        help="VirusTotal API v3 anahtarı (veya VT_API_KEY ortam değişkeni)",
    )

    parser.add_argument(
        "--unsafe-mode",
        action="store_true",
        help="Güvenli Mod korumasını devre dışı bırakır (gelişmiş analiz)",
    )

    args = parser.parse_args()
    safe_mode = not args.unsafe_mode
    reports = analyze_path(args.path, safe_mode=safe_mode, vt_api_key=args.vt_key)
    is_directory = Path(args.path).is_dir()

    if args.summary:
        for index, report in enumerate(reports):
            if index:
                print("\n" + "-" * 40 + "\n")

            print_summary(report)

        counts = {}

        for report in reports:
            level = report["risk_level"]
            counts[level] = counts.get(level, 0) + 1

        print("\n===== TOPLU ANALİZ ÖZETİ =====")
        print(f"Toplam arşiv: {len(reports)}")

        for level in ("HIGH", "MEDIUM", "LOW", "UNKNOWN"):
            if counts.get(level):
                print(f"{level}: {counts[level]}")

    else:
        output_data = reports if is_directory else reports[0]

        json_output = json.dumps(
            output_data,
            ensure_ascii=False,
            indent=2 if args.pretty or args.output else None,
        )

        if not args.output:
            print(json_output)

    if args.output:
        try:
            output_path = Path(args.output)
            output_data = reports if is_directory else reports[0]

            output_path.write_text(
                json.dumps(
                    output_data,
                    ensure_ascii=False,
                    indent=2,
                ) + "\n",
                encoding="utf-8",
            )

            print(f"Rapor kaydedildi: {output_path}")

        except OSError as error:
            print(
                f"Rapor dosyası kaydedilemedi: {error}",
                file=sys.stderr,
            )
            return 2

    return 0 if all(
        report["status"] == "OK" for report in reports
    ) else 1


if __name__ == "__main__":
    sys.exit(main())