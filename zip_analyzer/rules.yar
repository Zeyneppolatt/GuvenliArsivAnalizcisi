rule EICAR_Test_Dosyasi {
    meta:
        description = "Standart EICAR Antivirus Test Imzasi"
        severity = "High"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Gizli_Calistirilabilir_Dosya_MZ {
    meta:
        description = "Windows PE/EXE basligi (MZ) tespit edildi"
        severity = "High"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule Supheli_Betik_Komutlari {
    meta:
        description = "Supheli PowerShell veya sistem komutu iceriyor"
        severity = "Critical"
    strings:
        $s1 = "powershell" nocase
        $s2 = "-encodedcommand" nocase
        $s3 = "Invoke-WebRequest" nocase
        $s4 = "cmd.exe /c" nocase
        $s5 = "WScript.Shell" nocase
    condition:
        2 of them
}

rule Gizli_Linux_Calistirilabilir_ELF {
    meta:
        description = "Gizli Linux ELF calistirilabilir dosya basligi tespit edildi"
        severity = "High"
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        $elf at 0
}

rule Supheli_IP_URL_Baglantisi {
    meta:
        description = "IP adresi iceren supheli HTTP/HTTPS baglantisi tespit edildi"
        severity = "Medium"
    strings:
        $ip_url = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/
    condition:
        $ip_url
}

rule Supheli_Office_Makrosu {
    meta:
        description = "Supheli Office makro ifadeleri tespit edildi"
        severity = "High"
    strings:
        $autoopen = "AutoOpen" nocase
        $document_open = "Document_Open" nocase
        $workbook_open = "Workbook_Open" nocase
        $shell = "Shell(" nocase
    condition:
        2 of them
}