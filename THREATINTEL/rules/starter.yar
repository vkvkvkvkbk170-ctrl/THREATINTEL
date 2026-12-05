rule Suspicious_PowerShell_Encoded
{
    strings:
        $a = "powershell" nocase
        $b = "-enc" nocase
    condition:
        all of them
}

rule Suspicious_Script_Downloader
{
    strings:
        $a = "DownloadString" nocase
        $b = "Invoke-Expression" nocase
        $c = "WScript.Shell" nocase
    condition:
        any of them
}
