rule PhishGuard_EICAR_Test_String
{
    meta:
        description = "Detects the standard EICAR antivirus test string; this is a benign test marker, not malware"
        author = "PhishGuard educational project"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii nocase
    condition:
        $eicar
}

rule PhishGuard_PowerShell_Download_And_Execute_Indicators
{
    meta:
        description = "Heuristic indicators for suspicious PowerShell download-and-execute scripts"
        author = "PhishGuard educational project"
    strings:
        $download = "DownloadString" ascii nocase
        $invoke = "Invoke-Expression" ascii nocase
        $iex = "IEX(" ascii nocase
        $webclient = "Net.WebClient" ascii nocase
    condition:
        2 of them
}
