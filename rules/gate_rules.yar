/*
 * Offline YARA Rules for Air-Gapped File Sanitization & Signing Gate
 * Maps suspicious indicators to MITRE ATT&CK techniques.
 */

rule Embedded_PE_Executable_Header
{
    meta:
        description = "Detects Windows PE/MZ executable headers (spoofed or embedded)"
        mitre_attack = "T1036.007"
        severity = "High"
    strings:
        $mz = { 4D 5A }
        $pe = "PE\x00\x00"
    condition:
        $mz at 0 or ($mz and $pe)
}

rule PDF_Embedded_JavaScript_Or_Action
{
    meta:
        description = "Detects JavaScript, OpenAction, or Launch actions inside PDF files"
        mitre_attack = "T1059.007"
        severity = "Medium"
    strings:
        $pdf = "%PDF-"
        $js1 = "/JS"
        $js2 = "/JavaScript"
        $open = "/OpenAction"
        $aa = "/AA"
        $launch = "/Launch"
    condition:
        $pdf at 0 and any of ($js1, $js2, $open, $aa, $launch)
}

rule Office_VBA_Macro_Indicator
{
    meta:
        description = "Detects VBA macro project streams or suspicious auto-exec keywords"
        mitre_attack = "T1059.005"
        severity = "High"
    strings:
        $vba_bin = "vbaProject.bin" nocase
        $auto_open = "AutoOpen" nocase
        $doc_open = "Document_Open" nocase
        $workbook_open = "Workbook_Open" nocase
        $shell = "WScript.Shell" nocase
    condition:
        any of them
}

rule Suspicious_Script_Dropper_Patterns
{
    meta:
        description = "Detects PowerShell/VBScript/Shell execution stagers in text or XML files"
        mitre_attack = "T1059.001"
        severity = "High"
    strings:
        $ps1 = "powershell" nocase
        $enc = "-EncodedCommand" nocase
        $iex = "Invoke-Expression" nocase
        $wsh = "CreateObject(\"WScript.Shell\")" nocase
        $cmd = "cmd.exe /c" nocase
    condition:
        ($ps1 and ($enc or $iex)) or $wsh or $cmd
}

rule XML_External_Entity_XXE
{
    meta:
        description = "Detects DOCTYPE ENTITY declarations used in XXE and Billion Laughs attacks"
        mitre_attack = "T1203"
        severity = "High"
    strings:
        $doctype = "<!DOCTYPE" nocase
        $entity = "<!ENTITY" nocase
        $system = "SYSTEM" nocase
    condition:
        $doctype and $entity and ($system or #entity > 3)
}

rule EICAR_Test_File
{
    meta:
        description = "Detects standard EICAR anti-malware test signature"
        mitre_attack = "T1204.002"
        severity = "High"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
