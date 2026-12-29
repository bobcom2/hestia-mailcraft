/* HestiaCP kit: the sandbox's own YARA rules (hcp_sandbox). A rule's meta "score" (0-100) is what a
   match counts toward the verdict, "description" what the administrator is told. More rules go in
   /usr/local/hestia/data/sandbox/rules/*.yar: they are used as they are. */

rule Hestia_Office_Macro_Runs_Command
{
    meta:
        description = "an Office macro that starts by itself and reaches for a command line"
        score = 40
    strings:
        $open1 = "AutoOpen" nocase
        $open2 = "Document_Open" nocase
        $open3 = "Workbook_Open" nocase
        $run1 = "WScript.Shell" nocase
        $run2 = "Shell.Application" nocase
        $run3 = "cmd /c" nocase
        $run4 = "cmd.exe" nocase
    condition:
        uint32(0) == 0xE011CFD0 and 1 of ($open*) and 1 of ($run*)
}

rule Hestia_Lnk_With_Long_Command
{
    meta:
        description = "a Windows shortcut that carries a long hidden command"
        score = 35
    strings:
        $a = "%COMSPEC%" wide nocase
        $b = "/c " wide
        $c = "-w hidden" wide nocase
        $d = "-windowstyle hidden" wide nocase
    condition:
        uint32(0) == 0x0000004C and filesize < 200KB and 2 of them
}

rule Hestia_Html_Hidden_Archive
{
    meta:
        description = "a web page that carries a ZIP or a Windows program as encoded text"
        score = 35
    strings:
        $zip = "UEsDBBQA"
        $exe = "TVqQAAMAAAAEAAAA"
        $blob = "Blob(" nocase
    condition:
        filesize < 20MB and $blob and ($zip or $exe)
}

rule Hestia_Script_Reads_Browser_Passwords
{
    meta:
        description = "it reaches for the passwords saved in browsers"
        score = 40
    strings:
        $a = "\\Google\\Chrome\\User Data" nocase ascii wide
        $b = "Login Data" ascii wide
        $c = "logins.json" ascii wide
        $d = "CryptUnprotectData" ascii wide
    condition:
        filesize < 30MB and $d and 2 of ($a, $b, $c)
}

rule Hestia_Ransom_Note_Words
{
    meta:
        description = "it carries the words of a ransom note"
        score = 35
    strings:
        $a = "your files have been encrypted" nocase ascii wide
        $b = "decryption key" nocase ascii wide
        $c = ".onion" nocase ascii wide
        $d = "bitcoin" nocase ascii wide
    condition:
        filesize < 30MB and $a and 2 of ($b, $c, $d)
}
