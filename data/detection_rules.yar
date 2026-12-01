// 


/* ============================================================
   SECTION 1 — METASPLOIT HEX SHELLCODE DROPPERS (Bash)
============================================================ */

rule metasploit_hex_shellcode_bash
{
    meta:
        description = "Detect Metasploit-style Windows shellcode stored as \\xNN escapes in bash"
        threat_level = "CRITICAL"
        mitre = "T1059"

    strings:
        $buf_export = "export buf=" ascii
        $bash_blob  = "$'" ascii
        $hex_escape = "\\x" ascii

        $msf_header = "\\xfc\\xe8" ascii
        $connect    = "\\x68\\x02\\x00" ascii

    condition:
        filesize < 700KB and
        $buf_export and
        $bash_blob and
        #hex_escape > 200 and
        1 of ($msf_header, $connect)
}


/* ============================================================
   SECTION 2 — BASE64 SCRIPT DROPPERS
============================================================ */

rule base64_encoded_dropper_script
{
    meta:
        description = "Detect base64 encoded payload droppers in scripts"
        threat_level = "HIGH"

    strings:
        $b64_decode1 = "base64 -d" ascii nocase
        $b64_decode2 = "base64 --decode" ascii nocase
        $pipe_sh     = "| sh" ascii nocase
        $pipe_bash   = "| bash" ascii nocase

        $long_b64 = /[A-Za-z0-9+\/]{200,}={0,2}/

    condition:
        filesize < 300KB and
        1 of ($b64_decode*) and
        $long_b64 and
        1 of ($pipe_sh,$pipe_bash)
}



/* ============================================================
   SECTION 3 — POWERSHELL ENCODED METASPLOIT STAGERS
============================================================ */

rule powershell_encoded_stager
{
    meta:
        description = "Detect PowerShell encoded stagers (Metasploit style)"
        threat_level = "CRITICAL"
        mitre = "T1059.001"

    strings:
        $ps      = "powershell" wide nocase
        $enc     = "-enc" wide nocase
        $hidden  = "-hidden" wide nocase
        $noprof  = "-noprofile" wide nocase
        $iex     = "Invoke-Expression" wide nocase
        $b64str  = "FromBase64String" wide

    condition:
        3 of them
}


/* ============================================================
   SECTION 4 — POWERSHELL DOWNLOAD + EXECUTE DROPPERS
============================================================ */

rule powershell_download_execute
{
    meta:
        description = "Detect PowerShell download cradle droppers"
        threat_level = "CRITICAL"
        mitre = "T1105"

    strings:
        $wc1 = "New-Object Net.WebClient" wide nocase
        $wc2 = "DownloadString" wide nocase
        $wc3 = "DownloadFile" wide nocase

        $iex = "IEX" wide nocase
        $url = "http" wide nocase

    condition:
        2 of ($wc*) and $iex and $url
}


/* ============================================================
   SECTION 5 — PYTHON REVERSE SHELL STAGERS
============================================================ */

rule python_reverse_shell_stager
{
    meta:
        description = "Detect Python reverse shell one-liners"
        threat_level = "HIGH"
        mitre = "T1059.006"

    strings:
        $py     = "python" ascii nocase
        $sock   = "socket.socket" ascii nocase
        $connect= ".connect(" ascii nocase
        $dup2   = "os.dup2" ascii nocase
        $pty    = "pty.spawn" ascii nocase

    condition:
        filesize < 300KB and
        $py and 2 of ($sock,$connect,$dup2,$pty)
}


/* ============================================================
   SECTION 6 — PERL / PHP / RUBY REVERSE SHELLS
============================================================ */

rule scripting_reverse_shells
{
    meta:
        description = "Detect Perl/PHP/Ruby reverse shells"
        threat_level = "HIGH"

    strings:
        $perl = "perl -e" ascii nocase
        $php  = "php -r" ascii nocase
        $ruby = "ruby -rsocket" ascii nocase

        $inet = "inet_aton" ascii nocase
        $fsock= "fsockopen" ascii nocase
        $exec = "exec(" ascii nocase

    condition:
        filesize < 300KB and
        1 of ($perl,$php,$ruby) and
        1 of ($inet,$fsock,$exec)
}


/* ============================================================
   SECTION 7 — NETCAT + SOCAT STAGERS
============================================================ */

rule netcat_socat_reverse_shell
{
    meta:
        description = "Detect netcat/socat reverse shell stagers"
        threat_level = "CRITICAL"

    strings:
        $nc1 = "nc -e" ascii nocase
        $nc2 = "ncat -e" ascii nocase
        $soc = "socat TCP" ascii nocase

        $bash = "/bin/bash" ascii nocase
        $sh   = "/bin/sh" ascii nocase

    condition:
        filesize < 200KB and
        (1 of ($nc*) or $soc) and
        1 of ($bash,$sh)
}


/* ============================================================
   SECTION 8 — WEB DROPPERS / WEBSHELLS
============================================================ */

rule php_webshell_dropper
{
    meta:
        description = "Detect PHP webshell droppers"
        threat_level = "CRITICAL"
        mitre = "T1505.003"

    strings:
        $php   = "<?php" nocase
        $eval  = "eval(" nocase
        $sys   = "system(" nocase
        $shell = "shell_exec" nocase
        $pas   = "passthru(" nocase

    condition:
        filesize < 400KB and
        $php and 2 of ($eval,$sys,$shell,$pas)
}


/* ============================================================
   SECTION 9 — ELF LINUX DROPPERS + BOTNETS
============================================================ */

rule elf_dropper_malware
{
    meta:
        description = "Detect Linux ELF droppers with suspicious execution"
        threat_level = "HIGH"

    strings:
        $elf = { 7F 45 4C 46 }

        $wget = "wget http" ascii nocase
        $curl = "curl http" ascii nocase
        $chmod = "chmod +x" ascii nocase
        $exec1 = "./" ascii
        $tmp   = "/tmp/" ascii nocase

    condition:
        $elf and 2 of ($wget,$curl,$chmod,$tmp,$exec1)
}


/* ============================================================
   SECTION 10 — WINDOWS PE DROPPERS + INJECTION
============================================================ */

rule pe_dropper_process_injection
{
    meta:
        description = "Detect Windows PE droppers using injection APIs"
        threat_level = "CRITICAL"
        mitre = "T1055"

    strings:
        $a1 = "VirtualAllocEx" wide
        $a2 = "WriteProcessMemory" wide
        $a3 = "CreateRemoteThread" wide
        $a4 = "OpenProcess" wide

        $url = "http://" nocase wide
        $dl  = "URLDownloadToFile" wide

    condition:
        uint16(0) == 0x5A4D and
        3 of ($a*) and
        1 of ($url,$dl)
}


/* ============================================================
   SECTION 11 — PACKED EXECUTABLE LOADERS
============================================================ */

rule packed_loader_binary
{
    meta:
        description = "Detect packed malware loaders (UPX/ASPack)"
        threat_level = "MEDIUM"

    strings:
        $upx1 = "UPX0"
        $upx2 = "UPX1"
        $aspack = "ASPack"
        $mpress = "MPRESS"

    condition:
        uint16(0) == 0x5A4D and
        1 of them
}
